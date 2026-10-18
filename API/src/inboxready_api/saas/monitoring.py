"""Scheduled domain checks, change detection, and alert delivery.

The loop is deliberately boring:

1. lease the domains that are due (a lease, so two workers never double-check),
2. audit each one fresh (never from the response cache),
3. diff it against the last stored result, check by check,
4. confirm a regression with a second audit before alerting — a single DNS
   timeout must not page anyone,
5. store the check, schedule the next one from the account's plan cadence,
6. deliver the alert by email (verified addresses only) and, on plans that
   include it, by signed webhook.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import json
import logging
from dataclasses import dataclass
from typing import Any

import httpx

from inboxready_api import __version__
from inboxready_api.models import DomainAuditRequest, DomainAuditResponse
from inboxready_api.saas import emails, store
from inboxready_api.services.dns_audit import audit_domain
from inboxready_api.services.webhook import UnsafeWebhookTarget, validate_webhook_target
from inboxready_api.settings import get_settings

logger = logging.getLogger("inboxready_api.monitoring")

CHECK_LABELS: dict[str, str] = {
    "mx": "MX (mail routing)",
    "spf": "SPF",
    "dmarc": "DMARC",
    "dkim": "DKIM",
    "mta_sts": "MTA-STS",
    "tls_rpt": "TLS-RPT",
    "bimi": "BIMI",
    "sending_domain": "Sending domain",
}

#: Checks whose failure means mail is likely to be rejected or spam-foldered.
CRITICAL_CHECKS = frozenset({"mx", "spf", "dmarc", "dkim"})

_RANK = {"pass": 0, "info": 1, "warn": 2, "fail": 3}


@dataclass(frozen=True)
class CheckDiff:
    changes: list[dict[str, Any]]
    severity: str | None
    title: str

    @property
    def regressed(self) -> bool:
        return self.severity in {"critical", "warning"}


def label_for(check: str) -> str:
    return CHECK_LABELS.get(check, check.replace("_", " ").upper())


def diff_results(previous: dict[str, Any] | None, current: DomainAuditResponse) -> CheckDiff:
    """Compare two audits check by check. The first audit never alerts."""
    if not previous:
        return CheckDiff(changes=[], severity=None, title="")

    previous_checks = previous.get("checks") or {}
    changes: list[dict[str, Any]] = []
    for key, check in current.checks.items():
        before = (previous_checks.get(key) or {}).get("status")
        after = check.status
        if before == after:
            continue
        if before is None and after in {"pass", "info"}:
            continue
        worse = _RANK.get(after, 0) > _RANK.get(before or "pass", 0)
        changes.append(
            {
                "check": key,
                "label": label_for(key),
                "before": before,
                "after": after,
                "summary": check.summary,
                "direction": "worse" if worse else "better",
            }
        )

    worse = [c for c in changes if c["direction"] == "worse"]
    better = [c for c in changes if c["direction"] == "better"]
    domain = current.domain
    if worse:
        critical = any(c["after"] == "fail" and c["check"] in CRITICAL_CHECKS for c in worse)
        names = ", ".join(c["label"] for c in worse)
        verb = "is failing" if len(worse) == 1 and worse[0]["after"] == "fail" else "needs attention"
        if len(worse) > 1:
            verb = "changed for the worse"
        return CheckDiff(
            changes=changes,
            severity="critical" if critical else "warning",
            title=f"{domain}: {names} {verb}",
        )
    if better:
        names = ", ".join(c["label"] for c in better)
        return CheckDiff(changes=changes, severity="resolved", title=f"{domain}: {names} fixed")
    return CheckDiff(changes=[], severity=None, title="")


def statuses_of(result: DomainAuditResponse) -> dict[str, str]:
    return {key: check.status for key, check in result.checks.items()}


def _audit(domain: store.Domain) -> DomainAuditResponse:
    request = DomainAuditRequest(domain=domain.domain, selectors=domain.selectors)
    return audit_domain(request, get_settings())


def run_check(domain: store.Domain, *, trigger: str, origin: str = "") -> store.DomainCheck | None:
    """Audit one leased domain, persist the result, and deliver any alert."""
    account = store.get_account(domain.account_id)
    if account is None:
        store.release_lease(domain.id)
        return None
    plan = account.plan
    try:
        result = _audit(domain)
        diff = diff_results(domain.last_result, result)
        if diff.regressed and trigger == "scheduled":
            confirmation = _audit(domain)
            confirmed = diff_results(domain.last_result, confirmation)
            result, diff = confirmation, confirmed
    except Exception as exc:  # DNS libraries raise a zoo of exceptions.
        logger.warning("domain check failed domain=%s error=%s", domain.domain, type(exc).__name__)
        store.record_check_error(domain, f"{type(exc).__name__}: could not complete the audit")
        return None

    payload = result.model_dump(mode="json")
    check = store.record_check(
        domain,
        result=payload,
        statuses=statuses_of(result),
        trigger=trigger,
        interval_hours=plan.check_interval_hours,
        history_days=plan.history_days,
    )

    if diff.severity:
        alert = store.create_alert(domain, severity=diff.severity, title=diff.title, changes=diff.changes)
        _deliver(alert, account, domain, result, origin=origin)
    return check


def _deliver(
    alert: store.Alert,
    account: store.Account,
    domain: store.Domain,
    result: DomainAuditResponse,
    *,
    origin: str,
) -> None:
    link = f"{emails.public_origin(origin)}/dashboard/domains/{domain.id}"
    emailed = False
    if account.alert_emails_enabled and domain.alert_email and account.email_verified:
        emailed = emails.send_alert(
            account.email,
            domain=domain.domain,
            title=alert.title,
            score=result.score,
            previous_score=domain.last_score,
            changes=alert.changes,
            link=link,
        )
    webhook_status: str | None = None
    if account.plan.webhook_alerts and domain.webhook_url:
        webhook_status = deliver_alert_webhook(alert, domain, result, link=link)
    store.mark_alert_delivery(alert.id, emailed=emailed, webhook_status=webhook_status)


def alert_webhook_body(
    alert: store.Alert, domain: store.Domain, result: DomainAuditResponse, *, link: str
) -> bytes:
    payload = {
        "event": "domain.alert",
        "api_version": __version__,
        "alert_id": alert.id,
        "severity": alert.severity,
        "title": alert.title,
        "domain": domain.domain,
        "score": result.score,
        "previous_score": domain.last_score,
        "overall_status": result.overall_status,
        "checked_at": result.checked_at,
        "changes": alert.changes,
        "dashboard_url": link,
    }
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


def sign(body: bytes, secret: str) -> str:
    return "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


def deliver_alert_webhook(
    alert: store.Alert,
    domain: store.Domain,
    result: DomainAuditResponse,
    *,
    link: str,
    client_factory: Any = httpx.Client,
) -> str:
    settings = get_settings()
    body = alert_webhook_body(alert, domain, result, link=link)
    headers = {
        "Content-Type": "application/json",
        "User-Agent": settings.user_agent,
        "X-InboxReady-Event": "domain.alert",
        "X-InboxReady-Delivery": f"alert-{alert.id}",
        "X-InboxReady-Signature-256": sign(body, domain.webhook_secret),
    }
    try:
        target = validate_webhook_target(
            domain.webhook_url, allow_private_hosts=settings.webhook_allow_private_hosts
        )
        with client_factory(timeout=settings.webhook_timeout_seconds, follow_redirects=False) as client:
            response = client.post(target, content=body, headers=headers)
    except UnsafeWebhookTarget:
        return "blocked"
    except httpx.HTTPError as exc:
        return f"error:{type(exc).__name__}"[:40]
    return str(response.status_code)


# ---------------------------------------------------------------------------
# In-process scheduler
# ---------------------------------------------------------------------------


class MonitorScheduler:
    def __init__(self) -> None:
        self._task: asyncio.Task[None] | None = None
        self._stopping = asyncio.Event()

    def start(self) -> None:
        if self._task is None:
            self._stopping = asyncio.Event()
            self._task = asyncio.create_task(self._run(), name="inboxready-monitor")

    async def stop(self) -> None:
        if self._task is None:
            return
        self._stopping.set()
        self._task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await self._task
        self._task = None

    async def _run(self) -> None:
        settings = get_settings()
        logger.info("monitor scheduler started tick=%ss", settings.monitor_tick_seconds)
        while not self._stopping.is_set():
            try:
                await self.tick()
            except Exception:
                logger.exception("monitor tick failed")
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._stopping.wait(), timeout=settings.monitor_tick_seconds)

    async def tick(self) -> int:
        settings = get_settings()
        domains = await asyncio.to_thread(store.claim_due_domains, limit=settings.monitor_batch_size)
        if not domains:
            return 0
        semaphore = asyncio.Semaphore(4)

        async def one(item: store.Domain) -> None:
            async with semaphore:
                await asyncio.to_thread(run_check, item, trigger="scheduled")

        await asyncio.gather(*(one(item) for item in domains))
        return len(domains)


scheduler = MonitorScheduler()
