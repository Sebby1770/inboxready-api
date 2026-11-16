"""Read-only customer reports derived from audit snapshots, never from fresh DNS."""

from datetime import datetime, timezone

from inboxready_api.models import AuditCheck, DomainAuditResponse
from inboxready_api.remediation import PROTOCOL_LABELS, build_remediation_plan
from inboxready_api.reader_language import ACTION_GUIDE, CHECK_NAMES, VERDICTS
from inboxready_api.services.dns_audit import (
    build_bimi_check, build_dmarc_check, build_mx_check, build_spf_check,
    build_tls_rpt_check, derive_overall_status, recommendations_for_check, score_checks,
)

STATUS_LABEL = {"pass": "Passed", "warn": "Review", "fail": "Failed", "info": "Informational"}
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


def example_audit(*, baseline: bool = False) -> DomainAuditResponse:
    """Use fictional evidence and the real scoring and recommendation rules."""
    dmarc = build_dmarc_check([] if baseline else ["v=DMARC1; p=none; rua=mailto:reports@acme.example"])
    checks = {
        "mx": build_mx_check(["10 mail.acme.example."]),
        "spf": build_spf_check(["v=spf1 include:relay.acme.example -all"]),
        "dkim": AuditCheck(status="pass", summary="A signing key was found for selector mail.",
                           details={"selectors_checked": ["mail"]}),
        "dmarc": dmarc,
        "mta_sts": AuditCheck(status="pass", summary="An enforce-mode transport policy is published.",
                              details={"policy": {"mode": "enforce", "mx": ["mail.acme.example"]}}),
        "tls_rpt": build_tls_rpt_check([]),
        "bimi": build_bimi_check([], dmarc),
    }
    return DomainAuditResponse(
        domain="acme.example", score=score_checks(checks), overall_status=derive_overall_status(checks),
        checked_at="2026-11-01T10:00:00Z" if baseline else "2026-11-08T10:00:00Z",
        checks=checks, recommendations=[r for key, check in checks.items() for r in recommendations_for_check(key, check)],
    )


def report_date(value: str) -> str:
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        return "Time unavailable"
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%d %b %Y, %H:%M UTC")


def report_context(audit: DomainAuditResponse, prior: DomainAuditResponse | None, *, sample: bool) -> dict:
    plan = build_remediation_plan(audit)
    tasks = sorted(plan.tasks, key=lambda task: SEVERITY_ORDER[task.severity])
    changes = []
    if prior:
        for key in dict.fromkeys((*audit.checks, *prior.checks)):
            old = prior.checks.get(key)
            new = audit.checks.get(key)
            before = STATUS_LABEL[old.status] if old else "Not checked"
            after = STATUS_LABEL[new.status] if new else "Not checked"
            if before != after:
                changes.append((PROTOCOL_LABELS.get(key, key.upper()), before, after))

    delta = audit.score - prior.score if prior else None
    checked = report_date(audit.checked_at)
    title = "Example report" if sample else "Domain readiness report"
    brief = [f"{title}: {audit.domain}", f"{checked} | Score: {audit.score}/100 | {STATUS_LABEL[audit.overall_status]}"]
    if prior:
        brief.append(f"Previous score: {prior.score}/100 ({report_date(prior.checked_at)}).")
        brief.extend(f"{name}: {before} -> {after}" for name, before, after in changes)
    for i, task in enumerate(tasks, 1):
        headline, instruction = ACTION_GUIDE.get(task.code, (task.title, task.details or task.description))
        brief.append(f"{i}. [{task.severity}] {headline.rstrip('.')}. {instruction}")
    if not tasks:
        brief.append("No recommended actions in this snapshot.")
    brief.append("DNS configuration only; inbox placement is not guaranteed.")
    return {
        "audit": audit, "sample": sample, "prior": prior, "delta": delta, "changes": changes,
        "checked": checked, "previous_date": report_date(prior.checked_at) if prior else None,
        "tasks": tasks, "protocol_labels": PROTOCOL_LABELS, "status_labels": STATUS_LABEL,
        "brief": "\n".join(brief), "body_class": "report-page",
        "action_guide": ACTION_GUIDE, "check_names": CHECK_NAMES,
        "verdict": VERDICTS[plan.readiness_stage],
        "status_counts": {status: sum(check.status == status for check in audit.checks.values())
                          for status in STATUS_LABEL},
    }
