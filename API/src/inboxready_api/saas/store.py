"""Repository functions over the SaaS database.

Every query is scoped by ``account_id`` where the data belongs to a customer.
Callers never build SQL; they call a function here, which makes the tenancy
boundary reviewable in one file.
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from inboxready_api.saas import crypto
from inboxready_api.saas.db import get_database
from inboxready_api.saas.plans import Plan, get_plan


def utcnow() -> datetime:
    return datetime.now(UTC)


def iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="seconds")


def parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def current_period(now: datetime | None = None) -> str:
    return (now or utcnow()).strftime("%Y-%m")


class DuplicateAccountError(Exception):
    pass


class DuplicateDomainError(Exception):
    pass


class PlanLimitError(Exception):
    def __init__(self, message: str, *, limit: int, used: int) -> None:
        super().__init__(message)
        self.limit = limit
        self.used = used


# ---------------------------------------------------------------------------
# Records
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Account:
    id: str
    email: str
    name: str
    password_hash: str
    plan_key: str
    email_verified_at: str | None
    stripe_customer_id: str | None
    stripe_subscription_id: str | None
    subscription_status: str | None
    current_period_end: str | None
    alert_emails_enabled: bool
    created_at: str
    last_login_at: str | None

    @property
    def plan(self) -> Plan:
        return get_plan(self.plan_key)

    @property
    def email_verified(self) -> bool:
        return bool(self.email_verified_at)

    @property
    def display_name(self) -> str:
        return self.name or self.email.split("@", 1)[0]


@dataclass(frozen=True)
class Session:
    account: Account
    csrf_token: str
    expires_at: str


@dataclass(frozen=True)
class ApiKey:
    id: str
    account_id: str
    name: str
    prefix: str
    created_at: str
    last_used_at: str | None
    revoked_at: str | None

    @property
    def active(self) -> bool:
        return self.revoked_at is None


@dataclass(frozen=True)
class Domain:
    id: str
    account_id: str
    domain: str
    label: str
    selectors: list[str]
    alert_email: bool
    webhook_url: str
    webhook_secret: str
    created_at: str
    last_checked_at: str | None
    next_check_at: str
    last_score: int | None
    last_status: str | None
    last_result: dict[str, Any] | None
    consecutive_errors: int
    last_error: str | None

    @property
    def display_name(self) -> str:
        return self.label or self.domain


@dataclass(frozen=True)
class DomainCheck:
    id: int
    domain_id: str
    checked_at: str
    score: int
    overall_status: str
    statuses: dict[str, str]
    trigger: str


@dataclass(frozen=True)
class Alert:
    id: int
    account_id: str
    domain_id: str | None
    domain: str
    created_at: str
    severity: str
    title: str
    changes: list[dict[str, Any]]
    emailed_at: str | None
    webhook_status: str | None


@dataclass(frozen=True)
class DmarcUpload:
    id: str
    account_id: str
    domain_id: str | None
    policy_domain: str
    created_at: str
    report_count: int
    message_count: int
    pass_rate: float
    ready: bool
    current_policy: str
    recommended_policy: str
    window_start: str
    window_end: str
    result: dict[str, Any]


# ---------------------------------------------------------------------------
# Row mappers
# ---------------------------------------------------------------------------


def _account(row: sqlite3.Row) -> Account:
    return Account(
        id=row["id"],
        email=row["email"],
        name=row["name"],
        password_hash=row["password_hash"],
        plan_key=row["plan"],
        email_verified_at=row["email_verified_at"],
        stripe_customer_id=row["stripe_customer_id"],
        stripe_subscription_id=row["stripe_subscription_id"],
        subscription_status=row["subscription_status"],
        current_period_end=row["current_period_end"],
        alert_emails_enabled=bool(row["alert_emails_enabled"]),
        created_at=row["created_at"],
        last_login_at=row["last_login_at"],
    )


def _api_key(row: sqlite3.Row) -> ApiKey:
    return ApiKey(
        id=row["id"],
        account_id=row["account_id"],
        name=row["name"],
        prefix=row["prefix"],
        created_at=row["created_at"],
        last_used_at=row["last_used_at"],
        revoked_at=row["revoked_at"],
    )


def _domain(row: sqlite3.Row) -> Domain:
    return Domain(
        id=row["id"],
        account_id=row["account_id"],
        domain=row["domain"],
        label=row["label"],
        selectors=_loads(row["selectors"], []),
        alert_email=bool(row["alert_email"]),
        webhook_url=row["webhook_url"],
        webhook_secret=row["webhook_secret"],
        created_at=row["created_at"],
        last_checked_at=row["last_checked_at"],
        next_check_at=row["next_check_at"],
        last_score=row["last_score"],
        last_status=row["last_status"],
        last_result=_loads(row["last_result"], None),
        consecutive_errors=row["consecutive_errors"],
        last_error=row["last_error"],
    )


def _check(row: sqlite3.Row) -> DomainCheck:
    return DomainCheck(
        id=row["id"],
        domain_id=row["domain_id"],
        checked_at=row["checked_at"],
        score=row["score"],
        overall_status=row["overall_status"],
        statuses=_loads(row["statuses"], {}),
        trigger=row["trigger"],
    )


def _alert(row: sqlite3.Row) -> Alert:
    return Alert(
        id=row["id"],
        account_id=row["account_id"],
        domain_id=row["domain_id"],
        domain=row["domain"],
        created_at=row["created_at"],
        severity=row["severity"],
        title=row["title"],
        changes=_loads(row["changes"], []),
        emailed_at=row["emailed_at"],
        webhook_status=row["webhook_status"],
    )


def _upload(row: sqlite3.Row) -> DmarcUpload:
    return DmarcUpload(
        id=row["id"],
        account_id=row["account_id"],
        domain_id=row["domain_id"],
        policy_domain=row["policy_domain"],
        created_at=row["created_at"],
        report_count=row["report_count"],
        message_count=row["message_count"],
        pass_rate=row["pass_rate"],
        ready=bool(row["ready"]),
        current_policy=row["current_policy"],
        recommended_policy=row["recommended_policy"],
        window_start=row["window_start"],
        window_end=row["window_end"],
        result=_loads(row["result"], {}),
    )


def _loads(value: str | None, default: Any) -> Any:
    if not value:
        return default
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


def _dumps(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), sort_keys=True)


# ---------------------------------------------------------------------------
# Accounts
# ---------------------------------------------------------------------------


def create_account(*, email: str, password: str, name: str = "") -> Account:
    """Create an account. The caller validates the password policy first."""
    db = get_database()
    account_id = str(uuid.uuid4())
    now = iso(utcnow())
    normalized = email.strip().lower()
    password_hash = crypto.hash_password(password)
    try:
        with db.connect() as conn:
            conn.execute(
                """
                INSERT INTO accounts (id, email, name, password_hash, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (account_id, normalized, name.strip()[:120], password_hash, now, now),
            )
            _event(conn, account_id, "account.created")
    except sqlite3.IntegrityError as exc:
        raise DuplicateAccountError("An account already exists for that email.") from exc
    account = get_account(account_id)
    assert account is not None
    return account


def get_account(account_id: str) -> Account | None:
    with get_database().read() as conn:
        row = conn.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()
    return _account(row) if row else None


def get_account_by_email(email: str) -> Account | None:
    with get_database().read() as conn:
        row = conn.execute(
            "SELECT * FROM accounts WHERE email = ?", (email.strip().lower(),)
        ).fetchone()
    return _account(row) if row else None


def get_account_by_customer(customer_id: str) -> Account | None:
    with get_database().read() as conn:
        row = conn.execute(
            "SELECT * FROM accounts WHERE stripe_customer_id = ?", (customer_id,)
        ).fetchone()
    return _account(row) if row else None


def authenticate(email: str, password: str) -> Account | None:
    account = get_account_by_email(email)
    if account is None:
        crypto.verify_password(password, crypto.DUMMY_PASSWORD_HASH)
        return None
    if not crypto.verify_password(password, account.password_hash):
        return None
    with get_database().connect() as conn:
        conn.execute(
            "UPDATE accounts SET last_login_at = ? WHERE id = ?", (iso(utcnow()), account.id)
        )
        _event(conn, account.id, "login")
    return account


def update_profile(account_id: str, *, name: str, alert_emails_enabled: bool) -> None:
    with get_database().connect() as conn:
        conn.execute(
            "UPDATE accounts SET name = ?, alert_emails_enabled = ?, updated_at = ? WHERE id = ?",
            (name.strip()[:120], int(alert_emails_enabled), iso(utcnow()), account_id),
        )


def set_password(account_id: str, password: str) -> None:
    """Change the password and sign out every existing session."""
    with get_database().connect() as conn:
        conn.execute(
            "UPDATE accounts SET password_hash = ?, updated_at = ? WHERE id = ?",
            (crypto.hash_password(password), iso(utcnow()), account_id),
        )
        conn.execute("DELETE FROM sessions WHERE account_id = ?", (account_id,))
        conn.execute(
            "UPDATE tokens SET used_at = ? WHERE account_id = ? AND purpose = 'reset_password' "
            "AND used_at IS NULL",
            (iso(utcnow()), account_id),
        )
        _event(conn, account_id, "password.changed")


def mark_email_verified(account_id: str) -> None:
    with get_database().connect() as conn:
        conn.execute(
            "UPDATE accounts SET email_verified_at = COALESCE(email_verified_at, ?), updated_at = ? "
            "WHERE id = ?",
            (iso(utcnow()), iso(utcnow()), account_id),
        )


def delete_account(account_id: str) -> None:
    with get_database().connect() as conn:
        conn.execute("DELETE FROM accounts WHERE id = ?", (account_id,))


def update_billing(
    account_id: str,
    *,
    plan: str,
    customer_id: str | None,
    subscription_id: str | None,
    status: str | None,
    current_period_end: str | None = None,
) -> None:
    with get_database().connect() as conn:
        conn.execute(
            """
            UPDATE accounts
               SET plan = ?,
                   stripe_customer_id = COALESCE(?, stripe_customer_id),
                   stripe_subscription_id = ?,
                   subscription_status = ?,
                   current_period_end = ?,
                   updated_at = ?
             WHERE id = ?
            """,
            (
                get_plan(plan).key,
                customer_id,
                subscription_id,
                status,
                current_period_end,
                iso(utcnow()),
                account_id,
            ),
        )
        _event(conn, account_id, "billing.updated", f"plan={get_plan(plan).key} status={status}")


def set_customer_id(account_id: str, customer_id: str) -> None:
    with get_database().connect() as conn:
        conn.execute(
            "UPDATE accounts SET stripe_customer_id = ?, updated_at = ? WHERE id = ?",
            (customer_id, iso(utcnow()), account_id),
        )


def account_stats() -> dict[str, Any]:
    """Operator overview: signups, plan mix, monitored domains."""
    with get_database().read() as conn:
        plans = {
            row["plan"]: row["n"]
            for row in conn.execute("SELECT plan, COUNT(*) AS n FROM accounts GROUP BY plan")
        }
        accounts = conn.execute("SELECT COUNT(*) AS n FROM accounts").fetchone()["n"]
        week = iso(utcnow() - timedelta(days=7))
        recent = conn.execute(
            "SELECT COUNT(*) AS n FROM accounts WHERE created_at >= ?", (week,)
        ).fetchone()["n"]
        domains = conn.execute("SELECT COUNT(*) AS n FROM domains").fetchone()["n"]
        alerts = conn.execute(
            "SELECT COUNT(*) AS n FROM alerts WHERE created_at >= ?", (week,)
        ).fetchone()["n"]
    mrr = sum(get_plan(plan).price_monthly * count for plan, count in plans.items())
    return {
        "accounts": accounts,
        "signups_7d": recent,
        "plans": plans,
        "domains": domains,
        "alerts_7d": alerts,
        "mrr": mrr,
    }


# ---------------------------------------------------------------------------
# Sessions
# ---------------------------------------------------------------------------


def create_session(account_id: str, *, max_age_days: int) -> tuple[str, str]:
    """Return (raw session id for the cookie, CSRF token)."""
    raw = crypto.new_token()
    csrf = crypto.new_token()
    now = utcnow()
    with get_database().connect() as conn:
        conn.execute(
            """
            INSERT INTO sessions (id_hash, account_id, csrf_token, created_at, expires_at, last_seen_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                crypto.token_digest(raw),
                account_id,
                csrf,
                iso(now),
                iso(now + timedelta(days=max_age_days)),
                iso(now),
            ),
        )
        # Bound the number of live sessions per account.
        conn.execute(
            """
            DELETE FROM sessions WHERE account_id = ? AND id_hash NOT IN (
              SELECT id_hash FROM sessions WHERE account_id = ?
              ORDER BY created_at DESC LIMIT 20
            )
            """,
            (account_id, account_id),
        )
    return raw, csrf


def load_session(raw: str) -> Session | None:
    if not raw or len(raw) > 128:
        return None
    digest = crypto.token_digest(raw)
    with get_database().read() as conn:
        row = conn.execute(
            """
            SELECT s.csrf_token, s.expires_at, s.last_seen_at, a.*
              FROM sessions s JOIN accounts a ON a.id = s.account_id
             WHERE s.id_hash = ?
            """,
            (digest,),
        ).fetchone()
    if row is None:
        return None
    expires = parse_iso(row["expires_at"])
    now = utcnow()
    if expires is None or expires <= now:
        destroy_session(raw)
        return None
    last_seen = parse_iso(row["last_seen_at"])
    if last_seen is None or now - last_seen > timedelta(minutes=10):
        with get_database().connect() as conn:
            conn.execute(
                "UPDATE sessions SET last_seen_at = ? WHERE id_hash = ?", (iso(now), digest)
            )
    return Session(account=_account(row), csrf_token=row["csrf_token"], expires_at=row["expires_at"])


def destroy_session(raw: str) -> None:
    with get_database().connect() as conn:
        conn.execute("DELETE FROM sessions WHERE id_hash = ?", (crypto.token_digest(raw),))


def destroy_all_sessions(account_id: str) -> None:
    with get_database().connect() as conn:
        conn.execute("DELETE FROM sessions WHERE account_id = ?", (account_id,))


# ---------------------------------------------------------------------------
# One-time tokens (email verification, password reset)
# ---------------------------------------------------------------------------


def issue_token(account_id: str, purpose: str, *, ttl: timedelta) -> str:
    raw = crypto.new_token()
    now = utcnow()
    with get_database().connect() as conn:
        # One live token per purpose: issuing a new link invalidates the old.
        conn.execute(
            "UPDATE tokens SET used_at = ? WHERE account_id = ? AND purpose = ? AND used_at IS NULL",
            (iso(now), account_id, purpose),
        )
        conn.execute(
            """
            INSERT INTO tokens (token_hash, account_id, purpose, created_at, expires_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (crypto.token_digest(raw), account_id, purpose, iso(now), iso(now + ttl)),
        )
    return raw


def peek_token(raw: str, purpose: str) -> Account | None:
    """Return the account for a live token without consuming it."""
    if not raw or len(raw) > 128:
        return None
    with get_database().read() as conn:
        row = conn.execute(
            "SELECT account_id, expires_at, used_at FROM tokens WHERE token_hash = ? AND purpose = ?",
            (crypto.token_digest(raw), purpose),
        ).fetchone()
    if row is None or row["used_at"]:
        return None
    expires = parse_iso(row["expires_at"])
    if expires is None or expires <= utcnow():
        return None
    return get_account(row["account_id"])


def consume_token(raw: str, purpose: str) -> Account | None:
    """Atomically mark a live token used and return its account."""
    if not raw or len(raw) > 128:
        return None
    now = iso(utcnow())
    with get_database().connect() as conn:
        cursor = conn.execute(
            """
            UPDATE tokens SET used_at = ?
             WHERE token_hash = ? AND purpose = ? AND used_at IS NULL AND expires_at > ?
            RETURNING account_id
            """,
            (now, crypto.token_digest(raw), purpose, now),
        )
        row = cursor.fetchone()
    return get_account(row["account_id"]) if row else None


def recent_token_count(account_id: str, purpose: str, *, within: timedelta) -> int:
    with get_database().read() as conn:
        row = conn.execute(
            "SELECT COUNT(*) AS n FROM tokens WHERE account_id = ? AND purpose = ? AND created_at >= ?",
            (account_id, purpose, iso(utcnow() - within)),
        ).fetchone()
    return int(row["n"])


# ---------------------------------------------------------------------------
# API keys and metering
# ---------------------------------------------------------------------------

MAX_ACTIVE_KEYS = 10


def create_api_key(account_id: str, name: str) -> tuple[ApiKey, str]:
    raw, digest, prefix = crypto.new_api_key()
    key_id = str(uuid.uuid4())
    with get_database().connect() as conn:
        active = conn.execute(
            "SELECT COUNT(*) AS n FROM api_keys WHERE account_id = ? AND revoked_at IS NULL",
            (account_id,),
        ).fetchone()["n"]
        if active >= MAX_ACTIVE_KEYS:
            raise PlanLimitError(
                f"You can hold at most {MAX_ACTIVE_KEYS} active keys. Revoke one first.",
                limit=MAX_ACTIVE_KEYS,
                used=active,
            )
        conn.execute(
            """
            INSERT INTO api_keys (id, account_id, name, prefix, key_hash, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (key_id, account_id, (name.strip() or "API key")[:80], prefix, digest, iso(utcnow())),
        )
        _event(conn, account_id, "api_key.created", prefix)
        row = conn.execute("SELECT * FROM api_keys WHERE id = ?", (key_id,)).fetchone()
    return _api_key(row), raw


def list_api_keys(account_id: str) -> list[ApiKey]:
    with get_database().read() as conn:
        rows = conn.execute(
            "SELECT * FROM api_keys WHERE account_id = ? ORDER BY created_at DESC", (account_id,)
        ).fetchall()
    return [_api_key(row) for row in rows]


def revoke_api_key(account_id: str, key_id: str) -> bool:
    with get_database().connect() as conn:
        cursor = conn.execute(
            "UPDATE api_keys SET revoked_at = ? WHERE id = ? AND account_id = ? AND revoked_at IS NULL",
            (iso(utcnow()), key_id, account_id),
        )
        if cursor.rowcount:
            _event(conn, account_id, "api_key.revoked", key_id)
    return bool(cursor.rowcount)


def resolve_api_key(raw: str) -> tuple[Account, ApiKey] | None:
    if not crypto.looks_like_account_key(raw) or len(raw) > 128:
        return None
    digest = crypto.token_digest(raw)
    with get_database().read() as conn:
        row = conn.execute(
            "SELECT * FROM api_keys WHERE key_hash = ? AND revoked_at IS NULL", (digest,)
        ).fetchone()
        if row is None:
            return None
        account_row = conn.execute(
            "SELECT * FROM accounts WHERE id = ?", (row["account_id"],)
        ).fetchone()
    if account_row is None:
        return None
    key = _api_key(row)
    last_used = parse_iso(key.last_used_at)
    if last_used is None or utcnow() - last_used > timedelta(minutes=5):
        with get_database().connect() as conn:
            conn.execute("UPDATE api_keys SET last_used_at = ? WHERE id = ?", (iso(utcnow()), key.id))
    return _account(account_row), key


def usage(account_id: str, metric: str, period: str | None = None) -> int:
    with get_database().read() as conn:
        row = conn.execute(
            "SELECT units FROM usage_counters WHERE account_id = ? AND period = ? AND metric = ?",
            (account_id, period or current_period(), metric),
        ).fetchone()
    return int(row["units"]) if row else 0


def consume_quota(account_id: str, metric: str, units: int, limit: int) -> int:
    """Atomically add ``units`` if they fit under ``limit``; return the new total.

    Raises :class:`PlanLimitError` and records nothing when the request would
    cross the limit, so a rejected call never burns quota.
    """
    period = current_period()
    with get_database().connect() as conn:
        row = conn.execute(
            "SELECT units FROM usage_counters WHERE account_id = ? AND period = ? AND metric = ?",
            (account_id, period, metric),
        ).fetchone()
        used = int(row["units"]) if row else 0
        if used + units > limit:
            raise PlanLimitError(
                f"This would exceed your plan's {limit:,} {metric.replace('_', ' ')} for the month.",
                limit=limit,
                used=used,
            )
        conn.execute(
            """
            INSERT INTO usage_counters (account_id, period, metric, units) VALUES (?, ?, ?, ?)
            ON CONFLICT (account_id, period, metric) DO UPDATE SET units = units + excluded.units
            """,
            (account_id, period, metric, units),
        )
    return used + units


# ---------------------------------------------------------------------------
# Monitored domains
# ---------------------------------------------------------------------------


def count_domains(account_id: str) -> int:
    with get_database().read() as conn:
        row = conn.execute(
            "SELECT COUNT(*) AS n FROM domains WHERE account_id = ?", (account_id,)
        ).fetchone()
    return int(row["n"])


def add_domain(
    account: Account,
    *,
    domain: str,
    label: str = "",
    selectors: list[str] | None = None,
) -> Domain:
    domain_id = str(uuid.uuid4())
    now = iso(utcnow())
    limit = account.plan.domains
    with get_database().connect() as conn:
        used = conn.execute(
            "SELECT COUNT(*) AS n FROM domains WHERE account_id = ?", (account.id,)
        ).fetchone()["n"]
        if used >= limit:
            raise PlanLimitError(
                f"The {account.plan.name} plan monitors up to {limit} domains.",
                limit=limit,
                used=used,
            )
        try:
            conn.execute(
                """
                INSERT INTO domains (id, account_id, domain, label, selectors, created_at, next_check_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (domain_id, account.id, domain, label.strip()[:80], _dumps(selectors or []), now, now),
            )
        except sqlite3.IntegrityError as exc:
            raise DuplicateDomainError(f"{domain} is already monitored.") from exc
        _event(conn, account.id, "domain.added", domain)
    found = get_domain(account.id, domain_id)
    assert found is not None
    return found


def get_domain(account_id: str, domain_id: str) -> Domain | None:
    with get_database().read() as conn:
        row = conn.execute(
            "SELECT * FROM domains WHERE id = ? AND account_id = ?", (domain_id, account_id)
        ).fetchone()
    return _domain(row) if row else None


def get_domain_unscoped(domain_id: str) -> Domain | None:
    """For the scheduler only — never call from a request handler."""
    with get_database().read() as conn:
        row = conn.execute("SELECT * FROM domains WHERE id = ?", (domain_id,)).fetchone()
    return _domain(row) if row else None


def list_domains(account_id: str) -> list[Domain]:
    with get_database().read() as conn:
        rows = conn.execute(
            """
            SELECT * FROM domains WHERE account_id = ?
             ORDER BY CASE last_status WHEN 'fail' THEN 0 WHEN 'warn' THEN 1 ELSE 2 END,
                      COALESCE(last_score, 101), domain
            """,
            (account_id,),
        ).fetchall()
    return [_domain(row) for row in rows]


def update_domain_settings(
    account_id: str,
    domain_id: str,
    *,
    label: str,
    selectors: list[str],
    alert_email: bool,
    webhook_url: str,
) -> bool:
    with get_database().connect() as conn:
        current = conn.execute(
            "SELECT webhook_secret, webhook_url FROM domains WHERE id = ? AND account_id = ?",
            (domain_id, account_id),
        ).fetchone()
        if current is None:
            return False
        secret = current["webhook_secret"]
        if webhook_url and (not secret or webhook_url != current["webhook_url"]):
            secret = crypto.new_token()
        if not webhook_url:
            secret = ""
        conn.execute(
            """
            UPDATE domains SET label = ?, selectors = ?, alert_email = ?, webhook_url = ?, webhook_secret = ?
             WHERE id = ? AND account_id = ?
            """,
            (
                label.strip()[:80],
                _dumps(selectors),
                int(alert_email),
                webhook_url,
                secret,
                domain_id,
                account_id,
            ),
        )
    return True


def delete_domain(account_id: str, domain_id: str) -> bool:
    with get_database().connect() as conn:
        cursor = conn.execute(
            "DELETE FROM domains WHERE id = ? AND account_id = ?", (domain_id, account_id)
        )
        if cursor.rowcount:
            _event(conn, account_id, "domain.removed", domain_id)
    return bool(cursor.rowcount)


def request_check_now(account_id: str, domain_id: str) -> bool:
    with get_database().connect() as conn:
        cursor = conn.execute(
            "UPDATE domains SET next_check_at = ? WHERE id = ? AND account_id = ?",
            (iso(utcnow()), domain_id, account_id),
        )
    return bool(cursor.rowcount)


def claim_due_domains(*, limit: int, lease_seconds: int = 300) -> list[Domain]:
    """Lease up to ``limit`` due domains so concurrent workers never double-check one."""
    now = utcnow()
    lease_until = iso(now + timedelta(seconds=lease_seconds))
    with get_database().connect() as conn:
        rows = conn.execute(
            """
            SELECT id FROM domains
             WHERE next_check_at <= ? AND (lease_until IS NULL OR lease_until <= ?)
             ORDER BY next_check_at LIMIT ?
            """,
            (iso(now), iso(now), limit),
        ).fetchall()
        ids = [row["id"] for row in rows]
        for domain_id in ids:
            conn.execute("UPDATE domains SET lease_until = ? WHERE id = ?", (lease_until, domain_id))
        if not ids:
            return []
        placeholders = ",".join("?" for _ in ids)
        claimed = conn.execute(
            f"SELECT * FROM domains WHERE id IN ({placeholders})",  # noqa: S608 - placeholders only
            ids,
        ).fetchall()
    return [_domain(row) for row in claimed]


def claim_domain(domain_id: str, *, lease_seconds: int = 120) -> Domain | None:
    """Lease one domain for an immediate check; ``None`` if another worker holds it."""
    now = utcnow()
    with get_database().connect() as conn:
        cursor = conn.execute(
            """
            UPDATE domains SET lease_until = ?
             WHERE id = ? AND (lease_until IS NULL OR lease_until <= ?)
            """,
            (iso(now + timedelta(seconds=lease_seconds)), domain_id, iso(now)),
        )
        if not cursor.rowcount:
            return None
        row = conn.execute("SELECT * FROM domains WHERE id = ?", (domain_id,)).fetchone()
    return _domain(row) if row else None


def record_check(
    domain: Domain,
    *,
    result: dict[str, Any],
    statuses: dict[str, str],
    trigger: str,
    interval_hours: int,
    history_days: int,
) -> DomainCheck:
    now = utcnow()
    with get_database().connect() as conn:
        conn.execute(
            """
            UPDATE domains
               SET last_checked_at = ?, next_check_at = ?, lease_until = NULL,
                   last_score = ?, last_status = ?, last_result = ?,
                   consecutive_errors = 0, last_error = NULL
             WHERE id = ?
            """,
            (
                iso(now),
                iso(now + timedelta(hours=interval_hours)),
                result["score"],
                result["overall_status"],
                _dumps(result),
                domain.id,
            ),
        )
        cursor = conn.execute(
            """
            INSERT INTO domain_checks (domain_id, checked_at, score, overall_status, statuses, trigger)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (domain.id, iso(now), result["score"], result["overall_status"], _dumps(statuses), trigger),
        )
        check_id = cursor.lastrowid
        conn.execute(
            "DELETE FROM domain_checks WHERE domain_id = ? AND checked_at < ?",
            (domain.id, iso(now - timedelta(days=history_days))),
        )
        row = conn.execute("SELECT * FROM domain_checks WHERE id = ?", (check_id,)).fetchone()
    return _check(row)


def record_check_error(domain: Domain, error: str, *, retry_minutes: int = 30) -> None:
    now = utcnow()
    backoff = min(retry_minutes * (2 ** min(domain.consecutive_errors, 4)), 12 * 60)
    with get_database().connect() as conn:
        conn.execute(
            """
            UPDATE domains
               SET lease_until = NULL, next_check_at = ?, consecutive_errors = consecutive_errors + 1,
                   last_error = ?
             WHERE id = ?
            """,
            (iso(now + timedelta(minutes=backoff)), error[:300], domain.id),
        )


def release_lease(domain_id: str) -> None:
    with get_database().connect() as conn:
        conn.execute("UPDATE domains SET lease_until = NULL WHERE id = ?", (domain_id,))


def list_checks(account_id: str, domain_id: str, *, limit: int = 90) -> list[DomainCheck]:
    with get_database().read() as conn:
        rows = conn.execute(
            """
            SELECT c.* FROM domain_checks c JOIN domains d ON d.id = c.domain_id
             WHERE c.domain_id = ? AND d.account_id = ?
             ORDER BY c.checked_at DESC, c.id DESC LIMIT ?
            """,
            (domain_id, account_id, limit),
        ).fetchall()
    return [_check(row) for row in rows]


def reschedule_account_domains(account_id: str, interval_hours: int) -> None:
    """Pull every domain's next check forward when an upgrade shortens the cadence."""
    cutoff = iso(utcnow() + timedelta(hours=interval_hours))
    with get_database().connect() as conn:
        conn.execute(
            "UPDATE domains SET next_check_at = ? WHERE account_id = ? AND next_check_at > ?",
            (cutoff, account_id, cutoff),
        )


# ---------------------------------------------------------------------------
# Alerts
# ---------------------------------------------------------------------------


def create_alert(
    domain: Domain, *, severity: str, title: str, changes: list[dict[str, Any]]
) -> Alert:
    with get_database().connect() as conn:
        cursor = conn.execute(
            """
            INSERT INTO alerts (account_id, domain_id, domain, created_at, severity, title, changes)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (domain.account_id, domain.id, domain.domain, iso(utcnow()), severity, title, _dumps(changes)),
        )
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (cursor.lastrowid,)).fetchone()
    return _alert(row)


def mark_alert_delivery(alert_id: int, *, emailed: bool, webhook_status: str | None) -> None:
    with get_database().connect() as conn:
        conn.execute(
            "UPDATE alerts SET emailed_at = ?, webhook_status = ? WHERE id = ?",
            (iso(utcnow()) if emailed else None, webhook_status, alert_id),
        )


def list_alerts(account_id: str, *, domain_id: str | None = None, limit: int = 20) -> list[Alert]:
    query = "SELECT * FROM alerts WHERE account_id = ?"
    params: list[Any] = [account_id]
    if domain_id:
        query += " AND domain_id = ?"
        params.append(domain_id)
    query += " ORDER BY created_at DESC, id DESC LIMIT ?"
    params.append(limit)
    with get_database().read() as conn:
        rows = conn.execute(query, params).fetchall()
    return [_alert(row) for row in rows]


# ---------------------------------------------------------------------------
# DMARC uploads
# ---------------------------------------------------------------------------


def save_dmarc_upload(
    account_id: str,
    *,
    domain_id: str | None,
    policy_domain: str,
    summary: dict[str, Any],
    readiness: dict[str, Any],
    reports: list[dict[str, Any]],
) -> DmarcUpload:
    upload_id = str(uuid.uuid4())
    with get_database().connect() as conn:
        conn.execute(
            """
            INSERT INTO dmarc_uploads (
              id, account_id, domain_id, policy_domain, created_at, report_count, message_count,
              pass_rate, ready, current_policy, recommended_policy, window_start, window_end, result
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                upload_id,
                account_id,
                domain_id,
                policy_domain,
                iso(utcnow()),
                summary.get("report_count", 0),
                summary.get("total_messages", 0),
                summary.get("pass_rate", 0.0),
                int(bool(readiness.get("ready"))),
                readiness.get("current_policy", "none"),
                readiness.get("recommended_policy", "none"),
                summary.get("window_start", ""),
                summary.get("window_end", ""),
                _dumps({"summary": summary, "readiness": readiness, "reports": reports}),
            ),
        )
        row = conn.execute("SELECT * FROM dmarc_uploads WHERE id = ?", (upload_id,)).fetchone()
    return _upload(row)


def list_dmarc_uploads(
    account_id: str, *, domain_id: str | None = None, limit: int = 20
) -> list[DmarcUpload]:
    query = "SELECT * FROM dmarc_uploads WHERE account_id = ?"
    params: list[Any] = [account_id]
    if domain_id:
        query += " AND domain_id = ?"
        params.append(domain_id)
    query += " ORDER BY created_at DESC LIMIT ?"
    params.append(limit)
    with get_database().read() as conn:
        rows = conn.execute(query, params).fetchall()
    return [_upload(row) for row in rows]


def get_dmarc_upload(account_id: str, upload_id: str) -> DmarcUpload | None:
    with get_database().read() as conn:
        row = conn.execute(
            "SELECT * FROM dmarc_uploads WHERE id = ? AND account_id = ?", (upload_id, account_id)
        ).fetchone()
    return _upload(row) if row else None


# ---------------------------------------------------------------------------
# Stripe idempotency and account events
# ---------------------------------------------------------------------------


def claim_stripe_event(event_id: str, event_type: str) -> bool:
    """Record an event id; ``False`` if it was already processed."""
    try:
        with get_database().connect() as conn:
            conn.execute(
                "INSERT INTO stripe_events (id, type, received_at) VALUES (?, ?, ?)",
                (event_id, event_type, iso(utcnow())),
            )
    except sqlite3.IntegrityError:
        return False
    return True


def release_stripe_event(event_id: str) -> None:
    with get_database().connect() as conn:
        conn.execute("DELETE FROM stripe_events WHERE id = ?", (event_id,))


def _event(conn: sqlite3.Connection, account_id: str, kind: str, detail: str = "") -> None:
    conn.execute(
        "INSERT INTO account_events (account_id, created_at, kind, detail) VALUES (?, ?, ?, ?)",
        (account_id, iso(utcnow()), kind, detail[:300]),
    )


def record_event(account_id: str, kind: str, detail: str = "") -> None:
    with get_database().connect() as conn:
        _event(conn, account_id, kind, detail)


def list_events(account_id: str, *, limit: int = 20) -> list[dict[str, str]]:
    with get_database().read() as conn:
        rows = conn.execute(
            "SELECT created_at, kind, detail FROM account_events WHERE account_id = ? "
            "ORDER BY id DESC LIMIT ?",
            (account_id, limit),
        ).fetchall()
    return [dict(row) for row in rows]


def export_account(account_id: str) -> dict[str, Any]:
    """Everything stored about an account, for a data-portability download."""
    account = get_account(account_id)
    if account is None:
        return {}
    return {
        "account": {
            "email": account.email,
            "name": account.name,
            "plan": account.plan_key,
            "created_at": account.created_at,
            "email_verified_at": account.email_verified_at,
            "subscription_status": account.subscription_status,
        },
        "domains": [
            {
                "domain": d.domain,
                "label": d.label,
                "selectors": d.selectors,
                "last_score": d.last_score,
                "last_status": d.last_status,
                "last_checked_at": d.last_checked_at,
                "history": [
                    {"checked_at": c.checked_at, "score": c.score, "status": c.overall_status}
                    for c in list_checks(account_id, d.id, limit=1000)
                ],
            }
            for d in list_domains(account_id)
        ],
        "alerts": [
            {"created_at": a.created_at, "domain": a.domain, "title": a.title, "changes": a.changes}
            for a in list_alerts(account_id, limit=1000)
        ],
        "dmarc_uploads": [
            {
                "created_at": u.created_at,
                "policy_domain": u.policy_domain,
                "messages": u.message_count,
                "pass_rate": u.pass_rate,
                "ready": u.ready,
            }
            for u in list_dmarc_uploads(account_id, limit=1000)
        ],
        "api_keys": [
            {"name": k.name, "prefix": k.prefix, "created_at": k.created_at, "revoked_at": k.revoked_at}
            for k in list_api_keys(account_id)
        ],
        "events": list_events(account_id, limit=1000),
    }
