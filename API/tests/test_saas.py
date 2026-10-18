"""Accounts, sessions, monitoring, metering, and billing (v1.0).

Every test gets a fresh database and a fresh cookie jar, and no test touches
real DNS: the audit engine is replaced with a programmable fake.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from inboxready_api.main import app
from inboxready_api.models import AuditCheck, DomainAuditResponse
from inboxready_api.saas import auth, billing, mailer, monitoring, store
from inboxready_api.saas.db import get_database
from inboxready_api.security import anonymous_daily_limiter, rate_limiter
from inboxready_api.settings import get_settings
from test_dmarc_reports import record_xml, report_xml

PASSWORD = "correct horse battery"


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


class FakeDns:
    """Programmable stand-in for the audit engine, keyed by domain."""

    def __init__(self) -> None:
        self.statuses: dict[str, dict[str, str]] = {}
        self.calls: list[str] = []

    def set(self, domain: str, **statuses: str) -> None:
        self.statuses[domain] = statuses

    def __call__(self, request, settings) -> DomainAuditResponse:  # noqa: ANN001
        self.calls.append(request.domain)
        statuses = self.statuses.get(
            request.domain, {"mx": "pass", "spf": "pass", "dmarc": "pass", "dkim": "pass"}
        )
        checks = {key: AuditCheck(status=value, summary=f"{key} is {value}") for key, value in statuses.items()}
        worst = "fail" if "fail" in statuses.values() else ("warn" if "warn" in statuses.values() else "pass")
        score = 100 - 30 * list(statuses.values()).count("fail") - 10 * list(statuses.values()).count("warn")
        return DomainAuditResponse(
            domain=request.domain,
            score=max(0, score),
            overall_status=worst,
            checked_at="2026-10-19T00:00:00+00:00",
            providers=[],
            checks=checks,
            recommendations=[],
            references=[],
        )


@pytest.fixture(autouse=True)
def fresh_state(monkeypatch, tmp_path):
    get_settings.cache_clear()
    monkeypatch.setenv("INBOXREADY_DATABASE_PATH", str(tmp_path / "saas.db"))
    monkeypatch.setenv("INBOXREADY_MAIL_BACKEND", "memory")
    monkeypatch.setenv("INBOXREADY_API_KEYS", "")
    monkeypatch.setenv("INBOXREADY_REQUIRE_API_KEY", "false")
    monkeypatch.setenv("INBOXREADY_RATE_LIMIT_PER_MINUTE", "600")
    monkeypatch.setenv("INBOXREADY_ANONYMOUS_RATE_LIMIT_PER_MINUTE", "600")
    monkeypatch.setenv("INBOXREADY_CACHE_TTL_SECONDS", "0")
    for name in (
        "STRIPE_SECRET_KEY",
        "STRIPE_WEBHOOK_SECRET",
        "STRIPE_PRICE_STARTER",
        "STRIPE_PRICE_GROWTH",
        "STRIPE_PRICE_PRO",
    ):
        monkeypatch.delenv(f"INBOXREADY_{name}", raising=False)
    get_settings.cache_clear()
    mailer.clear_outbox()
    rate_limiter.clear()
    anonymous_daily_limiter.clear()
    for limiter in (
        auth.login_ip_limiter,
        auth.login_email_limiter,
        auth.signup_ip_limiter,
        auth.email_send_limiter,
        auth.action_limiter,
    ):
        limiter.clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def dns(monkeypatch) -> FakeDns:
    fake = FakeDns()
    monkeypatch.setattr(monitoring, "audit_domain", fake)
    monkeypatch.setattr("inboxready_api.main.audit_domain", fake)
    return fake


@pytest.fixture
def browser() -> TestClient:
    return TestClient(app)


def csrf_from(html: str) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match, "page has no CSRF token"
    return match.group(1)


def sign_up(browser: TestClient, email: str = "ada@example.com", **extra: str):
    token = csrf_from(browser.get("/signup").text)
    data = {"email": email, "password": PASSWORD, "accept_terms": "1", "csrf_token": token}
    data.update(extra)
    return browser.post("/signup", data=data, follow_redirects=False)


def signed_in(email: str = "ada@example.com") -> TestClient:
    browser = TestClient(app)
    response = sign_up(browser, email)
    assert response.status_code == 303, response.text
    return browser


def dashboard_csrf(browser: TestClient) -> str:
    return csrf_from(browser.get("/dashboard").text)


def verify_latest_email(browser: TestClient) -> None:
    message = mailer.OUTBOX[-1]
    token = re.search(r"verify-email\?token=([\w-]+)", message.text).group(1)
    assert browser.get(f"/verify-email?token={token}", follow_redirects=False).status_code == 303


# ---------------------------------------------------------------------------
# Sign-up, sign-in, sessions, CSRF
# ---------------------------------------------------------------------------


def test_signup_creates_account_session_and_sends_verification(browser) -> None:
    response = sign_up(browser)
    assert response.status_code == 303
    assert response.headers["location"] == "/dashboard?notice=welcome"
    cookie = response.headers["set-cookie"]
    assert auth.SESSION_COOKIE in cookie and "HttpOnly" in cookie and "samesite=lax" in cookie.lower()

    page = browser.get("/dashboard")
    assert page.status_code == 200
    assert "Add your first domain" in page.text
    assert page.headers["cache-control"] == "no-store"
    assert any("Confirm your InboxReady" in m.subject for m in mailer.OUTBOX)


def test_signup_without_csrf_token_is_rejected(browser) -> None:
    browser.get("/signup")
    response = browser.post(
        "/signup",
        data={"email": "x@example.com", "password": PASSWORD, "accept_terms": "1"},
        follow_redirects=False,
    )
    assert response.status_code == 403
    assert store.get_account_by_email("x@example.com") is None


def test_cross_origin_post_is_rejected(browser) -> None:
    token = csrf_from(browser.get("/signup").text)
    response = browser.post(
        "/signup",
        data={"email": "x@example.com", "password": PASSWORD, "accept_terms": "1", "csrf_token": token},
        headers={"Origin": "https://evil.example"},
        follow_redirects=False,
    )
    assert response.status_code == 403


@pytest.mark.parametrize(
    ("email", "password", "expected"),
    [
        ("not-an-email", PASSWORD, "valid email"),
        ("a@example.com", "short", "at least 10"),
        ("a@example.com", "aaaaaaaaaaaa", "repetitive"),
    ],
)
def test_signup_validation(browser, email, password, expected) -> None:
    token = csrf_from(browser.get("/signup").text)
    response = browser.post(
        "/signup",
        data={"email": email, "password": password, "accept_terms": "1", "csrf_token": token},
    )
    assert response.status_code == 400
    assert expected in response.text


def test_signup_requires_terms_and_rejects_duplicates(browser) -> None:
    token = csrf_from(browser.get("/signup").text)
    no_terms = browser.post(
        "/signup", data={"email": "a@example.com", "password": PASSWORD, "csrf_token": token}
    )
    assert no_terms.status_code == 400 and "accept the terms" in no_terms.text
    assert sign_up(browser, "a@example.com").status_code == 303
    duplicate = sign_up(TestClient(app), "A@Example.com")
    assert duplicate.status_code == 409


def test_paid_plan_signup_lands_on_billing(browser) -> None:
    response = sign_up(browser, plan="growth")
    assert response.headers["location"] == "/dashboard/billing?upgrade=growth"


def test_dashboard_requires_sign_in(browser) -> None:
    response = browser.get("/dashboard/settings", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/login?next=/dashboard/settings"


def test_login_logout_cycle(browser) -> None:
    signed_in()
    login_page = browser.get("/login")
    token = csrf_from(login_page.text)
    bad = browser.post("/login", data={"email": "ada@example.com", "password": "wrong-password", "csrf_token": token})
    assert bad.status_code == 401
    assert "do not match" in bad.text

    good = browser.post(
        "/login",
        data={"email": "ADA@example.com", "password": PASSWORD, "csrf_token": token, "next": "/dashboard/api"},
        follow_redirects=False,
    )
    assert good.status_code == 303 and good.headers["location"] == "/dashboard/api"

    out = browser.post("/logout", data={"csrf_token": dashboard_csrf(browser)}, follow_redirects=False)
    assert out.status_code == 303
    assert browser.get("/dashboard", follow_redirects=False).status_code == 303


def test_login_never_redirects_off_site(browser) -> None:
    signed_in()
    token = csrf_from(browser.get("/login").text)
    for target in ("https://evil.example", "//evil.example", "/\\evil.example"):
        response = browser.post(
            "/login",
            data={"email": "ada@example.com", "password": PASSWORD, "csrf_token": token, "next": target},
            follow_redirects=False,
        )
        assert response.headers["location"] == "/dashboard"


def test_login_is_throttled_per_email(browser) -> None:
    signed_in()
    token = csrf_from(browser.get("/login").text)
    statuses = [
        browser.post("/login", data={"email": "ada@example.com", "password": "nope-nope-nope", "csrf_token": token}).status_code
        for _ in range(11)
    ]
    assert statuses[-1] == 429


def test_signed_in_public_pages_are_never_shared_cached() -> None:
    browser = signed_in()
    page = browser.get("/pricing")
    assert page.headers["cache-control"] == "private, no-store"
    assert "Dashboard" in page.text
    anonymous = TestClient(app).get("/pricing")
    assert anonymous.headers["cache-control"].startswith("public")
    assert "Start free" in anonymous.text


def test_session_rows_store_only_a_hash(browser) -> None:
    sign_up(browser)
    raw = browser.cookies.get(auth.SESSION_COOKIE)
    with get_database().read() as conn:
        stored = [row["id_hash"] for row in conn.execute("SELECT id_hash FROM sessions")]
    assert raw not in stored
    assert hashlib.sha256(raw.encode()).hexdigest() in stored


# ---------------------------------------------------------------------------
# Email verification and password reset
# ---------------------------------------------------------------------------


def test_email_verification_link_marks_account_verified() -> None:
    browser = signed_in()
    verify_latest_email(browser)
    assert store.get_account_by_email("ada@example.com").email_verified
    # One-time: the same link cannot be replayed.
    token = re.search(r"token=([\w-]+)", [m for m in mailer.OUTBOX if "Confirm" in m.subject][-1].text).group(1)
    replay = browser.get(f"/verify-email?token={token}", follow_redirects=False)
    assert "verify-invalid" in replay.headers["location"]


def test_password_reset_flow_rotates_password_and_kills_sessions() -> None:
    victim_session = signed_in()
    browser = TestClient(app)
    token = csrf_from(browser.get("/forgot-password").text)
    sent = browser.post("/forgot-password", data={"email": "ada@example.com", "csrf_token": token})
    assert "Check your email" in sent.text
    unknown = browser.post("/forgot-password", data={"email": "nobody@example.com", "csrf_token": token})
    assert unknown.text.count("If an account exists") == sent.text.count("If an account exists")

    reset_mail = [m for m in mailer.OUTBOX if "Reset" in m.subject][-1]
    reset_token = re.search(r"reset-password\?token=([\w-]+)", reset_mail.text).group(1)
    form = browser.get(f"/reset-password?token={reset_token}")
    assert form.status_code == 200
    response = browser.post(
        "/reset-password",
        data={
            "token": reset_token,
            "password": "a brand new passphrase",
            "confirm": "a brand new passphrase",
            "csrf_token": csrf_from(form.text),
        },
        follow_redirects=False,
    )
    assert response.status_code == 303 and "password-reset" in response.headers["location"]
    assert victim_session.get("/dashboard", follow_redirects=False).status_code == 303
    assert store.authenticate("ada@example.com", "a brand new passphrase") is not None
    assert store.authenticate("ada@example.com", PASSWORD) is None
    # Tokens are single-use.
    assert browser.get(f"/reset-password?token={reset_token}", follow_redirects=False).status_code == 303


def test_tokens_expire() -> None:
    account = store.create_account(email="t@example.com", password=PASSWORD)
    raw = store.issue_token(account.id, "reset_password", ttl=timedelta(seconds=-1))
    assert store.peek_token(raw, "reset_password") is None
    assert store.consume_token(raw, "reset_password") is None


# ---------------------------------------------------------------------------
# Monitored domains, tenancy, plan limits
# ---------------------------------------------------------------------------


def add_domain(browser: TestClient, domain: str, **extra: str):
    data = {"domain": domain, "csrf_token": dashboard_csrf(browser)}
    data.update(extra)
    return browser.post("/dashboard/domains", data=data, follow_redirects=False)


def test_adding_a_domain_runs_the_first_check(dns) -> None:
    browser = signed_in()
    dns.set("example.com", mx="pass", spf="pass", dmarc="warn", dkim="pass")
    response = add_domain(browser, "https://Example.com/", label="Main site", selectors="google, s1")
    assert response.status_code == 303
    detail = browser.get(response.headers["location"])
    assert detail.status_code == 200
    assert "Main site" in detail.text and ">90<" in detail.text
    domain = store.list_domains(store.get_account_by_email("ada@example.com").id)[0]
    assert domain.domain == "example.com"
    assert domain.selectors == ["google", "s1"]
    assert domain.last_score == 90
    # The first check never alerts.
    assert store.list_alerts(domain.account_id) == []


def test_free_plan_domain_limit(dns) -> None:
    browser = signed_in()
    for name in ("a.example", "b.example", "c.example"):
        assert add_domain(browser, name).status_code == 303
    blocked = add_domain(browser, "d.example")
    assert blocked.status_code == 402
    assert "up to 3 domains" in blocked.text


def test_duplicate_and_invalid_domains(dns) -> None:
    browser = signed_in()
    assert add_domain(browser, "example.com").status_code == 303
    assert add_domain(browser, "example.com").status_code == 409
    assert add_domain(browser, "not a domain").status_code == 400


def test_accounts_cannot_see_each_others_domains(dns) -> None:
    alice = signed_in("alice@example.com")
    add_domain(alice, "alice.example")
    alice_domain = store.list_domains(store.get_account_by_email("alice@example.com").id)[0]

    mallory = signed_in("mallory@example.com")
    assert mallory.get(f"/dashboard/domains/{alice_domain.id}").status_code == 404
    token = dashboard_csrf(mallory)
    mallory.post(f"/dashboard/domains/{alice_domain.id}/delete", data={"csrf_token": token})
    mallory.post(
        f"/dashboard/domains/{alice_domain.id}/settings",
        data={"csrf_token": token, "label": "pwned"},
    )
    survivor = store.get_domain(alice_domain.account_id, alice_domain.id)
    assert survivor is not None and survivor.label == ""


def test_manual_check_is_throttled(dns) -> None:
    browser = signed_in()
    add_domain(browser, "example.com")
    domain = store.list_domains(store.get_account_by_email("ada@example.com").id)[0]
    token = dashboard_csrf(browser)
    first = browser.post(f"/dashboard/domains/{domain.id}/check", data={"csrf_token": token}, follow_redirects=False)
    second = browser.post(f"/dashboard/domains/{domain.id}/check", data={"csrf_token": token}, follow_redirects=False)
    assert "domain-checked" in first.headers["location"]
    assert "check-throttled" in second.headers["location"]


def test_webhooks_are_a_paid_feature(dns) -> None:
    browser = signed_in()
    add_domain(browser, "example.com")
    domain = store.list_domains(store.get_account_by_email("ada@example.com").id)[0]
    response = browser.post(
        f"/dashboard/domains/{domain.id}/settings",
        data={"csrf_token": dashboard_csrf(browser), "webhook_url": "https://hooks.example.com/x"},
    )
    assert response.status_code == 400
    assert "Growth and Pro" in response.text


# ---------------------------------------------------------------------------
# Monitoring: change detection, confirmation, alert delivery, leases
# ---------------------------------------------------------------------------


def make_monitored(dns: FakeDns, *, verified: bool = True) -> tuple[store.Account, store.Domain]:
    account = store.create_account(email="ops@example.com", password=PASSWORD)
    if verified:
        store.mark_email_verified(account.id)
    domain = store.add_domain(store.get_account(account.id), domain="example.com")
    monitoring.run_check(store.claim_domain(domain.id), trigger="created")
    return store.get_account(account.id), store.get_domain(account.id, domain.id)


def test_regression_is_confirmed_alerted_and_emailed(dns) -> None:
    account, domain = make_monitored(dns)
    mailer.clear_outbox()
    dns.set("example.com", mx="pass", spf="fail", dmarc="pass", dkim="pass")
    dns.calls.clear()
    monitoring.run_check(store.claim_domain(domain.id), trigger="scheduled")

    assert dns.calls == ["example.com", "example.com"], "a regression must be re-checked before alerting"
    alerts = store.list_alerts(account.id)
    assert len(alerts) == 1
    assert alerts[0].severity == "critical"
    assert alerts[0].title == "example.com: SPF is failing"
    assert alerts[0].changes[0]["before"] == "pass" and alerts[0].changes[0]["after"] == "fail"
    assert alerts[0].emailed_at
    assert mailer.OUTBOX[-1].to == "ops@example.com"
    assert "SPF" in mailer.OUTBOX[-1].subject

    dns.set("example.com", mx="pass", spf="pass", dmarc="pass", dkim="pass")
    monitoring.run_check(store.claim_domain(domain.id), trigger="scheduled")
    assert store.list_alerts(account.id)[0].severity == "resolved"


def test_transient_failure_that_clears_on_confirmation_does_not_alert(dns, monkeypatch) -> None:
    account, domain = make_monitored(dns)
    results = iter([("fail",), ("pass",)])
    original = dns.__call__

    def flaky(request, settings):
        (spf,) = next(results)
        dns.set("example.com", mx="pass", spf=spf, dmarc="pass", dkim="pass")
        return original(request, settings)

    monkeypatch.setattr(monitoring, "audit_domain", flaky)
    monitoring.run_check(store.claim_domain(domain.id), trigger="scheduled")
    assert store.list_alerts(account.id) == []


def test_unverified_accounts_get_alerts_in_app_but_not_by_email(dns) -> None:
    account, domain = make_monitored(dns, verified=False)
    mailer.clear_outbox()
    dns.set("example.com", mx="pass", spf="pass", dmarc="fail", dkim="pass")
    monitoring.run_check(store.claim_domain(domain.id), trigger="scheduled")
    alert = store.list_alerts(account.id)[0]
    assert alert.emailed_at is None
    assert mailer.OUTBOX == []


def test_check_errors_back_off_and_are_recorded(dns, monkeypatch) -> None:
    account, domain = make_monitored(dns)

    def broken(request, settings):
        raise TimeoutError("resolver timed out")

    monkeypatch.setattr(monitoring, "audit_domain", broken)
    assert monitoring.run_check(store.claim_domain(domain.id), trigger="scheduled") is None
    after = store.get_domain(account.id, domain.id)
    assert after.consecutive_errors == 1
    assert "TimeoutError" in after.last_error
    assert after.next_check_at > store.iso(store.utcnow())


def test_due_domains_are_leased_once(dns) -> None:
    account, domain = make_monitored(dns)
    with get_database().connect() as conn:
        conn.execute("UPDATE domains SET next_check_at = '2000-01-01T00:00:00+00:00'")
    first = store.claim_due_domains(limit=10)
    second = store.claim_due_domains(limit=10)
    assert [d.id for d in first] == [domain.id]
    assert second == []


def test_scheduler_tick_checks_due_domains(dns) -> None:
    import asyncio

    account, domain = make_monitored(dns)
    with get_database().connect() as conn:
        conn.execute("UPDATE domains SET next_check_at = '2000-01-01T00:00:00+00:00'")
    checked = asyncio.run(monitoring.MonitorScheduler().tick())
    assert checked == 1
    assert len(store.list_checks(account.id, domain.id)) == 2


def test_alert_webhook_is_signed(dns) -> None:
    account, domain = make_monitored(dns)
    store.update_billing(account.id, plan="growth", customer_id=None, subscription_id=None, status="active")
    store.update_domain_settings(
        account.id, domain.id, label="", selectors=[], alert_email=True, webhook_url="https://hooks.example.com/x"
    )
    domain = store.get_domain(account.id, domain.id)
    alert = store.create_alert(domain, severity="critical", title="t", changes=[])
    captured = {}

    class Client:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def post(self, url, content, headers):
            captured.update(url=url, body=content, headers=headers)

            class R:
                status_code = 204

            return R()

    import inboxready_api.saas.monitoring as mon

    original = mon.validate_webhook_target
    mon.validate_webhook_target = lambda url, allow_private_hosts: url
    try:
        status = monitoring.deliver_alert_webhook(
            alert, domain, dns(type("R", (), {"domain": "example.com"})(), None), link="https://x", client_factory=Client
        )
    finally:
        mon.validate_webhook_target = original
    assert status == "204"
    expected = "sha256=" + hmac.new(domain.webhook_secret.encode(), captured["body"], hashlib.sha256).hexdigest()
    assert captured["headers"]["X-InboxReady-Signature-256"] == expected
    assert json.loads(captured["body"])["event"] == "domain.alert"


# ---------------------------------------------------------------------------
# API keys and metering
# ---------------------------------------------------------------------------


def create_key(browser: TestClient) -> str:
    token = csrf_from(browser.get("/dashboard/api").text)
    page = browser.post("/dashboard/api/keys", data={"name": "CI", "csrf_token": token})
    assert page.status_code == 200
    match = re.search(r"<code>(ir_live_[\w-]+)</code>", page.text)
    assert match, "new key is shown once"
    return match.group(1)


def test_account_api_key_is_metered(dns) -> None:
    browser = signed_in()
    key = create_key(browser)
    api = TestClient(app)
    response = api.post("/v1/audits/email-domain", json={"domain": "example.com"}, headers={"X-API-Key": key})
    assert response.status_code == 200
    assert response.headers["X-Quota-Limit"] == "100"
    assert response.headers["X-Quota-Remaining"] == "99"
    bearer = api.post(
        "/v1/audits/batch",
        json={"domains": ["a.example", "b.example"]},
        headers={"Authorization": f"Bearer {key}"},
    )
    assert bearer.status_code == 200
    account = store.get_account_by_email("ada@example.com")
    assert store.usage(account.id, "api_audits") == 3


def test_quota_exhaustion_returns_402_and_consumes_nothing(dns) -> None:
    browser = signed_in()
    key = create_key(browser)
    account = store.get_account_by_email("ada@example.com")
    store.consume_quota(account.id, "api_audits", 100, 100)
    response = TestClient(app).post(
        "/v1/audits/email-domain", json={"domain": "example.com"}, headers={"X-API-Key": key}
    )
    assert response.status_code == 402
    assert "Upgrade" in response.json()["detail"]
    assert store.usage(account.id, "api_audits") == 100


def test_revoked_and_unknown_keys_are_rejected(dns) -> None:
    browser = signed_in()
    key = create_key(browser)
    account = store.get_account_by_email("ada@example.com")
    assert TestClient(app).get("/v1/account", headers={"X-API-Key": "ir_live_nope"}).status_code == 401
    store.revoke_api_key(account.id, store.list_api_keys(account.id)[0].id)
    assert TestClient(app).get("/v1/account", headers={"X-API-Key": key}).status_code == 401


def test_keys_are_stored_hashed(dns) -> None:
    browser = signed_in()
    key = create_key(browser)
    with get_database().read() as conn:
        rows = [dict(row) for row in conn.execute("SELECT * FROM api_keys")]
    assert key not in json.dumps(rows)


def test_account_and_domain_api(dns) -> None:
    browser = signed_in()
    key = create_key(browser)
    api = TestClient(app)
    headers = {"X-API-Key": key}
    assert api.get("/v1/account").status_code == 401
    overview = api.get("/v1/account", headers=headers).json()
    assert overview["plan"] == "free" and overview["limits"]["domains"] == 3

    created = api.post("/v1/domains", json={"domain": "Example.com", "label": "Acme"}, headers=headers)
    assert created.status_code == 201
    domain_id = created.json()["id"]
    assert api.post("/v1/domains", json={"domain": "example.com"}, headers=headers).status_code == 409
    detail = api.get(f"/v1/domains/{domain_id}", headers=headers).json()
    assert detail["domain"] == "example.com"
    assert detail["score"] == 100  # background first check ran
    assert api.get("/v1/domains", headers=headers).json()["count"] == 1
    assert api.delete(f"/v1/domains/{domain_id}", headers=headers).status_code == 204
    assert api.get(f"/v1/domains/{domain_id}", headers=headers).status_code == 404


def test_anonymous_daily_cap(monkeypatch, dns) -> None:
    monkeypatch.setenv("INBOXREADY_ANONYMOUS_DAILY_LIMIT", "2")
    get_settings.cache_clear()
    api = TestClient(app)
    codes = [api.post("/v1/audits/email-domain", json={"domain": "example.com"}).status_code for _ in range(3)]
    assert codes == [200, 200, 429]


# ---------------------------------------------------------------------------
# Billing
# ---------------------------------------------------------------------------

WEBHOOK_SECRET = "whsec_test_secret"


def stripe_env(monkeypatch) -> None:
    monkeypatch.setenv("INBOXREADY_STRIPE_SECRET_KEY", "sk_test_dummy")
    monkeypatch.setenv("INBOXREADY_STRIPE_WEBHOOK_SECRET", WEBHOOK_SECRET)
    monkeypatch.setenv("INBOXREADY_STRIPE_PRICE_STARTER", "price_starter")
    monkeypatch.setenv("INBOXREADY_STRIPE_PRICE_GROWTH", "price_growth")
    monkeypatch.setenv("INBOXREADY_STRIPE_PRICE_PRO", "price_pro")
    get_settings.cache_clear()


def signed_event(event: dict, *, secret: str = WEBHOOK_SECRET, timestamp: int | None = None) -> tuple[bytes, str]:
    body = json.dumps(event).encode()
    ts = timestamp or int(time.time())
    signature = hmac.new(secret.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
    return body, f"t={ts},v1={signature}"


def post_event(event: dict, **kwargs):
    body, header = signed_event(event, **kwargs)
    return TestClient(app).post(
        "/billing/webhook", content=body, headers={"Stripe-Signature": header, "Content-Type": "application/json"}
    )


def test_checkout_without_billing_configured(dns) -> None:
    browser = signed_in()
    token = csrf_from(browser.get("/dashboard/billing").text)
    response = browser.post(
        "/dashboard/billing/checkout", data={"plan": "starter", "csrf_token": token}, follow_redirects=False
    )
    assert "billing-unavailable" in response.headers["location"]


def test_checkout_redirects_to_stripe(monkeypatch, dns) -> None:
    stripe_env(monkeypatch)
    sent = {}

    def fake_post(settings, path, data, *, idempotency_key):
        sent.update(path=path, data=data, key=idempotency_key)
        return {"url": "https://checkout.stripe.com/c/pay/cs_test_123"}

    monkeypatch.setattr(billing, "_post", fake_post)
    browser = signed_in()
    page = browser.get("/dashboard/billing")
    assert "form-action 'self' https://checkout.stripe.com https://billing.stripe.com" in page.headers[
        "content-security-policy"
    ]
    response = browser.post(
        "/dashboard/billing/checkout", data={"plan": "growth", "csrf_token": csrf_from(page.text)}, follow_redirects=False
    )
    assert response.status_code == 303
    assert response.headers["location"].startswith("https://checkout.stripe.com/")
    account = store.get_account_by_email("ada@example.com")
    assert sent["data"]["line_items[0][price]"] == "price_growth"
    assert sent["data"]["client_reference_id"] == account.id
    assert sent["data"]["customer_email"] == "ada@example.com"


def test_webhook_rejects_bad_signatures(monkeypatch) -> None:
    stripe_env(monkeypatch)
    event = {"id": "evt_1", "type": "checkout.session.completed", "data": {"object": {}}}
    assert post_event(event, secret="whsec_wrong").status_code == 400
    assert post_event(event, timestamp=int(time.time()) - 3600).status_code == 400
    unsigned = TestClient(app).post("/billing/webhook", content=json.dumps(event))
    assert unsigned.status_code == 400


def test_webhook_upgrades_and_downgrades_the_plan(monkeypatch, dns) -> None:
    stripe_env(monkeypatch)
    account = store.create_account(email="buyer@example.com", password=PASSWORD)
    completed = {
        "id": "evt_checkout",
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "client_reference_id": account.id,
                "customer": "cus_123",
                "subscription": "sub_123",
                "payment_status": "paid",
                "metadata": {"account_id": account.id, "plan": "growth"},
            }
        },
    }
    assert post_event(completed).json() == {"received": "true"}
    upgraded = store.get_account(account.id)
    assert upgraded.plan_key == "growth" and upgraded.stripe_customer_id == "cus_123"
    assert post_event(completed).json()["duplicate"] == "true"

    updated = {
        "id": "evt_update",
        "type": "customer.subscription.updated",
        "data": {
            "object": {
                "id": "sub_123",
                "customer": "cus_123",
                "status": "active",
                "current_period_end": 1_800_000_000,
                "items": {"data": [{"price": {"id": "price_pro"}}]},
                "metadata": {},
            }
        },
    }
    post_event(updated)
    assert store.get_account(account.id).plan_key == "pro"

    deleted = dict(updated, id="evt_delete", type="customer.subscription.deleted")
    post_event(deleted)
    after = store.get_account(account.id)
    assert after.plan_key == "free" and after.subscription_status == "canceled"


def test_unpaid_checkout_does_not_upgrade(monkeypatch) -> None:
    stripe_env(monkeypatch)
    account = store.create_account(email="buyer@example.com", password=PASSWORD)
    post_event(
        {
            "id": "evt_unpaid",
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "client_reference_id": account.id,
                    "customer": "cus_9",
                    "payment_status": "unpaid",
                    "metadata": {"account_id": account.id, "plan": "pro"},
                }
            },
        }
    )
    assert store.get_account(account.id).plan_key == "free"


def test_unknown_price_never_grants_a_paid_plan(monkeypatch) -> None:
    stripe_env(monkeypatch)
    account = store.create_account(email="buyer@example.com", password=PASSWORD)
    store.set_customer_id(account.id, "cus_x")
    post_event(
        {
            "id": "evt_x",
            "type": "customer.subscription.updated",
            "data": {
                "object": {
                    "id": "sub_x",
                    "customer": "cus_x",
                    "status": "active",
                    "items": {"data": [{"price": {"id": "price_someone_elses"}}]},
                }
            },
        }
    )
    assert store.get_account(account.id).plan_key == "free"


# ---------------------------------------------------------------------------
# DMARC uploads, export, deletion
# ---------------------------------------------------------------------------


def test_dashboard_dmarc_upload_is_saved_and_metered(dns) -> None:
    browser = signed_in()
    add_domain(browser, "example.com")
    xml = report_xml(record_xml("192.0.2.10", 500) + record_xml("203.0.113.9", 3, dkim="fail", spf="fail"))
    token = csrf_from(browser.get("/dashboard/dmarc").text)
    response = browser.post(
        "/dashboard/dmarc",
        data={"csrf_token": token},
        files=[("files", ("google.xml", xml, "application/xml"))],
        follow_redirects=False,
    )
    assert response.status_code == 303
    detail = browser.get(response.headers["location"])
    assert detail.status_code == 200
    assert "503 messages" in detail.text
    assert "203.0.113.9" in detail.text
    account = store.get_account_by_email("ada@example.com")
    assert store.usage(account.id, "dmarc_files") == 1
    upload = store.list_dmarc_uploads(account.id)[0]
    assert upload.domain_id == store.list_domains(account.id)[0].id


def test_dmarc_upload_rejects_garbage(dns) -> None:
    browser = signed_in()
    token = csrf_from(browser.get("/dashboard/dmarc").text)
    response = browser.post(
        "/dashboard/dmarc",
        data={"csrf_token": token},
        files=[("files", ("x.xml", b"<not-a-report/>", "application/xml"))],
    )
    assert response.status_code == 422


def test_export_and_delete_account(dns) -> None:
    browser = signed_in()
    add_domain(browser, "example.com")
    exported = browser.get("/dashboard/settings/export.json")
    assert exported.status_code == 200
    assert exported.json()["domains"][0]["domain"] == "example.com"

    token = csrf_from(browser.get("/dashboard/settings").text)
    wrong = browser.post(
        "/dashboard/settings/delete", data={"password": PASSWORD, "confirm_text": "nope", "csrf_token": token}
    )
    assert wrong.status_code == 400
    gone = browser.post(
        "/dashboard/settings/delete",
        data={"password": PASSWORD, "confirm_text": "DELETE", "csrf_token": token},
        follow_redirects=False,
    )
    assert gone.status_code == 303
    assert store.get_account_by_email("ada@example.com") is None
    with get_database().read() as conn:
        assert conn.execute("SELECT COUNT(*) FROM domains").fetchone()[0] == 0


def test_change_password_requires_current_password(dns) -> None:
    browser = signed_in()
    token = csrf_from(browser.get("/dashboard/settings").text)
    wrong = browser.post(
        "/dashboard/settings/password",
        data={"current": "not-it-at-all", "password": "another long pass", "confirm": "another long pass", "csrf_token": token},
    )
    assert wrong.status_code == 400
    ok = browser.post(
        "/dashboard/settings/password",
        data={"current": PASSWORD, "password": "another long pass", "confirm": "another long pass", "csrf_token": token},
        follow_redirects=False,
    )
    assert ok.status_code == 303
    # The browser that changed it stays signed in on a fresh session.
    assert browser.get("/dashboard").status_code == 200


def test_admin_overview_is_hidden_from_customers(monkeypatch, dns) -> None:
    browser = signed_in()
    assert browser.get("/dashboard/admin").status_code == 404
    monkeypatch.setenv("INBOXREADY_ADMIN_EMAILS", "ada@example.com")
    get_settings.cache_clear()
    page = browser.get("/dashboard/admin")
    assert page.status_code == 200 and "Business overview" in page.text


# ---------------------------------------------------------------------------
# Pure helpers
# ---------------------------------------------------------------------------


def test_diff_results_classifies_changes() -> None:
    fake = FakeDns()
    fake.set("x.example", mx="pass", spf="pass", dmarc="warn")
    before = fake(type("R", (), {"domain": "x.example"})(), None).model_dump(mode="json")
    fake.set("x.example", mx="pass", spf="warn", dmarc="pass")
    after = fake(type("R", (), {"domain": "x.example"})(), None)
    diff = monitoring.diff_results(before, after)
    assert diff.severity == "warning"
    assert {c["check"]: c["direction"] for c in diff.changes} == {"spf": "worse", "dmarc": "better"}
    assert monitoring.diff_results(None, after).severity is None


def test_safe_next() -> None:
    assert auth.safe_next("/dashboard/api") == "/dashboard/api"
    for bad in ("https://evil", "//evil", "/\\evil", "javascript:alert(1)", "", None, "/x\nSet-Cookie:a=b"):
        assert auth.safe_next(bad) == "/dashboard"


def test_password_hashes_are_salted_scrypt() -> None:
    from inboxready_api.saas import crypto

    first, second = crypto.hash_password(PASSWORD), crypto.hash_password(PASSWORD)
    assert first != second and first.startswith("scrypt$")
    assert crypto.verify_password(PASSWORD, first)
    assert not crypto.verify_password("wrong", first)
    assert not crypto.verify_password(PASSWORD, "garbage")
