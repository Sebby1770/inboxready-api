"""Read-only public and private report journeys using an isolated database."""
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

from fastapi.testclient import TestClient
import pytest

from inboxready_api import main
from inboxready_api.models import AuditCheck, Recommendation
from inboxready_api.reports import example_audit, report_context, report_date
from inboxready_api.settings import Settings
from inboxready_api.storage import Storage


@pytest.fixture
def store(tmp_path, monkeypatch):
    settings = Settings(_env_file=None, database_path=str(tmp_path / "reports.sqlite3"))
    db = Storage(settings)
    db.init_schema()
    monkeypatch.setattr(main, "get_settings", lambda: settings)
    monkeypatch.setattr(main, "storage", lambda: db)
    return db


def signup(client, db, email):
    page = client.get("/signup")
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', page.text).group(1)
    response = client.post("/signup", data={"email": email, "password": "OnlyForThisTest123", "csrf_token": csrf})
    assert response.status_code == 200
    return db.get_account_by_email(email)


def test_public_sample_is_deterministic_and_free(store, monkeypatch):
    def unexpected(*args, **kwargs):
        pytest.fail("sample access must never call a live audit or debit quota")
    monkeypatch.setattr(main, "audit_domain", unexpected)
    monkeypatch.setattr(main, "enforce_demo_usage", unexpected)
    monkeypatch.setattr(main, "enforce_api_usage", unexpected)
    with TestClient(main.app) as client:
        for path in ("/", "/app"):
            assert 'href="/reports/example"' in client.get(path).text
        page = client.get("/reports/example")
        technical = client.get("/reports/example?view=technical")
        assert 'href="?view=technical#report-reader" aria-current="page"' in technical.text
        assert "Handling impersonation" in technical.text and "DMARC policy" in technical.text
        assert "Original findings and context" in technical.text
        assert 'data-view="summary"' in client.get("/reports/example?view=other").text
    assert page.status_code == 200
    assert "fictional records" in page.text
    assert "Previous score: 69/100" in page.text and "Score: 84/100" in page.text
    assert "DMARC policy: Failed -&gt; Review" in page.text
    assert "Check your own domain" in page.text
    with store.connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM rate_events").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0] == 0


def test_history_compares_only_preceding_same_tenant_and_domain(store, monkeypatch):
    # Same creation time exercises the deterministic insertion-order tiebreaker.
    monkeypatch.setattr("inboxready_api.storage.utc_now", lambda: "2026-11-16T00:00:00+00:00")
    with TestClient(main.app) as owner, TestClient(main.app) as other:
        account = signup(owner, store, "owner@example.com")
        outsider = signup(other, store, "other@example.com")

        def save(target, score, domain="acme.example"):
            audit = example_audit().model_copy(update={"domain": domain, "score": score})
            return store.log_audit(account_id=target.id, api_key_id=None, audit=audit)

        first = save(account, 60)
        save(outsider, 97)
        save(account, 95, "unrelated.example")
        middle = save(account, 72)
        save(account, 91)
        path = f"/dashboard/audit-history/{middle}/report"
        usage_before = store.count_monthly_usage(account.id)
        page = owner.get(path)
        assert page.status_code == 200
        assert page.headers["cache-control"] == "private, no-store"
        assert "noindex" in page.headers["x-robots-tag"]
        assert "Previous score: 60/100" in page.text and "Score: 72/100" in page.text
        assert "No protocol status changed." in page.text
        assert "First saved check" in owner.get(f"/dashboard/audit-history/{first}/report").text
        assert store.count_monthly_usage(account.id) == usage_before
        assert other.get(path).status_code == 404
        detailed = owner.get(path + "?view=technical")
        assert detailed.status_code == 200 and detailed.headers["cache-control"] == "private, no-store"
        assert 'data-view="technical"' in detailed.text
        assert other.get(path + "?view=technical").status_code == 404
        assert store.count_monthly_usage(account.id) == usage_before
        assert path in owner.get("/dashboard").text
    with TestClient(main.app) as anonymous:
        redirect = anonymous.get(path, follow_redirects=False)
        assert redirect.status_code == 303 and redirect.headers["location"] == f"/login?next={path}"


def test_dashboard_audit_returns_private_report_link_without_changing_json(store, monkeypatch):
    monkeypatch.setattr(main, "audit_domain", lambda *args: example_audit())
    with TestClient(main.app) as client:
        account = signup(client, store, "audit@example.com")
        page = client.get("/dashboard")
        csrf = re.search(r'name="csrf-token" content="([^"]+)"', page.text).group(1)
        response = client.post("/dashboard/audit", json={"domain": "acme.example"}, headers={"X-CSRF-Token": csrf})
        assert response.status_code == 200 and response.json()["score"] == 84
        path = response.headers["x-inboxready-report"]
        assert client.get(path).status_code == 200
        assert store.count_monthly_usage(account.id) == 1


def test_comparison_handles_changed_protocol_sets():
    old = example_audit()
    audit = old.model_copy(deep=True)
    del audit.checks["dkim"]
    audit.checks["new_protocol"] = AuditCheck(status="pass", summary="New check")
    context = report_context(audit, old, sample=False)
    assert ("DKIM signatures", "Passed", "Not checked") in context["changes"]
    assert ("NEW_PROTOCOL", "Not checked", "Passed") in context["changes"]


def test_report_dates_are_explicitly_utc_or_unavailable():
    assert report_date("2026-11-15T01:30:00+11:00") == "14 Nov 2026, 14:30 UTC"
    assert report_date("2026-11-15T01:30:00") == "15 Nov 2026, 01:30 UTC"
    assert report_date("unknown") == "Time unavailable"


def test_reader_counts_and_actions_match_the_snapshot():
    audit = example_audit()
    context = report_context(audit, None, sample=True)
    assert context["status_counts"] == {"pass": 4, "warn": 1, "fail": 0, "info": 2}
    assert context["verdict"] == "A few settings are worth a look."
    assert "Review how impersonation is handled" in context["brief"]
    assert report_context(example_audit(baseline=True), None, sample=True)["verdict"] == "Important settings need attention."
    future = audit.model_copy(update={"score": 95, "overall_status": "pass", "recommendations": [
        Recommendation(code="future-setting", severity="low", message="Review new setting.", details="Ask your provider.")
    ]})
    context = report_context(future, None, sample=False)
    assert context["verdict"] == "No major setup issues stood out."
    assert "Review new setting. Ask your provider." in context["brief"]


def test_paid_client_link_journey(store):
    with TestClient(main.app) as owner, TestClient(main.app) as outsider, TestClient(main.app) as reader:
        account = signup(owner, store, "agency@example.com")
        other = signup(outsider, store, "otheragency@example.com")
        store.update_billing(account_id=other.id, plan="pro")
        store.log_audit(account_id=account.id, api_key_id=None, audit=example_audit(baseline=True))
        audit_id = store.log_audit(account_id=account.id, api_key_id=None, audit=example_audit())
        path = f"/dashboard/audit-history/{audit_id}"
        usage_before = store.count_monthly_usage(account.id)
        private = owner.get(path + "/report")
        csrf = {"csrf_token": re.search(r'name="csrf-token" content="([^"]+)"', private.text)[1]}
        other_csrf = {"csrf_token": re.search(r'name="csrf-token" content="([^"]+)"', outsider.get("/dashboard").text)[1]}
        assert "Review Starter" in private.text
        assert owner.post(path + "/share", data=csrf).status_code == 403
        assert reader.post(path + "/share").status_code == 401
        store.update_billing(account_id=account.id, plan="starter")
        assert "Create client link" in owner.get(path + "/report").text
        assert outsider.post(path + "/share", data=other_csrf).status_code == 404
        assert owner.post(path + "/share").status_code == 403
        issued = owner.post(path + "/share", data=csrf)
        assert issued.status_code == 200
        url = re.search(r'id="client-report-url" type="url" value="([^"]+)"', issued.text)[1]
        assert url.startswith("http://127.0.0.1:8000/reports/shared/")
        public = urlsplit(url).path
        assert url in owner.post(path + "/share", data=csrf).text
        share_id = re.search(r'name="share_id" value="([^"]+)"', issued.text)[1]
        outsider.post(path + "/share/revoke", data={**other_csrf, "share_id": share_id})
        assert owner.post(path + "/share/revoke", data={"share_id": share_id}).status_code == 403

        for view in ("summary", "technical"):
            page = reader.get(public, params={"view": view})
            assert page.status_code == 200 and 'data-view="' + view + '"' in page.text
            assert "acme.example" in page.text and "Score: 84/100" in page.text
            assert "DMARC policy" in page.text and "DNS" in page.text
            assert "Previous score" not in page.text and "Since the last check" not in page.text
            assert "/dashboard" not in page.text and account.email not in page.text
            assert audit_id not in page.text and "csrf" not in page.text
            assert public not in page.text
            assert page.headers["cache-control"] == "private, no-store"
            assert page.headers["referrer-policy"] == "no-referrer"
            assert "noindex" in page.headers["x-robots-tag"]
        assert store.count_monthly_usage(account.id) == usage_before
        assert reader.get(public + "x").status_code == 404
        assert reader.get(f"/reports/shared/{share_id}").status_code == 404
        revoked = owner.post(path + "/share/revoke", data={**csrf, "share_id": share_id})
        assert "Create client link" in revoked.text
        gone = reader.get(public)
        assert gone.status_code == 404 and "acme.example" not in gone.text
        assert "no-store" in gone.headers["cache-control"] and gone.headers["referrer-policy"] == "no-referrer"
        assert "Score: 84/100" in owner.get(path + "/report").text


def test_report_share_retry_expiry_downgrade_and_schema_upgrade(store):
    account, _, _ = store.create_account(email="clientlinks@example.com", plan="growth")
    audit_id = store.log_audit(account_id=account.id, api_key_id=None, audit=example_audit())
    # Simulate the existing database just before the additive migration.
    with store.connect() as conn:
        conn.execute("DROP TABLE report_shares")
    store.init_schema()
    issued_after = datetime.now(UTC)
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: store.create_report_share(account.id, audit_id), range(8)))
    assert all(results)
    share = store.active_report_share(account.id, audit_id)
    expires_at = datetime.fromisoformat(share.expires_at)
    assert issued_after + timedelta(days=7) <= expires_at <= datetime.now(UTC) + timedelta(days=7)
    with store.connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM report_shares").fetchone()[0] == 1
        conn.execute("UPDATE report_shares SET expires_at = '2000-01-01T00:00:00+00:00'")
    assert store.shared_audit(share.id) is None
    assert store.active_report_share(account.id, audit_id) is None
    assert store.create_report_share(account.id, audit_id)
    replacement = store.active_report_share(account.id, audit_id)
    assert replacement.id != share.id
    store.revoke_report_share(account.id, audit_id, share.id)
    assert store.shared_audit(replacement.id).domain == "acme.example"
    store.update_billing(account_id=account.id, plan="free")
    assert store.shared_audit(replacement.id) is None
    store.update_billing(account_id=account.id, plan="growth")
    assert store.shared_audit(replacement.id) is None
