import re
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from inboxready_api import main
from inboxready_api.monitor_import import parse_monitor_import
from inboxready_api.settings import Settings
from inboxready_api.storage import Storage


PATH = "/dashboard/monitors/import"


def test_csv_normalizes_domains_and_keeps_row_settings():
    source = (
        "\ufeffcadence,domain,expected_providers,selectors\r\n"
        'MONTHLY,https://Münich.example/path,"Mail, Inc.|Google",first|second\r\n'
        "weekly,known.example,,\r\n"
    )
    preview = parse_monitor_import(source, {"known.example"})
    assert not preview.errors
    assert [r.status for r in preview.rows] == ["Add to watchlist", "Already on watchlist"]
    monitor, = preview.additions
    assert monitor.domain == "xn--mnich-kva.example"
    assert monitor.cadence == "monthly"
    assert monitor.expected_providers == ["Mail, Inc.", "Google"]
    assert monitor.selectors == ["first", "second"]


@pytest.mark.parametrize("source", [
    "domain,unexpected\nexample.com,test",
    "domain,domain\nexample.com,example.org",
    "domain,cadence\na.example,daily",
    "domain,selectors\na.example,!invalid",
    "domain,cadence\na.example,monthly\na.example,weekly",
    'domain,cadence\n"example.com,monthly',
    "domain\n", "a.example,x", "a" * 65537,
    "\n".join(f"site-{n}.example" for n in range(101)),
])
def test_invalid_lists_cannot_be_confirmed(source):
    assert parse_monitor_import(source, set()).errors


def test_dashboard_import_previews_validates_and_commits_atomically(tmp_path, monkeypatch):
    store = Storage(Settings(database_path=str(tmp_path / "portfolio.sqlite")))
    monkeypatch.setattr(main, "storage", lambda: store)
    browser = TestClient(main.app)
    assert browser.get(PATH, follow_redirects=False).status_code == 303
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', browser.get("/signup").text)[1]
    dashboard = browser.post("/signup", data={
        "csrf_token": csrf, "email": "agency@example.com", "password": "Example-test-password123",
    })
    assert PATH in dashboard.text
    page = browser.get(PATH)
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', page.text)[1]
    store_account = store.get_account_by_email("agency@example.com")
    other = store.create_account(email="other@example.com")[0]
    store.create_monitor(account_id=other.id, domain="new.example", cadence="manual")
    store.create_monitor(account_id=store_account.id, domain="existing.example", cadence="monthly")
    data = {"source": "new.example\nhttps://NEW.example/\nexisting.example", "action": "preview", "csrf_token": csrf}
    preview = browser.post(PATH, data=data)
    assert "Repeated in list" in preview.text and "Already on watchlist" in preview.text
    assert "Add 1 monitor" in preview.text
    assert len(store.list_monitors(store_account.id)) == 1

    assert browser.post(PATH, data={**data, "csrf_token": ""}).status_code == 403
    invalid = browser.post(PATH, data={**data, "action": "import", "source": "extra.example\nbroken"})
    assert "Line 2" in invalid.text
    assert len(store.list_monitors(store_account.id)) == 1
    for expected_message in ["Imported 1 new monitor.", "Imported 0 new monitors."]:
        result = browser.post(PATH, data={**data, "action": "import"})
        assert expected_message in result.text
    assert {m.domain: m.cadence for m in store.list_monitors(store_account.id)} == {
        "new.example": "weekly", "existing.example": "monthly",
    }
    assert store.list_monitors(other.id)[0].cadence == "manual"
    assert store.audit_history(store_account).usage.audits_used == 0


def test_two_imports_can_add_each_domain_once(tmp_path):
    store = Storage(Settings(database_path=str(tmp_path / "concurrent.sqlite")))
    account = store.create_account(email="agency@example.com")[0]
    entries = parse_monitor_import("one.example\ntwo.example", set()).additions
    with ThreadPoolExecutor(max_workers=2) as workers:
        results = list(workers.map(lambda _: store.import_monitors(account.id, entries), range(2)))
    assert sorted(map(len, results)) == [0, 2]
