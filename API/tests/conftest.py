"""Shared fixtures for the site test suites."""

from __future__ import annotations

import os
import tempfile

# Isolate the account database and outbound mail before the app is imported.
_TEST_DIR = tempfile.mkdtemp(prefix="inboxready-tests-")
os.environ.setdefault("INBOXREADY_DATABASE_PATH", os.path.join(_TEST_DIR, "inboxready.db"))
os.environ.setdefault("INBOXREADY_MAIL_BACKEND", "memory")
os.environ.setdefault("INBOXREADY_MONITOR_SCHEDULER_ENABLED", "false")
os.environ.setdefault("INBOXREADY_ANONYMOUS_DAILY_LIMIT", "0")

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from inboxready_api.main import app  # noqa: E402
from inboxready_api.settings import get_settings  # noqa: E402


@pytest.fixture(scope="session")
def client() -> TestClient:
    return TestClient(app)


@pytest.fixture
def configured(monkeypatch):
    """Rebuild the cached Settings with the given INBOXREADY_* overrides."""

    def _apply(**env: str) -> None:
        get_settings.cache_clear()
        for key, value in env.items():
            monkeypatch.setenv(f"INBOXREADY_{key.upper()}", value)
        get_settings.cache_clear()

    yield _apply
    get_settings.cache_clear()
