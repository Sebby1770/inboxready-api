"""SQLite persistence for accounts, monitored domains, and billing state.

SQLite in WAL mode comfortably serves a single-instance deployment with a
persistent disk (Render, Fly, a VPS). Each operation opens a short-lived
connection, so the module is safe to use from request threads, the scheduler
thread pool, and background tasks at the same time.

Migrations are append-only: add a new entry to :data:`MIGRATIONS`, never edit
an old one. The applied version is recorded in ``schema_version``.
"""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from inboxready_api.settings import get_settings

MIGRATIONS: tuple[str, ...] = (
    # 1 — accounts, sessions, one-time tokens, API keys, usage, domains,
    # check history, alerts, DMARC uploads, Stripe idempotency, account events.
    """
    CREATE TABLE accounts (
      id TEXT PRIMARY KEY,
      email TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL DEFAULT '',
      password_hash TEXT NOT NULL,
      plan TEXT NOT NULL DEFAULT 'free',
      email_verified_at TEXT,
      stripe_customer_id TEXT UNIQUE,
      stripe_subscription_id TEXT,
      subscription_status TEXT,
      current_period_end TEXT,
      alert_emails_enabled INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      last_login_at TEXT
    );

    CREATE TABLE sessions (
      id_hash TEXT PRIMARY KEY,
      account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
      csrf_token TEXT NOT NULL,
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      last_seen_at TEXT NOT NULL
    );
    CREATE INDEX sessions_account ON sessions(account_id);

    CREATE TABLE tokens (
      token_hash TEXT PRIMARY KEY,
      account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
      purpose TEXT NOT NULL CHECK (purpose IN ('verify_email', 'reset_password')),
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      used_at TEXT
    );
    CREATE INDEX tokens_account ON tokens(account_id, purpose);

    CREATE TABLE api_keys (
      id TEXT PRIMARY KEY,
      account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      prefix TEXT NOT NULL,
      key_hash TEXT NOT NULL UNIQUE,
      created_at TEXT NOT NULL,
      last_used_at TEXT,
      revoked_at TEXT
    );
    CREATE INDEX api_keys_account ON api_keys(account_id);

    CREATE TABLE usage_counters (
      account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
      period TEXT NOT NULL,
      metric TEXT NOT NULL,
      units INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY (account_id, period, metric)
    );

    CREATE TABLE domains (
      id TEXT PRIMARY KEY,
      account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
      domain TEXT NOT NULL,
      label TEXT NOT NULL DEFAULT '',
      selectors TEXT NOT NULL DEFAULT '[]',
      alert_email INTEGER NOT NULL DEFAULT 1,
      webhook_url TEXT NOT NULL DEFAULT '',
      webhook_secret TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      last_checked_at TEXT,
      next_check_at TEXT NOT NULL,
      lease_until TEXT,
      last_score INTEGER,
      last_status TEXT,
      last_result TEXT,
      consecutive_errors INTEGER NOT NULL DEFAULT 0,
      last_error TEXT,
      UNIQUE (account_id, domain)
    );
    CREATE INDEX domains_due ON domains(next_check_at);

    CREATE TABLE domain_checks (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      domain_id TEXT NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
      checked_at TEXT NOT NULL,
      score INTEGER NOT NULL,
      overall_status TEXT NOT NULL,
      statuses TEXT NOT NULL,
      trigger TEXT NOT NULL
    );
    CREATE INDEX domain_checks_domain ON domain_checks(domain_id, checked_at);

    CREATE TABLE alerts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
      domain_id TEXT REFERENCES domains(id) ON DELETE CASCADE,
      domain TEXT NOT NULL,
      created_at TEXT NOT NULL,
      severity TEXT NOT NULL,
      title TEXT NOT NULL,
      changes TEXT NOT NULL,
      emailed_at TEXT,
      webhook_status TEXT
    );
    CREATE INDEX alerts_account ON alerts(account_id, created_at);

    CREATE TABLE dmarc_uploads (
      id TEXT PRIMARY KEY,
      account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
      domain_id TEXT REFERENCES domains(id) ON DELETE SET NULL,
      policy_domain TEXT NOT NULL,
      created_at TEXT NOT NULL,
      report_count INTEGER NOT NULL,
      message_count INTEGER NOT NULL,
      pass_rate REAL NOT NULL,
      ready INTEGER NOT NULL,
      current_policy TEXT NOT NULL,
      recommended_policy TEXT NOT NULL,
      window_start TEXT NOT NULL DEFAULT '',
      window_end TEXT NOT NULL DEFAULT '',
      result TEXT NOT NULL
    );
    CREATE INDEX dmarc_uploads_account ON dmarc_uploads(account_id, created_at);

    CREATE TABLE stripe_events (
      id TEXT PRIMARY KEY,
      type TEXT NOT NULL,
      received_at TEXT NOT NULL
    );

    CREATE TABLE account_events (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
      created_at TEXT NOT NULL,
      kind TEXT NOT NULL,
      detail TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX account_events_account ON account_events(account_id, created_at);
    """,
)


class Database:
    def __init__(self, path: str) -> None:
        self.path = path
        self._migrated = False
        self._lock = threading.Lock()

    def _open(self) -> sqlite3.Connection:
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.path, timeout=15.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 15000")
        return conn

    def migrate(self) -> None:
        with self._lock:
            if self._migrated:
                return
            conn = self._open()
            try:
                conn.execute("PRAGMA journal_mode = WAL")
                conn.execute("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)")
                row = conn.execute("SELECT MAX(version) AS v FROM schema_version").fetchone()
                current = int(row["v"] or 0)
                for index, script in enumerate(MIGRATIONS, start=1):
                    if index <= current:
                        continue
                    conn.execute("BEGIN IMMEDIATE")
                    try:
                        for statement in _statements(script):
                            conn.execute(statement)
                        conn.execute("INSERT INTO schema_version (version) VALUES (?)", (index,))
                        conn.execute("COMMIT")
                    except Exception:
                        conn.execute("ROLLBACK")
                        raise
            finally:
                conn.close()
            self._migrated = True

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        """A connection with an open transaction, committed on success."""
        self.migrate()
        conn = self._open()
        try:
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    @contextmanager
    def read(self) -> Iterator[sqlite3.Connection]:
        self.migrate()
        conn = self._open()
        try:
            yield conn
        finally:
            conn.close()


def _statements(script: str) -> list[str]:
    return [part.strip() for part in script.split(";") if part.strip()]


_databases: dict[str, Database] = {}
_databases_lock = threading.Lock()


def get_database() -> Database:
    """The database for the current settings (tests swap the path freely)."""
    path = get_settings().database_path
    with _databases_lock:
        database = _databases.get(path)
        if database is None:
            database = Database(path)
            _databases[path] = database
        return database
