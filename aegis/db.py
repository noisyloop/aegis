"""SQLite storage. One connection guarded by an RLock; transactions are explicit."""
import json
import sqlite3
import threading
from contextlib import contextmanager

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, pw_hash TEXT NOT NULL,
  role TEXT NOT NULL, disabled INTEGER NOT NULL DEFAULT 0, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS tokens(
  hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS hosts(
  id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, token_hash TEXT NOT NULL,
  created REAL NOT NULL, last_seen REAL, shirudo_status TEXT, upatches TEXT, sysinfo TEXT);
CREATE TABLE IF NOT EXISTS metrics(
  host_id INTEGER NOT NULL REFERENCES hosts(id), ts REAL NOT NULL,
  cpu REAL, mem REAL, net_rx REAL, net_tx REAL, load1 REAL);
CREATE INDEX IF NOT EXISTS metrics_host_ts ON metrics(host_id, ts);
CREATE TABLE IF NOT EXISTS findings(
  id INTEGER PRIMARY KEY, host_id INTEGER, ts REAL NOT NULL, source TEXT NOT NULL,
  kind TEXT NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL, detail TEXT,
  cve TEXT, dedupe_key TEXT, status TEXT NOT NULL DEFAULT 'open');
CREATE UNIQUE INDEX IF NOT EXISTS findings_dedupe ON findings(dedupe_key) WHERE status='open' AND dedupe_key IS NOT NULL;
CREATE TABLE IF NOT EXISTS shields(
  id INTEGER PRIMARY KEY, finding_id INTEGER, name TEXT NOT NULL, state TEXT NOT NULL,
  origin TEXT NOT NULL, rationale TEXT, source_c TEXT, upatch BLOB, unload BLOB,
  artifact_sha256 TEXT, created_by TEXT NOT NULL, created REAL NOT NULL, updated REAL NOT NULL);
CREATE TABLE IF NOT EXISTS validations(
  id INTEGER PRIMARY KEY, shield_id INTEGER NOT NULL REFERENCES shields(id),
  kind TEXT NOT NULL, passed INTEGER NOT NULL, artifact_sha256 TEXT NOT NULL,
  detail TEXT, actor TEXT NOT NULL, ts REAL NOT NULL);
CREATE TABLE IF NOT EXISTS approvals(
  id INTEGER PRIMARY KEY, shield_id INTEGER NOT NULL REFERENCES shields(id),
  decision TEXT NOT NULL, approver TEXT NOT NULL, comment TEXT,
  artifact_sha256 TEXT NOT NULL, ts REAL NOT NULL);
CREATE TABLE IF NOT EXISTS deployments(
  id INTEGER PRIMARY KEY, shield_id INTEGER NOT NULL REFERENCES shields(id),
  host_id INTEGER NOT NULL REFERENCES hosts(id), state TEXT NOT NULL,
  baseline TEXT, monitor_until REAL, reason TEXT, created REAL NOT NULL, updated REAL NOT NULL);
CREATE TABLE IF NOT EXISTS jobs(
  id INTEGER PRIMARY KEY, deployment_id INTEGER NOT NULL REFERENCES deployments(id),
  host_id INTEGER NOT NULL, kind TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'pending',
  result TEXT, created REAL NOT NULL, updated REAL NOT NULL);
CREATE TABLE IF NOT EXISTS alerts(
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL,
  detail TEXT, host_id INTEGER, acked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS audit(
  seq INTEGER PRIMARY KEY, ts REAL NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
  target TEXT, detail TEXT, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
"""


class DB:
    def __init__(self, path=":memory:"):
        self.conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        with self.lock:
            self.conn.execute("PRAGMA foreign_keys=ON")
            if path != ":memory:":
                self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.executescript(SCHEMA)

    def q(self, sql, args=()):
        with self.lock:
            return [dict(r) for r in self.conn.execute(sql, args)]

    def one(self, sql, args=()):
        rows = self.q(sql, args)
        return rows[0] if rows else None

    def x(self, sql, args=()):
        with self.lock:
            return self.conn.execute(sql, args).lastrowid

    @contextmanager
    def tx(self):
        with self.lock:
            nested = self.conn.in_transaction
            if not nested:
                self.conn.execute("BEGIN IMMEDIATE")
            try:
                yield self
            except BaseException:
                if not nested:
                    self.conn.execute("ROLLBACK")
                raise
            else:
                if not nested:
                    self.conn.execute("COMMIT")


def dumps(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)
