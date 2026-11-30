#!/usr/bin/env python3
"""Glasswally -> Aegis bridge: show Glasswally analyst-queue records as *advisory* Aegis findings.

Standard library only. It tails Glasswally's `analyst_queue.jsonl` (one JSON object per line, the
serialised `EnforcementAction`) and POSTs one finding per record to Aegis.

What it can do:   POST /api/login, then POST /api/findings. Nothing else. It never calls the shield,
                  deploy, rollback, host, user or approval endpoints, and it refuses to run unless the
                  account it logs in with has role `analyst` (not viewer, approver or admin).
What it never does: trigger any action. Findings are advisory; Aegis's approval gates are untouched.

Trust: every field of every record is untrusted data (account ids and evidence strings derive from API
traffic). Text is stripped of control/format characters and length-capped before it leaves this script;
the dashboard renders findings with textContent only. The canary token in InjectCanary records is a
watermarking secret and is deliberately NOT forwarded.

Idempotency: a byte-offset checkpoint (bound to the first line of the file, so rotation/truncation is
noticed) is advanced only after a record is posted, found to be a duplicate, or rejected as malformed.
If the checkpoint is lost, replaying is still safe while the earlier findings are open, because every
finding carries a stable dedupe key. Caveat: Aegis dedupes only against *open* findings, so after an
analyst resolves one and the checkpoint is lost, replay will reopen it.

Exit codes: 0 done, 2 configuration/authentication failure, 3 Aegis unreachable (one-shot mode).
"""
import argparse
import hashlib
import ipaddress
import json
import math
import os
import ssl
import sys
import time
import unicodedata
import urllib.error
import urllib.request
from urllib.parse import urlparse

MAX_LINE = 256 * 1024          # a legitimate record is < 2 KiB (review entries list <= 512 accounts)
MAX_RESPONSE = 1024 * 1024
MAX_ACCOUNTS_SHOWN = 20
MAX_EVIDENCE_SHOWN = 12
SOURCE_ACTIONS = ("InjectCanary", "FlagForReview")   # the only action types Glasswally writes to analyst_queue.jsonl
REQUIRED_ROLE = "analyst"


class Fatal(Exception):
    """Misconfiguration or authentication/authorisation failure: retrying will not help."""


class Transient(Exception):
    """Aegis unreachable or failing (network error, 5xx, 429): retry later, do not advance."""


class Rejected(Exception):
    """Aegis refused this one record (400/409): skip it so it cannot block the queue."""


class Malformed(ValueError):
    """A queue line that is not a valid Glasswally record."""


# ---- record -> finding ---------------------------------------------------------------------------
def clean(value, limit):
    """Untrusted text -> printable, single-line, length-capped. Removes control, format (e.g. bidi
    override), surrogate and unassigned characters."""
    s = "".join("?" if unicodedata.category(ch)[0] == "C" else ch for ch in str(value))
    return s if len(s) <= limit else s[: limit - 1] + "…"


def severity_for(score):
    """Glasswally's documented tiers (README: >=0.72 critical, >=0.55 high, >=0.35 medium), capped at
    `high`: the score is a model output (with a documented country uplift), and Aegis's `critical` is
    reserved for host-integrity events. The finding is advisory either way."""
    return "high" if score >= 0.55 else "medium" if score >= 0.35 else "low"


def _str_list(rec, key):
    v = rec.get(key)
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
        raise Malformed("%s must be a list of strings" % key)
    return v


def map_record(rec):
    """Return {title, severity, detail, kind, dedupe_key}, or None for an action type we do not bridge.
    Raises Malformed for a record that does not have the shape Glasswally writes."""
    if not isinstance(rec, dict):
        raise Malformed("record is not a JSON object")
    action = rec.get("action_type")
    if not isinstance(action, str):
        raise Malformed("action_type missing")
    if action not in SOURCE_ACTIONS:
        return None
    score = rec.get("composite_score")
    if isinstance(score, bool) or not isinstance(score, (int, float)) or not math.isfinite(score) or not 0 <= score <= 1:
        raise Malformed("composite_score must be a number in [0, 1]")
    account, cluster = rec.get("account_id"), rec.get("cluster_id")
    if account is not None and not isinstance(account, str):
        raise Malformed("account_id must be a string or null")
    if cluster is not None and (isinstance(cluster, bool) or not isinstance(cluster, int)):
        raise Malformed("cluster_id must be an integer or null")
    affected, evidence = _str_list(rec, "affected_accounts"), _str_list(rec, "evidence")
    reason, ts = rec.get("reason", ""), rec.get("timestamp", "")
    if not isinstance(reason, str) or not isinstance(ts, str):
        raise Malformed("reason/timestamp must be strings")

    if action == "InjectCanary":
        if not account:
            raise Malformed("InjectCanary without account_id")
        title = "Glasswally: response watermark injected for account %s" % clean(account, 64)
        identity = [action, account]
    else:
        if not affected:
            raise Malformed("FlagForReview without affected_accounts")
        title = "Glasswally: %d weakly-linked account%s flagged for review (cluster %s)" % (
            len(affected), "" if len(affected) == 1 else "s", "?" if cluster is None else cluster)
        identity = [action, cluster, sorted(set(affected))]
    # Stable across restarts and replays. The server namespaces it per user ("ext:<user>:...").
    key = "gw:%s:%s" % (action, hashlib.sha256(json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:40])

    shown = [clean(a, 64) for a in affected[:MAX_ACCOUNTS_SHOWN]]
    more = len(affected) - len(shown)
    lines = [
        "Source: Glasswally analyst queue. Advisory only; nothing has been or will be done in Aegis because of it.",
        "Scope: account-level LLM-API abuse signal, not a host event.",
        "Glasswally action recorded: %s" % action,
        "Glasswally score: %.4f (model score; severity here is capped at high)" % score,
        "Cluster: %s" % ("none" if cluster is None else cluster),
        "Accounts (%d): %s%s" % (len(affected), ", ".join(shown), " … +%d more" % more if more > 0 else ""),
        "Reason: %s" % clean(reason, 400),
        "Evidence: %s" % "; ".join(clean(e, 160) for e in evidence[:MAX_EVIDENCE_SHOWN]),
        "Glasswally timestamp: %s" % clean(ts, 40),
    ]
    return {"title": title, "severity": severity_for(score), "detail": "\n".join(lines)[:3900], "kind": "abuse", "dedupe_key": key}


# ---- Aegis client --------------------------------------------------------------------------------
def _is_loopback(host):
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class AegisClient:
    def __init__(self, url, username, password, ca=None, timeout=15, allow_insecure=False):
        u = urlparse(url)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise Fatal("server url must be http(s)://host[:port]")
        if u.scheme == "http" and not allow_insecure and not _is_loopback(u.hostname):
            raise Fatal("refusing cleartext http to %s: the bridge password and token would cross the network unprotected. "
                        "Use https, an ssh tunnel to loopback, or --allow-insecure-http for an isolated lab link" % u.hostname)
        self.url, self.username, self.password, self.timeout = url.rstrip("/"), username, password, timeout
        self.ctx = ssl.create_default_context(cafile=ca) if u.scheme == "https" else None
        self.token = None

    def _call(self, path, body, token=None):
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = "Bearer " + token
        req = urllib.request.Request(self.url + path, json.dumps(body).encode(), headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=self.ctx) as r:
                raw = r.read(MAX_RESPONSE)
                status = r.status
        except urllib.error.HTTPError as e:
            raw, status = e.read(MAX_RESPONSE), e.code
        except (urllib.error.URLError, OSError, ssl.SSLError) as e:
            raise Transient("cannot reach Aegis: %s" % getattr(e, "reason", e)) from e
        try:
            data = json.loads(raw)
        except ValueError:
            data = {}
        if not isinstance(data, dict):
            data = {}
        return status, data

    def login(self):
        status, data = self._call("/api/login", {"username": self.username, "password": self.password})
        if status == 200 and isinstance(data.get("token"), str):
            role = (data.get("user") or {}).get("role")
            if role != REQUIRED_ROLE:
                raise Fatal("user %r has role %r; the bridge only runs as a dedicated %r user (never viewer, approver or admin)"
                            % (self.username, role, REQUIRED_ROLE))
            self.token = data["token"]
            return
        if status in (401, 403):
            # Do not retry: repeated failures lock the account (5 per 15 min).
            raise Fatal("Aegis refused the bridge credentials (%s)" % clean(data.get("error", status), 120))
        if status == 429 or status >= 500:
            raise Transient("Aegis login failed with HTTP %d" % status)
        raise Fatal("unexpected login response HTTP %d" % status)

    def post_finding(self, f):
        """Returns ('created', id) or ('duplicate', None)."""
        for attempt in (0, 1):
            if not self.token:
                self.login()
            status, data = self._call("/api/findings", f, self.token)
            if status == 200:
                if data.get("duplicate") is True or data.get("id") is None:
                    return "duplicate", None
                return "created", data["id"]
            if status == 401 and attempt == 0:      # token expired (8 h): log in once more
                self.token = None
                continue
            if status in (401, 403):
                raise Fatal("Aegis refused the finding (%s)" % clean(data.get("error", status), 120))
            if status == 429 or status >= 500:
                raise Transient("Aegis returned HTTP %d" % status)
            raise Rejected("HTTP %d: %s" % (status, clean(data.get("error", ""), 120)))
        raise Fatal("Aegis keeps rejecting the bridge token")


# ---- checkpoint + tail ---------------------------------------------------------------------------
def _head(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.readline(MAX_LINE)).hexdigest()


class Checkpoint:
    def __init__(self, path):
        self.path, self.offset, self.head = path, 0, None
        try:
            with open(path) as f:
                d = json.load(f)
            if isinstance(d.get("offset"), int) and d["offset"] >= 0 and isinstance(d.get("head"), (str, type(None))):
                self.offset, self.head = d["offset"], d["head"]
        except FileNotFoundError:
            pass
        except (OSError, ValueError, AttributeError):
            print("warning: unreadable checkpoint %s; replaying from the start (Aegis dedupes open findings)" % path, file=sys.stderr)

    def save(self):
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"offset": self.offset, "head": self.head}, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)


class Bridge:
    def __init__(self, queue_path, client, checkpoint, log=None):
        self.queue, self.client, self.cp = queue_path, client, checkpoint
        self.log = log or (lambda m: print(m, file=sys.stderr))
        self.stats = {"created": 0, "duplicate": 0, "malformed": 0, "ignored": 0, "rejected": 0}

    def run_once(self):
        """Process everything currently complete in the queue. Raises Transient/Fatal without advancing."""
        try:
            size = os.stat(self.queue).st_size
        except FileNotFoundError:
            return          # Glasswally has not written anything yet
        if self.cp.offset > size or (self.cp.offset > 0 and self.cp.head != _head(self.queue)):
            self.log("queue was rotated or truncated; restarting from the beginning")
            self.cp.offset, self.cp.head = 0, None
        with open(self.queue, "rb") as f:
            f.seek(self.cp.offset)
            while True:
                start = f.tell()
                chunk = f.readline(MAX_LINE + 1)
                if not chunk:
                    return
                oversized = len(chunk) > MAX_LINE and not chunk.endswith(b"\n")
                if oversized:       # discard the remainder of a giant line without holding it in memory
                    while not chunk.endswith(b"\n"):
                        chunk = f.readline(MAX_LINE)
                        if not chunk:
                            return  # still being written
                elif not chunk.endswith(b"\n"):
                    return          # partial line: Glasswally is mid-append; pick it up next pass
                self._handle(None if oversized else chunk, start)
                self.cp.offset = f.tell()
                if self.cp.head is None:
                    self.cp.head = _head(self.queue)
                self.cp.save()

    def _handle(self, raw, start):
        try:
            if raw is None:
                raise Malformed("line longer than %d bytes" % MAX_LINE)
            try:
                rec = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as e:
                raise Malformed("not valid UTF-8 JSON") from e
            finding = map_record(rec)
        except Malformed as e:
            self.stats["malformed"] += 1
            self.log("skipping malformed line at byte %d: %s" % (start, e))
            return
        if finding is None:
            self.stats["ignored"] += 1
            return
        try:
            outcome, _ = self.client.post_finding(finding)
        except Rejected as e:
            self.stats["rejected"] += 1
            self.log("Aegis rejected the record at byte %d, skipping: %s" % (start, e))
            return
        self.stats[outcome] += 1

    def follow(self, interval, sleep=time.sleep, should_stop=lambda: False):
        backoff = interval
        while not should_stop():
            try:
                self.run_once()
                backoff = interval
            except Transient as e:
                backoff = min(backoff * 2, 60)
                self.log("%s; retrying in %ds" % (e, backoff))
            sleep(backoff)


# ---- CLI -----------------------------------------------------------------------------------------
def read_password(path):
    if path:
        try:
            if os.stat(path).st_mode & 0o077:
                raise Fatal("password file %s must not be readable by group/others (chmod 600)" % path)
            with open(path) as f:
                pw = f.read().strip()
        except OSError as e:
            raise Fatal("cannot read password file: %s" % e) from e
    else:
        pw = os.environ.get("AEGIS_BRIDGE_PASSWORD", "")
    if not pw:
        raise Fatal("no password: use --password-file or the AEGIS_BRIDGE_PASSWORD environment variable (never argv)")
    return pw


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--queue", required=True, help="path to glasswally_output/analyst_queue.jsonl")
    ap.add_argument("--server", required=True, help="Aegis base URL")
    ap.add_argument("--user", required=True, help="dedicated Aegis user with role 'analyst'")
    ap.add_argument("--password-file", help="file holding the password (mode 0600); else $AEGIS_BRIDGE_PASSWORD")
    ap.add_argument("--state", required=True, help="checkpoint file (created 0600)")
    ap.add_argument("--follow", action="store_true", help="keep tailing instead of exiting at end of file")
    ap.add_argument("--interval", type=float, default=5.0)
    ap.add_argument("--ca", help="CA bundle for https")
    ap.add_argument("--allow-insecure-http", action="store_true", help="permit http:// to a non-loopback address (isolated lab links only)")
    a = ap.parse_args(argv)
    try:
        client = AegisClient(a.server, a.user, read_password(a.password_file), a.ca, allow_insecure=a.allow_insecure_http)
        bridge = Bridge(a.queue, client, Checkpoint(a.state))
        client.login()                 # fail fast on bad credentials or wrong role
        if a.follow:
            try:
                bridge.follow(a.interval)
            except KeyboardInterrupt:
                pass
        else:
            bridge.run_once()
    except Fatal as e:
        print("error: %s" % e, file=sys.stderr)
        return 2
    except Transient as e:
        print("error: %s" % e, file=sys.stderr)
        return 3
    print("done: %s" % json.dumps(bridge.stats), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
