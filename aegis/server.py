"""HTTP API + dashboard. Standard library only; put TLS in front or pass --tls-cert/--tls-key."""
import argparse
import json
import os
import re
import ssl
import sys
import threading
import time
import tomllib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from . import audit
from .agents import AuthorAgent, Catalog, DetectionAgent
from .auth import Auth, AuthError, Forbidden
from .db import DB
from .engine import PolicyError, Platform
from .llm import LLM, LLMError
from .notify import Notifier
from .shirudo import Shirudo

STATIC = os.path.join(os.path.dirname(__file__), "static")
MAX_BODY = 20 * 1024 * 1024
CSP = "default-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"
MIME = {".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css"}


class App:
    def __init__(self, cfg, db=None):
        self.cfg = cfg
        self.db = db or DB(cfg.get("db", "aegis.db"))
        self.auth = Auth(self.db)
        self.notifier = Notifier(self.db, cfg.get("notify", {}).get("webhooks"), cfg.get("notify", {}).get("webhook_secret"))
        sh = cfg.get("shirudo", {})
        self.shirudo = Shirudo(sh["binary"]) if sh.get("binary") else None
        self.platform = Platform(self.db, {**cfg.get("engine", {}), "keys_dir": sh.get("keys_dir"), "vmlinux_h": sh.get("vmlinux_h"),
                                           "sandbox": cfg.get("sandbox")}, self.notifier, self.shirudo)
        self.llm = LLM.from_config(cfg.get("llm"))
        self.detect = DetectionAgent(self.platform, self.llm)
        self.author = AuthorAgent(self.platform, Catalog(cfg.get("catalog_dir")), self.llm)
        self.stop = threading.Event()

    def background(self, interval=10):
        def loop():
            while not self.stop.wait(interval):
                try:
                    self.platform.health_tick()
                    self.detect.tick()
                except Exception as e:  # noqa: BLE001 - the monitor must survive any single failure
                    print("background tick failed: %r" % e, file=sys.stderr)
        threading.Thread(target=loop, daemon=True).start()


def make_handler(app):
    P, db, auth = app.platform, app.db, app.auth
    ROUTES = []

    def route(method, pattern, perm=None, agent=False):
        def deco(fn):
            ROUTES.append((method, re.compile("^" + pattern + "$"), perm, agent, fn))
            return fn
        return deco

    def shield_view(s, full=False):
        v = {k: s[k] for k in ("id", "finding_id", "name", "state", "origin", "rationale", "artifact_sha256", "created_by", "created", "updated")}
        v["has_source"] = bool(s["source_c"])
        if full:
            v["source_c"] = s["source_c"]
            v["validations"] = db.q("SELECT kind,passed,artifact_sha256,detail,actor,ts FROM validations WHERE shield_id=? ORDER BY id", (s["id"],))
            v["approvals"] = db.q("SELECT decision,approver,comment,artifact_sha256,ts FROM approvals WHERE shield_id=? ORDER BY id", (s["id"],))
            v["deployments"] = db.q("SELECT d.id,d.host_id,h.name host,d.state,d.reason,d.updated FROM deployments d JOIN hosts h ON h.id=d.host_id "
                                    "WHERE d.shield_id=? ORDER BY d.id", (s["id"],))
        return v

    @route("POST", "/api/login")
    def login(req, m, body):
        token, user = auth.login(str(body.get("username", "")), str(body.get("password", "")))
        return {"token": token, "user": user}

    @route("POST", "/api/logout", "read")
    def logout(req, m, body):
        auth.logout(req.token)
        return {}

    @route("GET", "/api/me", "read")
    def me(req, m, body):
        return req.user

    @route("GET", "/api/overview", "read")
    def overview(req, m, body):
        now, stale = time.time(), P.stale_after
        hosts = db.q("SELECT id,name,last_seen,shirudo_status,sysinfo FROM hosts ORDER BY name")
        for h in hosts:
            st = json.loads(h.pop("shirudo_status") or "null")
            h["shirudo"] = st.get("status") if st else None
            h["online"] = bool(h["last_seen"]) and now - h["last_seen"] <= stale
            h["protected"] = h["online"] and h["shirudo"] == "ok"
            h["sysinfo"] = json.loads(h["sysinfo"] or "null")
            last = db.one("SELECT cpu,mem,net_rx,net_tx,load1 FROM metrics WHERE host_id=? ORDER BY ts DESC LIMIT 1", (h["id"],))
            h["latest"] = last
        c = lambda sql: db.one(sql)["n"]  # noqa: E731
        return {"hosts": hosts, "counts": {
            "hosts": len(hosts), "protected": sum(h["protected"] for h in hosts),
            "open_findings": c("SELECT COUNT(*) n FROM findings WHERE status='open'"),
            "critical_findings": c("SELECT COUNT(*) n FROM findings WHERE status='open' AND severity IN ('critical','high')"),
            "active_shields": c("SELECT COUNT(*) n FROM deployments WHERE state IN ('monitoring','active')"),
            "pending_approval": c("SELECT COUNT(*) n FROM shields WHERE state='pending_approval'"),
            "open_alerts": c("SELECT COUNT(*) n FROM alerts WHERE acked=0")}}

    @route("GET", "/api/hosts", "read")
    def hosts(req, m, body):
        return overview(req, m, body)["hosts"]

    @route("POST", "/api/hosts", "host.manage")
    def add_host(req, m, body):
        hid, token = P.register_host(req.user["username"], str(body.get("name", "")))
        return {"id": hid, "token": token, "note": "shown once; store it in the agent's token file (mode 0600)"}

    @route("GET", r"/api/hosts/(\d+)/metrics", "read")
    def host_metrics(req, m, body):
        mins = min(int(req.query.get("minutes", ["60"])[0]), 1440)
        return db.q("SELECT ts,cpu,mem,net_rx,net_tx,load1 FROM metrics WHERE host_id=? AND ts>=? ORDER BY ts", (int(m[1]), time.time() - mins * 60))

    @route("GET", "/api/findings", "read")
    def findings(req, m, body):
        return db.q("SELECT f.*, h.name host FROM findings f LEFT JOIN hosts h ON h.id=f.host_id ORDER BY f.id DESC LIMIT 200")

    @route("POST", "/api/findings", "finding.write")
    def add_finding(req, m, body):
        sev = body.get("severity", "medium")
        if sev not in ("info", "low", "medium", "high", "critical"):
            raise PolicyError("bad severity")
        cve = body.get("cve")
        if cve and not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve, re.I):
            raise PolicyError("bad CVE id")
        kind = body.get("kind", "vulnerability")
        if kind not in ("vulnerability", "abuse"):
            raise PolicyError("bad kind")
        dedupe = body.get("dedupe_key")
        if dedupe is not None:
            if not isinstance(dedupe, str) or not re.fullmatch(r"[A-Za-z0-9:._-]{1,128}", dedupe):
                raise PolicyError("bad dedupe_key")
            # Namespaced per user so a caller can never collide with (and so suppress) the detection agent's own keys.
            dedupe = "ext:%s:%s" % (req.user["username"], dedupe)
        fid = app.detect.add_finding("user:" + req.user["username"], kind, sev, str(body.get("title", ""))[:200] or "Untitled",
                                     str(body.get("detail", ""))[:4000], body.get("host_id"), cve and cve.upper(), dedupe)
        return {"id": fid, "duplicate": fid is None}

    @route("POST", r"/api/findings/(\d+)/status", "finding.write")
    def finding_status(req, m, body):
        if body.get("status") not in ("open", "resolved", "ignored"):
            raise PolicyError("bad status")
        with db.tx():
            db.x("UPDATE findings SET status=? WHERE id=?", (body["status"], int(m[1])))
            audit.append(db, req.user["username"], "finding.status", m[1], {"status": body["status"]})
        return {}

    @route("POST", r"/api/findings/(\d+)/propose", "shield.write")
    def propose(req, m, body):
        sid, how = app.author.propose(req.user["username"], int(m[1]), body.get("package"))
        return {"shield_id": sid, "origin": how}

    @route("GET", "/api/shields", "read")
    def shields(req, m, body):
        return [shield_view(s) for s in db.q("SELECT * FROM shields ORDER BY id DESC")]

    @route("POST", "/api/shields", "shield.write")
    def new_shield(req, m, body):
        return {"id": P.create_shield(req.user["username"], str(body.get("name", "")), body.get("finding_id"), "upload", body.get("rationale"),
                                      body.get("source_c"))}

    @route("GET", r"/api/shields/(\d+)", "read")
    def shield(req, m, body):
        return shield_view(P.shield(int(m[1])), full=True)

    @route("PUT", r"/api/shields/(\d+)/artifact", "shield.write")
    def artifact(req, m, body):
        # body: {"upatch_b64": ..., "unload_b64": ...}
        import base64
        try:
            up, un = base64.b64decode(body["upatch_b64"], validate=True), base64.b64decode(body["unload_b64"], validate=True)
        except (KeyError, ValueError, TypeError) as e:
            raise PolicyError("upatch_b64 and unload_b64 must be base64") from e
        return {"sha256": P.attach_artifact(req.user["username"], int(m[1]), up, un)}

    @route("POST", r"/api/shields/(\d+)/build", "shield.write")
    def build(req, m, body):
        from .shirudo import ShirudoError
        try:
            return {"sha256": P.build_from_source(req.user["username"], int(m[1]))}
        except ShirudoError as e:
            raise PolicyError("build failed: %s" % e) from e

    @route("POST", r"/api/shields/(\d+)/validate/static", "shield.validate")
    def v_static(req, m, body):
        ok, detail = P.static_check(req.user["username"], int(m[1]))
        return {"passed": ok, "detail": detail}

    @route("POST", r"/api/shields/(\d+)/validate/sandbox", "shield.validate")
    def v_sandbox(req, m, body):
        ok, detail = P.sandbox_validate(req.user["username"], int(m[1]))
        return {"passed": ok, "detail": detail}

    @route("POST", r"/api/shields/(\d+)/request-approval", "shield.write")
    def req_appr(req, m, body):
        P.request_approval(req.user["username"], int(m[1]))
        return {}

    @route("POST", r"/api/shields/(\d+)/decision", "shield.approve")
    def decision(req, m, body):
        P.decide(req.user, int(m[1]), body.get("decision"), str(body.get("comment", ""))[:1000])
        return {}

    @route("POST", r"/api/shields/(\d+)/deploy", "shield.deploy")
    def deploy(req, m, body):
        return {"deployments": P.deploy(req.user, int(m[1]), [int(x) for x in body.get("host_ids", [])])}

    @route("POST", r"/api/shields/(\d+)/rollback", "shield.rollback")
    def rollback(req, m, body):
        return {"deployments": P.rollback(req.user, int(m[1]), [int(x) for x in body.get("host_ids", [])] or None)}

    @route("GET", "/api/alerts", "read")
    def alerts(req, m, body):
        return db.q("SELECT * FROM alerts ORDER BY id DESC LIMIT 200")

    @route("POST", r"/api/alerts/(\d+)/ack", "finding.write")
    def ack(req, m, body):
        db.x("UPDATE alerts SET acked=1 WHERE id=?", (int(m[1]),))
        audit.append(db, req.user["username"], "alert.ack", m[1])
        return {}

    @route("GET", "/api/audit", "read")
    def audit_log(req, m, body):
        return db.q("SELECT seq,ts,actor,action,target,detail,hash FROM audit ORDER BY seq DESC LIMIT 500")

    @route("GET", "/api/audit/verify", "read")
    def audit_verify(req, m, body):
        ok, bad, n = audit.verify(db)
        seq, h = audit.head(db)
        return {"ok": ok, "first_bad_seq": bad, "rows": n, "head_seq": seq, "head_hash": h}

    @route("GET", "/api/users", "user.manage")
    def users(req, m, body):
        return db.q("SELECT username, role, disabled, created FROM users ORDER BY username")

    @route("POST", "/api/users", "user.manage")
    def add_user(req, m, body):
        try:
            auth.create_user(str(body.get("username", "")), str(body.get("password", "")), body.get("role", ""), req.user["username"])
        except ValueError as e:
            raise PolicyError(str(e)) from e
        return {}

    # --- host agent endpoints (host token, not user token) ---
    @route("POST", "/api/agent/report", agent=True)
    def a_report(req, m, body):
        return P.agent_report(req.host, body)

    @route("GET", r"/api/agent/artifact/(\d+)/(upatch|unload)", agent=True)
    def a_artifact(req, m, body):
        return P.job_artifact(req.host, int(m[1]), m[2])

    @route("POST", r"/api/agent/jobs/(\d+)/result", agent=True)
    def a_result(req, m, body):
        P.job_result(req.host, int(m[1]), body)
        return {}

    class H(BaseHTTPRequestHandler):
        server_version = "aegis"
        sys_version = ""

        def log_message(self, *a):
            pass

        def _send(self, code, body, ctype="application/json", extra=None):
            if not isinstance(body, bytes):
                body = json.dumps(body, default=str).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", CSP)
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _static(self, path):
            name = "index.html" if path in ("/", "") else path.lstrip("/")
            full = os.path.realpath(os.path.join(STATIC, name))
            if not full.startswith(STATIC + os.sep) or not os.path.isfile(full):
                return self._send(404, {"error": "not found"})
            with open(full, "rb") as f:
                self._send(200, f.read(), MIME.get(os.path.splitext(full)[1], "application/octet-stream"))

        def _handle(self, method):
            u = urlparse(self.path)
            if u.path == "/healthz":
                return self._send(200, {"ok": True})
            if not u.path.startswith("/api/"):
                return self._static(u.path) if method == "GET" else self._send(405, {"error": "method"})
            self.query = parse_qs(u.query)
            for meth, rx, perm, agent, fn in ROUTES:
                mm = rx.match(u.path) if meth == method else None
                if not mm:
                    continue
                try:
                    n = int(self.headers.get("Content-Length") or 0)
                    if n > MAX_BODY:
                        return self._send(413, {"error": "body too large"})
                    raw = self.rfile.read(n) if n else b""
                    body = json.loads(raw) if raw and method != "GET" else {}
                    if not isinstance(body, dict):
                        raise PolicyError("JSON object expected")
                    h = self.headers.get("Authorization", "")
                    self.token = h[7:] if h.startswith("Bearer ") else ""
                    if agent:
                        self.host = auth.host_for(self.token)
                    elif perm:
                        self.user = auth.user_for(self.token)
                        Auth.require(self.user, perm)
                    out = fn(self, mm, body)
                    if isinstance(out, bytes):
                        return self._send(200, out, "application/octet-stream")
                    return self._send(200, out)
                except Forbidden as e:
                    return self._send(403, {"error": str(e)})
                except AuthError as e:
                    return self._send(401, {"error": str(e)})
                except PolicyError as e:
                    return self._send(409, {"error": str(e)})
                except (json.JSONDecodeError, ValueError) as e:
                    return self._send(400, {"error": "bad request: %s" % e})
                except LLMError as e:
                    return self._send(502, {"error": str(e)})
                except Exception as e:  # noqa: BLE001
                    print("unhandled %s %s: %r" % (method, u.path, e), file=sys.stderr)
                    return self._send(500, {"error": "internal error"})
            return self._send(404, {"error": "not found"})

        def do_GET(self):
            if urlparse(self.path).path == "/api/stream":
                return self._stream()
            self._handle("GET")

        def do_POST(self):
            self._handle("POST")

        def do_PUT(self):
            self._handle("PUT")

        def _stream(self):
            try:
                h = self.headers.get("Authorization", "")
                auth.user_for(h[7:] if h.startswith("Bearer ") else "")
            except AuthError as e:
                return self._send(401, {"error": str(e)})
            q = app.notifier.subscribe()
            if q is None:
                return self._send(503, {"error": "too many live connections"})
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            try:
                while not app.stop.is_set():
                    try:
                        msg = q.get(timeout=15)
                        self.wfile.write(("event: %s\ndata: %s\n\n" % (msg["event"], json.dumps(msg["data"], default=str))).encode())
                    except Exception as e:  # queue.Empty -> keepalive comment
                        if type(e).__name__ != "Empty":
                            raise
                        self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            finally:
                app.notifier.unsubscribe(q)

    return H


def serve(app, host="127.0.0.1", port=8443, tls=None):
    srv = ThreadingHTTPServer((host, port), make_handler(app))
    srv.daemon_threads = True
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(*tls)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    return srv


def main(argv=None):
    ap = argparse.ArgumentParser(prog="aegis")
    ap.add_argument("--config", default=os.environ.get("AEGIS_CONFIG", "aegis.toml"))
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("serve")
    cu = sub.add_parser("create-user")
    cu.add_argument("username")
    cu.add_argument("--role", required=True, choices=["viewer", "analyst", "approver", "admin"])
    a = ap.parse_args(argv)
    cfg = {}
    if os.path.exists(a.config):
        with open(a.config, "rb") as f:
            cfg = tomllib.load(f)
    app = App(cfg)
    if a.cmd == "create-user":
        import getpass
        pw = os.environ.get("AEGIS_NEW_PASSWORD") or getpass.getpass("password: ")
        app.auth.create_user(a.username, pw, a.role, "cli")
        print("created", a.username)
        return
    sv = cfg.get("server", {})
    tls = (sv["tls_cert"], sv["tls_key"]) if sv.get("tls_cert") else None
    if not tls and sv.get("bind", "127.0.0.1") not in ("127.0.0.1", "::1", "localhost"):
        print("WARNING: binding to a non-loopback address without TLS; terminate TLS in front of aegis", file=sys.stderr)
    srv = serve(app, sv.get("bind", "127.0.0.1"), sv.get("port", 8443), tls)
    app.background()
    print("aegis listening on %s:%s" % srv.server_address)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        app.stop.set()


if __name__ == "__main__":
    main()
