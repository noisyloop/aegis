import json
import os
import stat
import sys
import tempfile
import threading
import urllib.request
import urllib.error

from aegis.db import DB
from aegis.server import App, serve

HERE = os.path.dirname(__file__)
GOOD_C = '#define SEC(n) __attribute__((section(n), used))\nSEC("xdp") int p(void *c){(void)c; return 2;}\nchar LICENSE[] SEC("license") = "GPL";\n'
BAD_C = GOOD_C.replace("return 2;", "return 2; int unused_var_error")  # syntax error


def write_sandbox_fixture(directory):
    """TEST FIXTURE standing in for an operator's sandbox command (see docs/SANDBOX.md for the contract)."""
    p = os.path.join(directory, "sandbox.py")
    with open(p, "w") as f:
        f.write("import sys, json\nb = open(sys.argv[1], 'rb').read()\n"
                "print(json.dumps({'passed': b'BAD' not in b, 'detail': 'fixture verdict'}))\n")
    return [sys.executable, p]


class Server:
    """Real Aegis HTTP server on an ephemeral port with an in-memory DB."""

    def __init__(self, cfg=None):
        self.tmp = tempfile.TemporaryDirectory()
        cfg = cfg or {}
        cfg.setdefault("sandbox", {"command": write_sandbox_fixture(self.tmp.name)})
        cfg.setdefault("engine", {"policy": {"monitor_seconds": 1, "min_samples": 2, "heartbeat_grace_s": 5}})
        self.app = App(cfg, DB(":memory:"))
        self.srv = serve(self.app, "127.0.0.1", 0)
        self.url = "http://127.0.0.1:%d" % self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.P, self.db = self.app.platform, self.app.db

    def close(self):
        self.app.stop.set()
        self.srv.shutdown()
        self.srv.server_close()
        self.db.conn.close()
        self.tmp.cleanup()

    def call(self, method, path, body=None, token=None):
        req = urllib.request.Request(self.url + path, json.dumps(body).encode() if body is not None else None,
                                     {"Authorization": "Bearer " + token} if token else {}, method=method)
        try:
            with urllib.request.urlopen(req) as r:
                b = r.read()
                return r.status, (json.loads(b) if r.headers["Content-Type"] == "application/json" else b)
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def user(self, name, role):
        self.app.auth.create_user(name, "correct horse battery", role)
        return self.call("POST", "/api/login", {"username": name, "password": "correct horse battery"})[1]["token"]
