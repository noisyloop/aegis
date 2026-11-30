"""Host agent: runs on each Linux target as root. Pull-based, like Shirudo itself (no listening port).

Loop: sample metrics -> report (+ `shirudo status`) -> run delivered load/unload jobs -> watch.
After a load the on-host watchdog applies the signed unload directive by itself if the host looks
unhealthy OR the control plane becomes unreachable (a network shield can cut the agent off).
"""
import argparse
import collections
import hashlib
import json
import os
import platform
import socket
import ssl
import sys
import tempfile
import time
import urllib.error
import urllib.request

from . import health
from .shirudo import Shirudo, ShirudoError, TARGET_BINARY


class Metrics:
    """Reads /proc. CPU/net values are deltas between successive calls."""

    def __init__(self, proc="/proc"):
        self.proc, self.prev_cpu, self.prev_net, self.prev_t = proc, None, None, None

    def _read(self, name):
        with open(os.path.join(self.proc, name)) as f:
            return f.read()

    def sample(self):
        fields = list(map(int, self._read("stat").splitlines()[0].split()[1:]))
        idle, total = fields[3] + fields[4], sum(fields)
        cpu = None
        if self.prev_cpu:
            dt, di = total - self.prev_cpu[1], idle - self.prev_cpu[0]
            cpu = round(100.0 * (dt - di) / dt, 2) if dt > 0 else 0.0
        self.prev_cpu = (idle, total)
        mi = {l.split(":")[0]: int(l.split()[1]) for l in self._read("meminfo").splitlines() if ":" in l}
        mem = round(100.0 * (1 - mi["MemAvailable"] / mi["MemTotal"]), 2)
        rx = tx = 0
        for l in self._read("net/dev").splitlines()[2:]:
            name, rest = l.split(":", 1)
            if name.strip() != "lo":
                v = rest.split()
                rx, tx = rx + int(v[0]), tx + int(v[8])
        now, net_rx, net_tx = time.time(), None, None
        if self.prev_net:
            dt = max(now - self.prev_t, 1e-6)
            net_rx, net_tx = round((rx - self.prev_net[0]) / dt, 1), round((tx - self.prev_net[1]) / dt, 1)
        self.prev_net, self.prev_t = (rx, tx), now
        return {"cpu": cpu, "mem": mem, "net_rx": net_rx, "net_tx": net_tx, "load1": float(self._read("loadavg").split()[0])}


def _is_loopback(host):
    import ipaddress
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class Client:
    def __init__(self, url, token, ca=None, timeout=15, allow_insecure=False):
        from urllib.parse import urlparse
        u = urlparse(url)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise ValueError("server url must be http(s)://host[:port]")
        if u.scheme == "http" and not allow_insecure and not _is_loopback(u.hostname):
            raise ValueError("refusing cleartext http to %s: the host token would cross the network unprotected. "
                             "Use https, an ssh tunnel to loopback, or pass --allow-insecure-http for an isolated lab link" % u.hostname)
        self.url, self.token, self.timeout = url.rstrip("/"), token, timeout
        self.ctx = ssl.create_default_context(cafile=ca) if url.startswith("https") else None

    def _req(self, method, path, body=None, raw=False):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.url + path, data, {"Authorization": "Bearer " + self.token, "Content-Type": "application/json"}, method=method)
        with urllib.request.urlopen(req, timeout=self.timeout, context=self.ctx) as r:
            b = r.read()
            return b if raw else json.loads(b)

    def report(self, payload):
        return self._req("POST", "/api/agent/report", payload)

    def artifact(self, job_id, which):
        return self._req("GET", "/api/agent/artifact/%d/%s" % (job_id, which), raw=True)

    def result(self, job_id, res):
        return self._req("POST", "/api/agent/jobs/%d/result" % job_id, res)


class HostAgent:
    def __init__(self, client, shirudo, metrics=None, interval=10, clock=time.time, sleep=time.sleep, unreachable_limit=60):
        self.c, self.sh, self.m = client, shirudo, metrics or Metrics()
        self.interval, self.now, self.sleep, self.unreachable_limit = interval, clock, sleep, unreachable_limit
        self.watch = None  # active post-load watch
        self.hist = collections.deque(maxlen=10)  # pre-load samples used as the baseline
        self.events = []
        self.last_ok = clock()

    def _shirudo_state(self):
        if not self.sh.available():
            return None, None
        try:
            return self.sh.status(), self.sh.upatch_list()
        except (ShirudoError, ValueError, KeyError):
            return {"status": "unknown", "reason": "shirudo status failed"}, None

    def step(self):
        """One iteration. Returns jobs executed (for tests)."""
        metrics = self.m.sample()
        status, upatches = self._shirudo_state()
        done = []
        try:
            jobs = self.c.report({"metrics": metrics, "shirudo_status": status, "upatches": upatches, "events": self.events,
                                  "sysinfo": {"kernel": platform.release(), "hostname": socket.gethostname(), "agent": "aegis-0.1"}})
            self.events = []
            self.last_ok = self.now()
        except (urllib.error.URLError, OSError, TimeoutError, ValueError):
            jobs = []
        for job in jobs:
            self._run_job(job)
            done.append(job["id"])
        self._watchdog(metrics, status)
        return done

    def _fetch(self, job, which, want_sha):
        blob = self.c.artifact(job["id"], which)
        if hashlib.sha256(blob).hexdigest() != want_sha:
            raise ShirudoError("%s digest mismatch: refusing to run unverified artifact" % which)
        fd, path = tempfile.mkstemp(prefix="aegis-", suffix=".upatch" if which == "upatch" else ".unload")
        with os.fdopen(fd, "wb") as f:
            f.write(blob)
        return path

    def _run_job(self, job):
        paths = []
        try:
            if job["kind"] == "load":
                up = self._fetch(job, "upatch", job["sha256"])
                un = self._fetch(job, "unload", job["unload_sha256"])  # staged now so rollback needs no network
                paths = [up, un]
                rc, out, err = self.sh.load(up)
                if rc == 0:
                    status, _ = self._shirudo_state()
                    self.watch = {"job_id": job["id"], "until": self.now() + job["watch"]["monitor_seconds"], "unload": un,
                                  "policy": health.Policy.from_dict(job["watch"]), "base": self._baseline(), "samples": [],
                                  "t0": self.now()}
                    paths = [up]
            else:
                un = self._fetch(job, "unload", job["unload_sha256"])
                paths = [un]
                rc, out, err = self.sh.unload(un)
                self.watch = None
        except (ShirudoError, urllib.error.URLError, OSError) as e:
            rc, out, err = 1, "", str(e)
        for p in paths:
            if not (self.watch and p == self.watch["unload"]):
                self._rm(p)
        try:
            self.c.result(job["id"], {"rc": rc, "stdout": out, "stderr": err})
        except (urllib.error.URLError, OSError):
            pass

    def _baseline(self):
        return health.baseline(list(self.hist))

    @staticmethod
    def _rm(p):
        try:
            os.unlink(p)
        except OSError:
            pass

    def _watchdog(self, metrics, status):
        w = self.watch
        if not w:
            if metrics["cpu"] is not None:
                self.hist.append(metrics)
            return
        w["samples"].append(metrics)
        reasons = health.evaluate(w["base"], w["samples"], status, w["policy"]).reasons
        if self.now() - self.last_ok > self.unreachable_limit:
            reasons.append("control plane unreachable for >%ds during watch" % self.unreachable_limit)
        if reasons:
            rc, out, err = self.sh.unload(w["unload"])
            self.events.append({"type": "local_rollback", "job_id": w["job_id"], "rc": rc, "reason": "; ".join(reasons)})
            self._rm(w["unload"])
            self.watch = None
        elif self.now() >= w["until"]:
            self._rm(w["unload"])
            self.watch = None

    def run(self):
        while True:
            self.step()
            self.sleep(self.interval)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Aegis host agent (run as root on a Shirudo target)")
    ap.add_argument("--server", required=True)
    ap.add_argument("--token-file", required=True, help="file holding the host token (mode 0600)")
    ap.add_argument("--ca", help="CA bundle for https")
    ap.add_argument("--allow-insecure-http", action="store_true", help="permit http:// to a non-loopback address (isolated lab links only)")
    ap.add_argument("--shirudo", default=TARGET_BINARY)
    ap.add_argument("--interval", type=int, default=10)
    a = ap.parse_args(argv)
    st = os.stat(a.token_file)
    if st.st_mode & 0o077:
        sys.exit("refusing to start: %s must not be group/world accessible" % a.token_file)
    token = open(a.token_file).read().strip()
    HostAgent(Client(a.server, token, a.ca, allow_insecure=a.allow_insecure_http), Shirudo(a.shirudo), interval=a.interval).run()


if __name__ == "__main__":
    main()
