import hashlib
import json
import time
import unittest
import base64

from aegis.agent import Client, HostAgent
from aegis.shirudo import ShirudoError
from tests.helpers import Server

UP, UN = b"signed-upatch-bytes", b"signed-unload-bytes"


class FakeShirudo:
    """TEST DOUBLE for the shirudo binary (the real one needs a patched kernel + TPM, absent here)."""

    def __init__(self):
        self.calls, self.status_obj, self.unload_rc = [], {"status": "ok", "reason": None}, 0

    @staticmethod
    def _read(path):
        with open(path, "rb") as f:
            return f.read()

    def available(self):
        return True

    def status(self):
        return self.status_obj

    def upatch_list(self):
        return []

    def load(self, path):
        self.calls.append(("load", self._read(path)))
        return 0, "{}", ""

    def unload(self, path):
        self.calls.append(("unload", self._read(path)))
        return self.unload_rc, "", "" if self.unload_rc == 0 else "boom"


class ScriptedMetrics:
    def __init__(self):
        self.cpu, self.mem = 5.0, 30.0

    def sample(self):
        return {"cpu": self.cpu, "mem": self.mem, "net_rx": 1, "net_tx": 1, "load1": 0.1}


class E2E(unittest.TestCase):
    def setUp(self):
        self.s = Server()
        self.admin = self.s.user("root1", "admin")
        self.alice = self.s.user("alice", "analyst")
        self.bob = self.s.user("bob", "approver")
        st, r = self.s.call("POST", "/api/hosts", {"name": "web-1"}, self.admin)
        self.hid, self.host_token = r["id"], r["token"]
        self.sh, self.met = FakeShirudo(), ScriptedMetrics()
        self.agent = HostAgent(Client(self.s.url, self.host_token), self.sh, self.met, interval=0, unreachable_limit=3600)
        for _ in range(4):
            self.agent.step()

    def tearDown(self):
        self.s.close()

    def approved_shield(self):
        c = self.s.call
        st, r = c("POST", "/api/shields", {"name": "cve-2026-0001-block"}, self.alice)
        sid = r["id"]
        body = {"upatch_b64": base64.b64encode(UP).decode(), "unload_b64": base64.b64encode(UN).decode()}
        self.assertEqual(c("PUT", "/api/shields/%d/artifact" % sid, body, self.alice)[0], 200)
        self.assertEqual(c("POST", "/api/shields/%d/validate/sandbox" % sid, {}, self.alice)[1]["passed"], True)
        self.assertEqual(c("POST", "/api/shields/%d/request-approval" % sid, {}, self.alice)[0], 200)
        return sid

    def deploy(self, sid):
        self.assertEqual(self.s.call("POST", "/api/shields/%d/decision" % sid, {"decision": "approve"}, self.bob)[0], 200)
        return self.s.call("POST", "/api/shields/%d/deploy" % sid, {"host_ids": [self.hid]}, self.bob)

    def dep_state(self):
        return self.s.db.one("SELECT state FROM deployments ORDER BY id DESC LIMIT 1")["state"]

    def test_rbac_over_http(self):
        sid = self.approved_shield()
        c = self.s.call
        self.assertEqual(c("GET", "/api/overview")[0], 401)
        self.assertEqual(c("POST", "/api/shields/%d/decision" % sid, {"decision": "approve"}, self.alice)[0], 403)
        self.assertEqual(c("POST", "/api/shields/%d/deploy" % sid, {"host_ids": [self.hid]}, self.alice)[0], 403)
        self.assertEqual(c("POST", "/api/hosts", {"name": "x"}, self.bob)[0], 403)
        self.assertEqual(c("GET", "/api/users", None, self.alice)[0], 403)
        self.assertEqual(c("GET", "/api/agent/artifact/1/upatch", None, self.bob)[0], 401)  # user token is not a host token

    def test_happy_path_load_then_stable(self):
        sid = self.approved_shield()
        self.assertEqual(self.deploy(sid)[0], 200)
        self.assertEqual(self.agent.step(), [1])
        self.assertEqual(self.sh.calls, [("load", UP)])
        self.assertEqual(self.dep_state(), "monitoring")
        time.sleep(1.2)
        self.agent.step()
        self.s.P.health_tick()
        self.assertEqual(self.dep_state(), "active")
        ok, bad, _ = __import__("aegis.audit", fromlist=["x"]).verify(self.s.db)
        self.assertTrue(ok)

    def test_agent_refuses_tampered_artifact(self):
        sid = self.approved_shield()
        self.deploy(sid)
        self.s.db.x("UPDATE shields SET upatch=? WHERE id=?", (b"evil", sid))  # DB tamper after approval
        self.agent.step()
        self.assertEqual(self.sh.calls, [])            # never reached shirudo
        self.assertEqual(self.dep_state(), "failed")

    def test_server_refuses_load_when_blob_and_digest_column_are_both_rewritten(self):
        # An attacker with DB write swaps the blob AND the shield row's digest. Only the approval
        # record (written at decision time) still holds the digest a human approved.
        sid = self.approved_shield()
        self.deploy(sid)
        self.s.db.x("UPDATE shields SET upatch=?, artifact_sha256=? WHERE id=?", (b"evil", hashlib.sha256(b"evil").hexdigest(), sid))
        self.agent.step()
        self.assertEqual(self.sh.calls, [])
        self.assertEqual(self.dep_state(), "failed")
        self.assertIn("approved digest", self.s.db.one("SELECT reason FROM deployments")["reason"])
        self.assertTrue(self.s.db.one("SELECT 1 FROM alerts WHERE severity='critical' AND title LIKE 'Refused to load%'"))
        self.assertTrue(self.s.db.one("SELECT 1 FROM audit WHERE action='deployment.refused'"))
        self.assertEqual(self.s.P.shield(sid)["state"], "rolled_back")      # nothing live, nothing pending

    def test_artifact_endpoint_also_checks_the_approved_digest(self):
        from aegis.engine import PolicyError
        sid = self.approved_shield()
        self.deploy(sid)
        host = self.s.app.auth.host_for(self.host_token)
        job = self.s.db.one("SELECT id FROM jobs WHERE kind='load'")["id"]
        self.assertEqual(self.s.P.job_artifact(host, job, "upatch"), UP)
        self.s.db.x("UPDATE shields SET upatch=? WHERE id=?", (b"evil", sid))
        with self.assertRaises(PolicyError):
            self.s.P.job_artifact(host, job, "upatch")

    def test_agent_digest_check_is_independent_of_the_server(self):
        class Lying:
            def artifact(self, job_id, which):
                return b"not what was approved"
        a = HostAgent(Lying(), self.sh, self.met)
        with self.assertRaises(ShirudoError):
            a._fetch({"id": 1}, "upatch", hashlib.sha256(UP).hexdigest())

    def test_local_watchdog_rolls_back_on_cpu_spike(self):
        sid = self.approved_shield()
        self.deploy(sid)
        self.agent.step()                               # load
        self.met.cpu = 97.0
        for _ in range(3):
            self.agent.step()
        self.assertEqual([c[0] for c in self.sh.calls], ["load", "unload"])
        self.agent.step()                               # delivers the local_rollback event
        self.assertEqual(self.dep_state(), "rolled_back")
        self.assertEqual(self.s.P.shield(sid)["state"], "rolled_back")
        self.assertTrue(self.s.db.one("SELECT 1 FROM alerts WHERE severity='critical'"))

    def test_local_watchdog_rolls_back_when_control_plane_unreachable(self):
        sid = self.approved_shield()
        self.deploy(sid)
        self.agent.unreachable_limit = 0.2
        self.agent.step()
        self.s.srv.shutdown()                           # network shield severs the agent from the server
        time.sleep(0.4)
        self.s.srv.server_close()
        self.agent.c.timeout = 1
        self.agent.step()
        self.assertEqual([c[0] for c in self.sh.calls], ["load", "unload"])
        self.assertEqual(self.agent.events[0]["type"], "local_rollback")

    def test_server_side_autorollback_on_shirudo_status_change(self):
        sid = self.approved_shield()
        self.deploy(sid)
        self.agent.step()
        self.agent.watch = None                         # disable the local layer to prove the server layer alone
        self.sh.status_obj = {"status": "tampered", "reason": "register mismatch"}
        self.agent.step()
        self.s.P.health_tick()
        self.assertEqual(self.dep_state(), "rolling_back")
        self.agent.step()                               # agent receives and runs the unload job
        self.assertEqual([c[0] for c in self.sh.calls], ["load", "unload"])
        self.assertEqual(self.dep_state(), "rolled_back")
        actions = [r["action"] for r in self.s.db.q("SELECT action FROM audit")]
        self.assertIn("deployment.rollback", actions)

    def test_server_side_rollback_when_host_goes_silent(self):
        sid = self.approved_shield()
        self.deploy(sid)
        self.agent.step()
        self.s.db.x("UPDATE hosts SET last_seen=?", (time.time() - 60,))
        self.s.P.health_tick()
        self.assertEqual(self.dep_state(), "rolling_back")

    def test_failed_rollback_raises_critical_alert(self):
        sid = self.approved_shield()
        self.deploy(sid)
        self.agent.step()
        self.agent.watch = None
        self.sh.unload_rc = 1
        c = self.s.call
        self.assertEqual(c("POST", "/api/shields/%d/rollback" % sid, {}, self.bob)[0], 200)
        self.agent.step()
        self.assertEqual(self.dep_state(), "rollback_failed")
        self.assertTrue(self.s.db.one("SELECT 1 FROM alerts WHERE title LIKE 'ROLLBACK FAILED%'"))

    def test_detection_agent_flags_tampered_host_and_dedupes(self):
        self.sh.status_obj = {"status": "tampered", "reason": "register mismatch"}
        self.agent.step()
        a = self.s.app.detect
        self.assertEqual(len(a.tick()), 1)
        self.assertEqual(a.tick(), [])                  # deduplicated while open
        f = self.s.db.one("SELECT * FROM findings")
        self.assertEqual((f["kind"], f["severity"]), ("integrity", "critical"))

    def test_overview_and_audit_verify_endpoints(self):
        sid = self.approved_shield()
        self.deploy(sid)
        self.agent.step()
        st, ov = self.s.call("GET", "/api/overview", None, self.alice)
        self.assertEqual(ov["counts"]["hosts"], 1)
        self.assertEqual(ov["counts"]["protected"], 1)
        self.assertEqual(ov["counts"]["active_shields"], 1)
        self.assertEqual(self.s.call("GET", "/api/audit/verify", None, self.alice)[1]["ok"], True)

    def test_security_headers_and_static(self):
        import urllib.request
        r = urllib.request.urlopen(self.s.url + "/")
        self.assertIn("default-src 'self'", r.headers["Content-Security-Policy"])
        self.assertEqual(r.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(self.s.call("GET", "/../aegis/engine.py")[0] in (404, 401), True)


if __name__ == "__main__":
    unittest.main()
