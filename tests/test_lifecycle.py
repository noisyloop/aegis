import shutil
import unittest

from aegis.engine import PolicyError, SandboxNotConfigured
from aegis.auth import Forbidden
from tests.helpers import BAD_C, GOOD_C, Server

UP, UN = b"signed-upatch-bytes", b"signed-unload-bytes"


class Lifecycle(unittest.TestCase):
    def setUp(self):
        self.s = Server()
        self.P = self.s.P
        self.analyst = {"username": "alice", "role": "analyst"}
        self.appr = {"username": "bob", "role": "approver"}

    def tearDown(self):
        self.s.close()

    def host(self, name="h1"):
        hid, tok = self.P.register_host("admin", name)
        self.P.agent_report(self.s.app.auth.host_for(tok), {"metrics": {"cpu": 5, "mem": 30}})
        return hid

    def built(self, up=UP, src=None):
        sid = self.P.create_shield("alice", "cve-test-block", source_c=src)
        self.P.attach_artifact("alice", sid, up, UN)
        return sid

    def validated(self, src=None):
        sid = self.built(src=src)
        self.assertTrue(self.P.sandbox_validate("alice", sid)[0])
        if src:
            self.assertTrue(self.P.static_check("alice", sid)[0])
        return sid

    def test_cannot_request_approval_without_validation(self):
        sid = self.built()
        with self.assertRaisesRegex(PolicyError, "sandbox validation"):
            self.P.request_approval("alice", sid)

    def test_failed_sandbox_blocks(self):
        sid = self.built(up=b"BAD upatch")
        self.assertFalse(self.P.sandbox_validate("alice", sid)[0])
        with self.assertRaises(PolicyError):
            self.P.request_approval("alice", sid)

    def test_no_sandbox_configured_fails_closed(self):
        self.P.cfg["sandbox"] = {}
        sid = self.built()
        with self.assertRaises(SandboxNotConfigured):
            self.P.sandbox_validate("alice", sid)
        with self.assertRaises(PolicyError):
            self.P.request_approval("alice", sid)

    def test_author_cannot_approve_own_shield(self):
        sid = self.validated()
        self.P.request_approval("alice", sid)
        with self.assertRaises(Forbidden):
            self.P.decide({"username": "alice", "role": "approver"}, sid, "approve")
        with self.assertRaises(Forbidden):  # analyst role cannot approve at all
            self.P.decide(self.analyst, sid, "approve")
        self.P.decide(self.appr, sid, "approve", "reviewed")
        self.assertEqual(self.P.shield(sid)["state"], "approved")

    def test_artifact_swap_after_validation_is_rejected(self):
        sid = self.validated()
        self.P.attach_artifact("alice", sid, b"different bytes", UN)   # digest changes -> validations stale
        with self.assertRaises(PolicyError):
            self.P.request_approval("alice", sid)

    def test_artifact_cannot_change_after_approval(self):
        sid = self.validated()
        self.P.request_approval("alice", sid)
        with self.assertRaises(PolicyError):
            self.P.attach_artifact("alice", sid, b"swap", UN)

    def test_deploy_requires_approval_and_online_host(self):
        sid, hid = self.validated(), self.host()
        with self.assertRaises(PolicyError):
            self.P.deploy(self.appr, sid, [hid])           # not approved
        self.P.request_approval("alice", sid)
        self.P.decide(self.appr, sid, "approve")
        with self.assertRaises(Forbidden):
            self.P.deploy(self.analyst, sid, [hid])
        self.s.db.x("UPDATE hosts SET last_seen=last_seen-1000")
        with self.assertRaisesRegex(PolicyError, "not reporting"):
            self.P.deploy(self.appr, sid, [hid])
        self.assertEqual(self.s.db.one("SELECT COUNT(*) n FROM jobs")["n"], 0)  # failed deploy leaves nothing behind

    def test_validation_expiry_blocks_deploy(self):
        sid, hid = self.validated(), self.host()
        self.P.request_approval("alice", sid)
        self.P.decide(self.appr, sid, "approve")
        self.s.db.x("UPDATE validations SET ts=ts-%d" % (self.P.validation_ttl + 5))
        with self.assertRaisesRegex(PolicyError, "older than"):
            self.P.deploy(self.appr, sid, [hid])

    @unittest.skipUnless(shutil.which("clang"), "clang required")
    def test_static_check_real_compiler(self):
        self.assertTrue(self.validated(src=GOOD_C))
        sid = self.P.create_shield("alice", "bad-src-shield", source_c=BAD_C)
        self.P.attach_artifact("alice", sid, UP, UN)
        ok, detail = self.P.static_check("alice", sid)
        self.assertFalse(ok)
        self.assertIn("error", detail)

    def test_static_check_forbidden_helper(self):
        sid = self.P.create_shield("alice", "forbidden-helper", source_c=GOOD_C + "// bpf_probe_write_user(x);\n")
        self.P.attach_artifact("alice", sid, UP, UN)
        ok, detail = self.P.static_check("alice", sid)
        self.assertFalse(ok)
        self.assertIn("bpf_probe_write_user", detail)


if __name__ == "__main__":
    unittest.main()
