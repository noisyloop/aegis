"""scripts/lab.sh drives the real Aegis HTTP API (in-process server); only the sandbox command is the test fixture."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest

from tests.helpers import Server
from tests.test_llm_agents import BEE

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@unittest.skipUnless(shutil.which("jq") and shutil.which("curl"), "jq and curl required")
class LabScript(unittest.TestCase):
    def setUp(self):
        self.cat = tempfile.TemporaryDirectory()
        with open(os.path.join(self.cat.name, "a.bee"), "w") as f:
            f.write(BEE)
        self.s = Server({"catalog_dir": self.cat.name})
        self.s.user("alice", "analyst")
        self.s.user("bob", "approver")
        for n in ("a.upatch", "a.unload"):
            with open(os.path.join(self.cat.name, n), "wb") as f:
                f.write(b"signed-bytes-" + n.encode())
        self.addCleanup(self.cat.cleanup)
        self.addCleanup(self.s.close)

    def sh(self, script):
        p = subprocess.run(["bash", "-c", "set -u; source scripts/lab.sh; " + script], cwd=ROOT, capture_output=True, text=True,
                           env={**os.environ, "AEGIS_URL": self.s.url, "PW": "correct horse battery", "D": self.cat.name}, timeout=120)
        return p

    def test_catalog_shield_to_deploy_and_manual_rollback(self):
        hid, tok = self.s.P.register_host("admin", "lab-target")
        self.s.P.agent_report(self.s.app.auth.host_for(tok), {"metrics": {"cpu": 5, "mem": 30}})
        p = self.sh('A=$(aegis_login alice "$PW"); B=$(aegis_login bob "$PW");'
                    'SID=$(aegis_new_shield "$A" "$B" CVE-2026-31431 cve-2026-31431-af-alg-block "$D/a.upatch" "$D/a.unload") || exit 1;'
                    'aegis_deploy "$B" "$SID" %d >/dev/null || exit 2; aegis_shield "$B" "$SID"; aegis_rollback "$B" "$SID"' % hid)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("approved", p.stderr)
        shield = json.loads(p.stdout[:p.stdout.rindex("}", 0, p.stdout.index('{"deployments"')) + 1])
        self.assertEqual(shield["name"], "cve-2026-31431-af-alg-block")      # matched from the catalog
        self.assertEqual(shield["state"], "deployed")
        self.assertEqual(shield["deployments"][0]["state"], "queued")
        self.assertEqual(self.s.db.one("SELECT state FROM deployments")["state"], "rolling_back")

    def test_errors_surface_and_fail(self):
        p = self.sh('aegis_login alice "wrong password!!"')
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("ERROR: invalid credentials", p.stderr)
        p = self.sh('A=$(aegis_login alice "$PW"); aegis_deploy "$A" 1 1')   # analyst may not deploy
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("lacks permission", p.stderr)

    def test_failed_sandbox_stops_the_flow(self):
        with open(os.path.join(self.cat.name, "a.upatch"), "wb") as f:
            f.write(b"this one is BAD")      # the fixture sandbox rejects it
        p = self.sh('A=$(aegis_login alice "$PW"); B=$(aegis_login bob "$PW"); aegis_new_shield "$A" "$B" - lab-x "$D/a.upatch" "$D/a.unload"')
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("sandbox validation FAILED", p.stderr)
        self.assertEqual(self.s.db.one("SELECT state FROM shields")["state"], "built")


if __name__ == "__main__":
    unittest.main()
