"""Logic test for scripts/sandbox-via-test-vm.sh using STAND-INS: a fake `ssh` that runs the remote
command locally and a fake `shirudo-runtime`. It proves the script's control flow and its JSON
contract, NOT that it works against a real Shirudo VM (that is roadmap item 1)."""
import json
import os
import stat
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "sandbox-via-test-vm.sh")

FAKE_SSH = """#!/bin/bash
while [ $# -gt 0 ]; do case "$1" in -i|-p|-o) shift 2;; root@127.0.0.1) shift; break;; *) shift;; esac; done
exec bash -c "$*"
"""
FAKE_SHIRUDO = """#!/bin/bash
S="$FAKE_DIR/loaded"; echo "$*" >> "$FAKE_DIR/calls"
case "$1 $2" in
  "status --json") echo "{\\"status\\": \\"${FAKE_STATUS:-ok}\\"}";;
  "upatch list") n=$(cat "$S" 2>/dev/null || echo 0); echo "{\\"schema\\":1,\\"upatches\\":[{\\"name\\":\\"x\\",\\"loaded\\":$([ "$n" = 1 ] && echo true || echo false)}]}";;
  "upatch load") [ "${FAKE_LOAD_RC:-0}" = 0 ] && echo 1 > "$S"; echo "load report"; exit ${FAKE_LOAD_RC:-0};;
  "upatch unload") [ "${FAKE_UNLOAD_RC:-0}" = 0 ] && echo 0 > "$S"; exit ${FAKE_UNLOAD_RC:-0};;
esac
"""


class SandboxScript(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        d = self.t.name
        self.bin, self.state = os.path.join(d, "bin"), os.path.join(d, "state")
        os.makedirs(self.bin)
        os.makedirs(self.state)
        for name, body in (("ssh", FAKE_SSH), ("shirudo-runtime", FAKE_SHIRUDO)):
            p = os.path.join(self.bin, name)
            with open(p, "w") as f:
                f.write(body)
            os.chmod(p, 0o755)
        with open(os.path.join(self.state, "ssh.port"), "w") as f:
            f.write("2222")
        os.makedirs(os.path.join(self.state, "ssh"))
        for n in ("s.upatch", "s.unload"):
            with open(os.path.join(d, n), "wb") as f:
                f.write(b"x")
        self.up, self.un = os.path.join(d, "s.upatch"), os.path.join(d, "s.unload")
        self.addCleanup(self.t.cleanup)

    def run_script(self, **env):
        e = {**os.environ, "PATH": self.bin + ":" + os.environ["PATH"], "FAKE_DIR": self.t.name, "AEGIS_SANDBOX_SOAK": "0", **env}
        p = subprocess.run([SCRIPT, self.state, "none", self.up, self.un], capture_output=True, text=True, env=e, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        with open(os.path.join(self.t.name, "calls")) as f:
            return json.loads(p.stdout.strip().splitlines()[-1]), f.read().splitlines()

    def test_pass_path_loads_then_unloads(self):
        res, calls = self.run_script()
        self.assertTrue(res["passed"], res)
        ops = [c.split()[1] for c in calls if c.startswith("upatch load") or c.startswith("upatch unload")]
        self.assertEqual(ops, ["load", "unload"])

    def test_load_failure_is_a_failed_validation(self):
        res, calls = self.run_script(FAKE_LOAD_RC="1")
        self.assertFalse(res["passed"])
        self.assertIn("load failed", res["detail"])
        self.assertFalse(any(c.startswith("upatch unload") for c in calls))   # nothing loaded, nothing to unload

    def test_unhealthy_sandbox_fails_before_loading(self):
        res, calls = self.run_script(FAKE_STATUS="tampered")
        self.assertFalse(res["passed"])
        self.assertFalse(any(c.startswith("upatch load") for c in calls))

    def test_post_load_failure_triggers_cleanup_unload(self):
        # status flips to bad once the upatch is loaded: the script must fail AND unload again
        bad = FAKE_SHIRUDO.replace('"status --json") echo', '"status --json") [ "$(cat "$S" 2>/dev/null)" = 1 ] && FAKE_STATUS=lsm-off; echo')
        with open(os.path.join(self.bin, "shirudo-runtime"), "w") as f:
            f.write(bad)
        res, calls = self.run_script()
        self.assertFalse(res["passed"])
        self.assertIn("unloaded again", res["detail"])
        self.assertTrue(any(c.startswith("upatch unload") for c in calls))

    def test_unreachable_vm(self):
        os.remove(os.path.join(self.state, "ssh.port"))
        p = subprocess.run([SCRIPT, self.state, "none", self.up, self.un], capture_output=True, text=True, timeout=30)
        self.assertFalse(json.loads(p.stdout)["passed"])


if __name__ == "__main__":
    unittest.main()
