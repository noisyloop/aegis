"""Command lines must match Shirudo's documented CLI (Documentation/reference/cli/*.rst).

This verifies what we *send* to shirudo. It cannot prove shirudo accepts it: that needs a Shirudo
target (patched bpf-next kernel + TPM 2.0), see docs/SHIRUDO_ASSESSMENT.md.
"""
import json
import unittest

from aegis.shirudo import Shirudo, ShirudoError


class Rec:
    def __init__(self, rc=0, out="{}"):
        self.calls, self.rc, self.out = [], rc, out

    def __call__(self, argv, timeout):
        self.calls.append(argv)
        return self.rc, self.out, ""


class Contract(unittest.TestCase):
    def test_target_commands(self):
        r = Rec(out=json.dumps({"upatches": [], "status": "ok"}))
        s = Shirudo("/x/shirudo", r)
        s.status(); s.upatch_list(); s.load("/t/a.upatch", expect_chain="ab" * 32); s.unload("/t/a.unload")
        self.assertEqual(r.calls, [
            ["/x/shirudo", "status", "--json"],
            ["/x/shirudo", "upatch", "list", "--json"],
            ["/x/shirudo", "upatch", "load", "--report=-", "--expect-chain=" + "ab" * 32, "/t/a.upatch"],
            ["/x/shirudo", "upatch", "unload", "--report=-", "/t/a.unload"]])

    def test_operator_commands(self):
        r = Rec(out=json.dumps({"payload_sha256": "0" * 64}))
        s = Shirudo("/x/shirudo", r)
        s.build_upatch("/s/a.bpf.c", "/o/a.upatch", "a", keys_dir="/k", vmlinux="/v/vmlinux.h")
        s.upatch_info("/o/a.upatch")
        s.build_unload("a", "0" * 64, "/o/a.unload", keys_dir="/k")
        self.assertEqual(r.calls, [
            ["/x/shirudo", "build", "/s/a.bpf.c", "-o", "/o/a.upatch", "--name", "a", "--keys-dir=/k", "--vmlinux", "/v/vmlinux.h"],
            ["/x/shirudo", "upatch", "info", "--json", "/o/a.upatch"],
            ["/x/shirudo", "build", "--unload", "a", "--payload-sha256", "0" * 64, "-o", "/o/a.unload", "--keys-dir=/k"]])

    def test_failure_and_missing_binary_are_loud(self):
        with self.assertRaises(ShirudoError):
            Shirudo("/x/shirudo", Rec(rc=2)).status()
        with self.assertRaises(ShirudoError):
            Shirudo("/nonexistent/shirudo").status()
        self.assertFalse(Shirudo("/nonexistent/shirudo").available())

    def test_load_nonzero_is_returned_not_raised(self):
        rc, _, _ = Shirudo("/x/shirudo", Rec(rc=1)).load("/t/a.upatch")
        self.assertEqual(rc, 1)  # the engine decides what a failed load means


if __name__ == "__main__":
    unittest.main()
