"""Thin adapter over the real `shirudo` command line.

Every command line below is taken from Shirudo's reference documentation
(Documentation/reference/cli/). Nothing here is emulated: if the binary is missing
or the kernel/TPM prerequisites are absent, calls fail loudly with ShirudoError.
"""
import json
import os
import subprocess

# On a target, only the runtime image's binary is accepted by shirudo (see read-status docs).
TARGET_BINARY = "/run/shirudo/runtime/usr/bin/shirudo"


class ShirudoError(Exception):
    def __init__(self, msg, rc=None, stdout="", stderr=""):
        super().__init__(msg)
        self.rc, self.stdout, self.stderr = rc, stdout, stderr


class Shirudo:
    def __init__(self, binary=TARGET_BINARY, runner=None, timeout=120):
        self.binary, self.timeout = binary, timeout
        self._run = runner or self._subprocess

    @staticmethod
    def _subprocess(argv, timeout, env=None):
        try:
            p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=env)
        except FileNotFoundError as e:
            raise ShirudoError("shirudo binary not found: %s" % argv[0]) from e
        except subprocess.TimeoutExpired as e:
            raise ShirudoError("timed out: %s" % " ".join(argv)) from e
        return p.returncode, p.stdout, p.stderr

    def available(self):
        return os.path.exists(self.binary) and os.access(self.binary, os.X_OK)

    def run(self, *args, check=True, env=None):
        argv = [self.binary, *map(str, args)]
        rc, out, err = self._run(argv, self.timeout, env) if env else self._run(argv, self.timeout)
        if check and rc != 0:
            raise ShirudoError("%s failed with exit %d: %s" % (" ".join(argv[:3]), rc, err.strip()[:500]), rc, out, err)
        return rc, out, err

    # --- target-side (run as root on the target) -------------------------------------------
    def status(self):
        """`shirudo status --json` exits 0 for every verdict, so the verdict is in the JSON."""
        _, out, _ = self.run("status", "--json")
        return json.loads(out)

    def upatch_list(self):
        _, out, _ = self.run("upatch", "list", "--json")
        return json.loads(out)["upatches"]

    def load(self, path, expect_chain=None):
        args = ["upatch", "load", "--report=-"]
        if expect_chain:
            args.append("--expect-chain=%s" % expect_chain)
        return self.run(*args, path, check=False)

    def unload(self, directive_path):
        # A signed unload directive is mandatory; Shirudo has no unsigned unload.
        return self.run("upatch", "unload", "--report=-", directive_path, check=False)

    # --- operator-side ---------------------------------------------------------------------
    def build_upatch(self, source, output, name, keys_dir=None, vmlinux=None):
        args = ["build", source, "-o", output, "--name", name]
        if keys_dir:
            args += ["--keys-dir=%s" % keys_dir]
        if vmlinux:
            args += ["--vmlinux", vmlinux]
        return self.run(*args)

    def upatch_info(self, upatch_path):
        _, out, _ = self.run("upatch", "info", "--json", upatch_path)
        return json.loads(out)

    def build_unload(self, name, payload_sha256, output, keys_dir=None):
        args = ["build", "--unload", name, "--payload-sha256", payload_sha256, "-o", output]
        if keys_dir:
            args += ["--keys-dir=%s" % keys_dir]
        return self.run(*args)
