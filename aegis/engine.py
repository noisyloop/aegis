"""Shield lifecycle: validation gates, human approval, deployment, monitoring, rollback.

States of a shield:  draft -> built -> pending_approval -> approved -> deployed -> rolled_back
                                         \\-> rejected
A shield can only reach `pending_approval` with passing static + sandbox records for the exact
artifact digest, and only reaches production via a recorded decision by a different human.
"""
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import tempfile
import time

from . import audit, health
from .auth import Auth, Forbidden
from .db import dumps

ACTIVE_DEP = ("queued", "loading", "monitoring", "active")
FORBIDDEN_HELPERS = ["bpf_probe_write_user", "bpf_override_return", "bpf_send_signal", "bpf_send_signal_thread"]
MAX_ARTIFACT = 16 * 1024 * 1024  # Shirudo's documented .upatch limit


class PolicyError(Exception):
    """A lifecycle rule refused the action (HTTP 409)."""


class SandboxNotConfigured(PolicyError):
    pass


def sha256(b):
    return hashlib.sha256(b).hexdigest()


class Platform:
    def __init__(self, db, cfg=None, notifier=None, shirudo=None, clock=time.time):
        self.db, self.cfg, self.notifier, self.shirudo, self.now = db, cfg or {}, notifier, shirudo, clock
        self.policy = health.Policy.from_dict(self.cfg.get("policy"))
        self.validation_ttl = self.cfg.get("validation_ttl_s", 86400)
        self.approval_ttl = self.cfg.get("approval_ttl_s", 86400)
        self.stale_after = self.cfg.get("stale_after_s", 180)

    # ---- helpers -------------------------------------------------------------------------
    def _alert(self, sev, title, detail=None, host_id=None):
        if self.notifier:
            self.notifier.alert(sev, title, detail, host_id)

    def _publish(self, ev, data):
        if self.notifier:
            self.notifier.publish(ev, data)

    def shield(self, sid):
        s = self.db.one("SELECT * FROM shields WHERE id=?", (sid,))
        if not s:
            raise PolicyError("no such shield")
        return s

    def host_online(self, h):
        return bool(h["last_seen"]) and self.now() - h["last_seen"] <= self.stale_after

    # ---- shield creation -----------------------------------------------------------------
    def create_shield(self, actor, name, finding_id=None, origin="upload", rationale=None, source_c=None):
        if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{2,62}", name or ""):
            raise PolicyError("shield name must match [a-z0-9][a-z0-9._-]{2,62}")
        t = self.now()
        with self.db.tx():
            sid = self.db.x("INSERT INTO shields(finding_id,name,state,origin,rationale,source_c,created_by,created,updated)"
                            " VALUES(?,?,?,?,?,?,?,?,?)", (finding_id, name, "draft", origin, rationale, source_c, actor, t, t))
            audit.append(self.db, actor, "shield.create", str(sid), {"name": name, "origin": origin, "finding": finding_id})
        return sid

    def attach_artifact(self, actor, sid, upatch, unload):
        if not upatch or not unload:
            raise PolicyError("both the signed .upatch and the signed unload directive are required")
        if len(upatch) > MAX_ARTIFACT or len(unload) > MAX_ARTIFACT:
            raise PolicyError("artifact exceeds 16 MiB")
        with self.db.tx():
            s = self.shield(sid)
            if s["state"] not in ("draft", "built", "rejected"):
                raise PolicyError("artifact can only change while draft/built/rejected, not %s" % s["state"])
            d = sha256(upatch)
            self.db.x("UPDATE shields SET upatch=?, unload=?, artifact_sha256=?, state='built', updated=? WHERE id=?",
                      (upatch, unload, d, self.now(), sid))
            audit.append(self.db, actor, "shield.artifact", str(sid), {"sha256": d, "unload_sha256": sha256(unload)})
        return d

    def build_from_source(self, actor, sid):
        """Operator-side: compile + sign with the real `shirudo build`, then sign an unload directive."""
        if not self.shirudo:
            raise PolicyError("no shirudo binary configured on this server")
        s = self.shield(sid)
        if not s["source_c"]:
            raise PolicyError("shield has no source to build")
        keys = self.cfg.get("keys_dir")
        with tempfile.TemporaryDirectory(prefix="aegis-build-") as d:
            src, out, unl = (os.path.join(d, n) for n in (s["name"] + ".bpf.c", s["name"] + ".upatch", s["name"] + ".unload"))
            with open(src, "w") as f:
                f.write(s["source_c"])
            self.shirudo.build_upatch(src, out, s["name"], keys_dir=keys, vmlinux=self.cfg.get("vmlinux_h"))
            digest = self.shirudo.upatch_info(out)["payload_sha256"]
            self.shirudo.build_unload(s["name"], digest, unl, keys_dir=keys)
            with open(out, "rb") as a, open(unl, "rb") as b:
                return self.attach_artifact(actor, sid, a.read(), b.read())

    # ---- validation ----------------------------------------------------------------------
    def _record(self, sid, kind, passed, sha, detail, actor):
        with self.db.tx():
            self.db.x("INSERT INTO validations(shield_id,kind,passed,artifact_sha256,detail,actor,ts) VALUES(?,?,?,?,?,?,?)",
                      (sid, kind, int(passed), sha, detail[:4000], actor, self.now()))
            audit.append(self.db, actor, "shield.validate." + kind, str(sid), {"passed": bool(passed), "sha256": sha})

    def static_check(self, actor, sid):
        """Compile the shield source for the BPF target with -Werror and scan for risky helpers."""
        s = self.shield(sid)
        if not s["artifact_sha256"]:
            raise PolicyError("attach or build the artifact first")
        if not s["source_c"]:
            raise PolicyError("no source available; sandbox validation is the only gate for binary-only shields")
        found = [h for h in self.cfg.get("forbidden_helpers", FORBIDDEN_HELPERS) if re.search(r"\b%s\b" % h, s["source_c"])]
        detail, ok = "", not found
        if found:
            detail = "forbidden helpers referenced: %s" % ", ".join(found)
        else:
            clang = self.cfg.get("clang", "clang")
            with tempfile.TemporaryDirectory(prefix="aegis-static-") as d:
                src, obj = os.path.join(d, "s.bpf.c"), os.path.join(d, "s.bpf.o")
                with open(src, "w") as f:
                    f.write(s["source_c"])
                cmd = [clang, "-target", "bpf", "-O2", "-g", "-Wall", "-Wextra", "-Werror", "-c", src, "-o", obj,
                       *self.cfg.get("clang_flags", [])]
                try:
                    p = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
                    ok, detail = p.returncode == 0, (p.stderr or "compiled cleanly").strip()
                except (OSError, subprocess.TimeoutExpired) as e:
                    ok, detail = False, "compiler unavailable: %s" % e
        self._record(sid, "static", ok, s["artifact_sha256"], detail, actor)
        return ok, detail

    def sandbox_validate(self, actor, sid):
        """Run the operator-configured sandbox command against the artifact.

        Contract: argv = sandbox.command + [upatch_path, unload_path]; exit 0 and a JSON object
        on stdout {"passed": bool, "detail": str}. The command must load the shield into a
        disposable Shirudo target (see docs/SANDBOX.md), exercise it, and tear the target down.
        """
        sb = self.cfg.get("sandbox") or {}
        if not sb.get("command"):
            raise SandboxNotConfigured("no sandbox.command configured; shields cannot be validated, so none can reach approval")
        s = self.shield(sid)
        if not s["upatch"]:
            raise PolicyError("attach or build the artifact first")
        with tempfile.TemporaryDirectory(prefix="aegis-sbx-") as d:
            up, un = os.path.join(d, "shield.upatch"), os.path.join(d, "shield.unload")
            for p, b in ((up, s["upatch"]), (un, s["unload"])):
                with open(p, "wb") as f:
                    f.write(b)
            try:
                p = subprocess.run([*sb["command"], up, un], capture_output=True, text=True, timeout=sb.get("timeout", 900),
                                   env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": d})
                res = json.loads(p.stdout.strip().splitlines()[-1]) if p.returncode == 0 and p.stdout.strip() else {}
                ok = p.returncode == 0 and res.get("passed") is True
                detail = str(res.get("detail", "")) or (p.stderr.strip()[:1000] or "exit %d" % p.returncode)
            except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError, IndexError) as e:
                ok, detail = False, "sandbox run failed: %s" % e
        self._record(sid, "sandbox", ok, s["artifact_sha256"], detail, actor)
        return ok, detail

    def _gates(self, s):
        """Return list of unmet validation requirements for the shield's current artifact."""
        missing, t = [], self.now()
        needed = ["sandbox"] + (["static"] if s["source_c"] else [])
        for kind in needed:
            r = self.db.one("SELECT passed, ts FROM validations WHERE shield_id=? AND kind=? AND artifact_sha256=? "
                            "ORDER BY id DESC LIMIT 1", (s["id"], kind, s["artifact_sha256"]))
            if not r or not r["passed"]:
                missing.append("%s validation has not passed for this artifact" % kind)
            elif t - r["ts"] > self.validation_ttl:
                missing.append("%s validation is older than %ds" % (kind, self.validation_ttl))
        return missing

    # ---- approval ------------------------------------------------------------------------
    def request_approval(self, actor, sid):
        with self.db.tx():
            s = self.shield(sid)
            if s["state"] != "built":
                raise PolicyError("shield must be 'built', is '%s'" % s["state"])
            missing = self._gates(s)
            if missing:
                raise PolicyError("; ".join(missing))
            self.db.x("UPDATE shields SET state='pending_approval', updated=? WHERE id=?", (self.now(), sid))
            audit.append(self.db, actor, "shield.request_approval", str(sid), {"sha256": s["artifact_sha256"]})
        self._alert("info", "Shield %s awaits approval" % s["name"], "shield #%d" % sid)

    def decide(self, user, sid, decision, comment=""):
        Auth.require(user, "shield.approve")
        if decision not in ("approve", "reject"):
            raise PolicyError("decision must be approve or reject")
        with self.db.tx():
            s = self.shield(sid)
            if s["state"] != "pending_approval":
                raise PolicyError("shield is '%s', not pending approval" % s["state"])
            if user["username"] == s["created_by"]:
                raise Forbidden("separation of duties: the author of a shield cannot decide on it")
            if decision == "approve":
                missing = self._gates(s)
                if missing:
                    raise PolicyError("; ".join(missing))
            new = "approved" if decision == "approve" else "rejected"
            self.db.x("INSERT INTO approvals(shield_id,decision,approver,comment,artifact_sha256,ts) VALUES(?,?,?,?,?,?)",
                      (sid, decision, user["username"], comment, s["artifact_sha256"], self.now()))
            self.db.x("UPDATE shields SET state=?, updated=? WHERE id=?", (new, self.now(), sid))
            audit.append(self.db, user["username"], "shield." + decision, str(sid), {"comment": comment, "sha256": s["artifact_sha256"]})

    # ---- deployment ----------------------------------------------------------------------
    def deploy(self, user, sid, host_ids):
        Auth.require(user, "shield.deploy")
        if not host_ids:
            raise PolicyError("choose at least one host")
        created = []
        with self.db.tx():
            s = self.shield(sid)
            if s["state"] not in ("approved", "deployed"):
                raise PolicyError("shield is '%s'; only approved shields can be deployed" % s["state"])
            ap = self.db.one("SELECT * FROM approvals WHERE shield_id=? AND decision='approve' ORDER BY id DESC LIMIT 1", (sid,))
            if not ap or ap["artifact_sha256"] != s["artifact_sha256"]:
                raise PolicyError("no approval covers the current artifact")
            if self.now() - ap["ts"] > self.approval_ttl:
                raise PolicyError("approval expired; request approval again")
            missing = self._gates(s)
            if missing:
                raise PolicyError("; ".join(missing))
            for hid in host_ids:
                h = self.db.one("SELECT * FROM hosts WHERE id=?", (hid,))
                if not h:
                    raise PolicyError("no such host %s" % hid)
                if not self.host_online(h):
                    raise PolicyError("host %s is not reporting; refusing to deploy blind" % h["name"])
                if self.db.one("SELECT 1 FROM deployments WHERE shield_id=? AND host_id=? AND state IN (%s)"
                               % ",".join("?" * len(ACTIVE_DEP)), (sid, hid, *ACTIVE_DEP)):
                    raise PolicyError("shield already deployed on host %s" % h["name"])
                base = health.baseline(self.db.q("SELECT cpu, mem FROM metrics WHERE host_id=? AND ts>=? ORDER BY ts",
                                                 (hid, self.now() - 600)))
                t = self.now()
                did = self.db.x("INSERT INTO deployments(shield_id,host_id,state,baseline,created,updated) VALUES(?,?,?,?,?,?)",
                                (sid, hid, "queued", dumps(base), t, t))
                self.db.x("INSERT INTO jobs(deployment_id,host_id,kind,created,updated) VALUES(?,?,?,?,?)", (did, hid, "load", t, t))
                created.append(did)
            self.db.x("UPDATE shields SET state='deployed', updated=? WHERE id=?", (self.now(), sid))
            audit.append(self.db, user["username"], "shield.deploy", str(sid), {"hosts": host_ids, "deployments": created})
        return created

    def rollback(self, user, sid, host_ids=None):
        Auth.require(user, "shield.rollback")
        deps = self.db.q("SELECT * FROM deployments WHERE shield_id=? AND state IN ('queued','loading','monitoring','active')", (sid,))
        if host_ids:
            deps = [d for d in deps if d["host_id"] in host_ids]
        if not deps:
            raise PolicyError("nothing to roll back")
        for d in deps:
            self._begin_rollback(d, "manual rollback by %s" % user["username"], user["username"])
        return [d["id"] for d in deps]

    def _begin_rollback(self, dep, reason, actor):
        with self.db.tx():
            cur = self.db.one("SELECT state FROM deployments WHERE id=?", (dep["id"],))
            if cur["state"] not in ACTIVE_DEP:
                return
            t = self.now()
            self.db.x("UPDATE deployments SET state='rolling_back', reason=?, updated=? WHERE id=?", (reason[:500], t, dep["id"]))
            # A load that was never delivered is simply cancelled.
            self.db.x("UPDATE jobs SET state='cancelled', updated=? WHERE deployment_id=? AND kind='load' AND state='pending'", (t, dep["id"]))
            self.db.x("INSERT INTO jobs(deployment_id,host_id,kind,created,updated) VALUES(?,?,?,?,?)", (dep["id"], dep["host_id"], "unload", t, t))
            audit.append(self.db, actor, "deployment.rollback", str(dep["id"]), {"reason": reason})
        self._alert("critical" if actor.startswith("system") else "warning",
                    "Rolling back shield on host #%d" % dep["host_id"], reason, dep["host_id"])

    # ---- host agent protocol -------------------------------------------------------------
    def agent_report(self, host, payload):
        t = self.now()
        m = payload.get("metrics") or {}
        with self.db.tx():
            self.db.x("UPDATE hosts SET last_seen=?, shirudo_status=?, upatches=?, sysinfo=? WHERE id=?",
                      (t, dumps(payload.get("shirudo_status")), dumps(payload.get("upatches")), dumps(payload.get("sysinfo")), host["id"]))
            if m:
                self.db.x("INSERT INTO metrics(host_id,ts,cpu,mem,net_rx,net_tx,load1) VALUES(?,?,?,?,?,?,?)",
                          (host["id"], t, m.get("cpu"), m.get("mem"), m.get("net_rx"), m.get("net_tx"), m.get("load1")))
            for ev in payload.get("events") or []:
                self._agent_event(host, ev)
            jobs = self.db.q("SELECT * FROM jobs WHERE host_id=? AND (state='pending' OR (state='sent' AND updated<?)) ORDER BY id",
                             (host["id"], t - 120))
            out = []
            for j in jobs:
                dep = self.db.one("SELECT * FROM deployments WHERE id=?", (j["deployment_id"],))
                s = self.shield(dep["shield_id"])
                if j["kind"] == "load":
                    bad = self._approval_mismatch(s)
                    if bad:
                        self._refuse_load(j, dep, host, bad)
                        continue
                self.db.x("UPDATE jobs SET state='sent', updated=? WHERE id=?", (t, j["id"]))
                out.append({"id": j["id"], "kind": j["kind"], "name": s["name"], "sha256": s["artifact_sha256"],
                            "unload_sha256": sha256(s["unload"]), "watch": vars(self.policy)})
        self._publish("host", {"id": host["id"], "name": host["name"]})
        return out

    def _approval_mismatch(self, s):
        """Independent check that the bytes about to be loaded are the bytes a human approved.

        The shield row's own digest is not enough: whoever can rewrite the blob can rewrite that
        column too. The approval record was written at decision time, so compare against it.
        """
        ap = self.db.one("SELECT artifact_sha256 FROM approvals WHERE shield_id=? AND decision='approve' ORDER BY id DESC LIMIT 1", (s["id"],))
        if not ap:
            return "no approval on record"
        if not s["upatch"] or sha256(s["upatch"]) != ap["artifact_sha256"] or s["artifact_sha256"] != ap["artifact_sha256"]:
            return "stored artifact does not match the approved digest"
        return None

    def _refuse_load(self, job, dep, host, why):
        t = self.now()
        self.db.x("UPDATE jobs SET state='failed', result=?, updated=? WHERE id=?", (dumps({"refused": why}), t, job["id"]))
        self.db.x("UPDATE deployments SET state='failed', reason=?, updated=? WHERE id=?", ("refused by server: " + why, t, dep["id"]))
        audit.append(self.db, "system:integrity", "deployment.refused", str(dep["id"]), {"reason": why})
        self._alert("critical", "Refused to load shield on %s: %s" % (host["name"], why), "deployment #%d" % dep["id"], host["id"])
        self._settle_shield(dep["shield_id"])

    def _agent_event(self, host, ev):
        if ev.get("type") != "local_rollback":
            return
        dep = self.db.one("SELECT * FROM deployments WHERE id=(SELECT deployment_id FROM jobs WHERE id=? AND host_id=?)",
                          (ev.get("job_id"), host["id"]))
        if not dep or dep["state"] not in ACTIVE_DEP + ("rolling_back",):
            return
        ok = ev.get("rc") == 0
        self.db.x("UPDATE deployments SET state=?, reason=?, updated=? WHERE id=?",
                  ("rolled_back" if ok else "rollback_failed", ("on-host watchdog: " + str(ev.get("reason")))[:500], self.now(), dep["id"]))
        self.db.x("UPDATE jobs SET state='cancelled', updated=? WHERE deployment_id=? AND kind='unload' AND state IN ('pending','sent')",
                  (self.now(), dep["id"]))
        audit.append(self.db, "agent:" + host["name"], "deployment.local_rollback", str(dep["id"]), ev)
        self._alert("critical", "Host watchdog %s shield on %s" % ("rolled back" if ok else "FAILED to roll back", host["name"]),
                    str(ev.get("reason")), host["id"])
        self._settle_shield(dep["shield_id"])

    def job_artifact(self, host, job_id, which):
        j = self.db.one("SELECT * FROM jobs WHERE id=? AND host_id=?", (job_id, host["id"]))
        if not j or j["state"] not in ("sent", "pending"):
            raise PolicyError("no such open job")
        s = self.shield(self.db.one("SELECT shield_id FROM deployments WHERE id=?", (j["deployment_id"],))["shield_id"])
        if which == "upatch" and j["kind"] == "load":
            if self._approval_mismatch(s):
                raise PolicyError("artifact does not match the approved digest")
            return s["upatch"]
        if which == "unload":
            return s["unload"]
        raise PolicyError("artifact not available for this job")

    def job_result(self, host, job_id, res):
        with self.db.tx():
            j = self.db.one("SELECT * FROM jobs WHERE id=? AND host_id=?", (job_id, host["id"]))
            if not j or j["state"] in ("done", "failed", "cancelled"):
                raise PolicyError("no such open job")
            dep = self.db.one("SELECT * FROM deployments WHERE id=?", (j["deployment_id"],))
            t, rc = self.now(), res.get("rc")
            text = (str(res.get("stdout", ""))[:2000] + str(res.get("stderr", ""))[:2000])
            ok = rc == 0 or (j["kind"] == "unload" and "already_unloaded" in text)
            self.db.x("UPDATE jobs SET state=?, result=?, updated=? WHERE id=?",
                      ("done" if ok else "failed", dumps({"rc": rc, "out": text[:3000]}), t, job_id))
            if j["kind"] == "load":
                if dep["state"] != "queued" and dep["state"] != "loading":
                    pass  # rollback already began; the unload job handles the rest
                elif ok:
                    self.db.x("UPDATE deployments SET state='monitoring', monitor_until=?, updated=? WHERE id=?",
                              (t + self.policy.monitor_seconds, t, dep["id"]))
                else:
                    self.db.x("UPDATE deployments SET state='failed', reason=?, updated=? WHERE id=?", (text[:500], t, dep["id"]))
                    self._alert("warning", "Shield load failed on %s" % host["name"], text[:500], host["id"])
            else:
                self.db.x("UPDATE deployments SET state=?, updated=? WHERE id=?", ("rolled_back" if ok else "rollback_failed", t, dep["id"]))
                if not ok:
                    self._alert("critical", "ROLLBACK FAILED on %s: operator action required" % host["name"], text[:500], host["id"])
            audit.append(self.db, "agent:" + host["name"], "job.result", str(job_id), {"kind": j["kind"], "ok": ok, "rc": rc})
        self._settle_shield(dep["shield_id"])

    def _settle_shield(self, sid):
        deps = self.db.q("SELECT state FROM deployments WHERE shield_id=?", (sid,))
        if deps and all(d["state"] in ("rolled_back", "failed", "rollback_failed") for d in deps):
            self.db.x("UPDATE shields SET state='rolled_back', updated=? WHERE id=? AND state='deployed'", (self.now(), sid))

    # ---- server-side monitor ---------------------------------------------------------------
    def health_tick(self):
        """Second layer of rollback: evaluate every monitored deployment from the server's view."""
        t = self.now()
        for dep in self.db.q("SELECT * FROM deployments WHERE state='monitoring'"):
            h = self.db.one("SELECT * FROM hosts WHERE id=?", (dep["host_id"],))
            reasons = []
            if not h["last_seen"] or t - h["last_seen"] > self.policy.heartbeat_grace_s:
                reasons.append("host stopped reporting for >%ds after load" % self.policy.heartbeat_grace_s)
            else:
                since = dep["updated"] if dep["updated"] else dep["created"]
                samples = self.db.q("SELECT cpu, mem FROM metrics WHERE host_id=? AND ts>=? ORDER BY ts", (h["id"], since))
                status = json.loads(h["shirudo_status"]) if h["shirudo_status"] else None
                v = health.evaluate(json.loads(dep["baseline"] or "{}"), samples, status, self.policy)
                reasons = v.reasons
            if reasons:
                self._begin_rollback(dep, "; ".join(reasons), "system:autorollback")
            elif t >= (dep["monitor_until"] or 0):
                self.db.x("UPDATE deployments SET state='active', updated=? WHERE id=?", (t, dep["id"]))
                audit.append(self.db, "system:monitor", "deployment.active", str(dep["id"]))
                self._alert("info", "Shield stable on %s" % h["name"], "monitoring window passed", h["id"])

    # ---- hosts ----------------------------------------------------------------------------
    def register_host(self, actor, name):
        import secrets
        from .auth import sha
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,63}", name or ""):
            raise PolicyError("invalid host name")
        token = secrets.token_urlsafe(32)
        try:
            with self.db.tx():
                hid = self.db.x("INSERT INTO hosts(name,token_hash,created) VALUES(?,?,?)", (name, sha(token), self.now()))
                audit.append(self.db, actor, "host.register", name)
        except sqlite3.IntegrityError as e:
            raise PolicyError("host already exists") from e
        return hid, token
