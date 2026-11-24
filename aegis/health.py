"""Health policy shared by the server-side monitor and the on-host watchdog.

Pure functions: given a pre-deployment baseline, recent samples and Shirudo's own
verdict, decide whether a freshly loaded shield looks harmful.
"""
from dataclasses import dataclass, field


@dataclass
class Policy:
    cpu_abs_pct: float = 90.0      # sustained CPU above this is a breach ...
    cpu_delta_pct: float = 30.0    # ... or this far above baseline
    mem_abs_pct: float = 95.0
    mem_delta_pct: float = 15.0
    min_samples: int = 3           # need this many post-load samples before judging load/memory
    monitor_seconds: int = 300     # how long a deployment stays under watch
    heartbeat_grace_s: int = 90    # silence longer than this while monitored is a breach

    @classmethod
    def from_dict(cls, d):
        known = {k: v for k, v in (d or {}).items() if k in cls.__dataclass_fields__}
        return cls(**known)


@dataclass
class Verdict:
    ok: bool
    reasons: list = field(default_factory=list)


def _mean(xs):
    xs = [x for x in xs if x is not None]
    return sum(xs) / len(xs) if xs else None


def baseline(samples):
    """samples: list of dicts with cpu/mem (percent). Returns {'cpu':mean,'mem':mean,'n':count}."""
    return {"cpu": _mean([s.get("cpu") for s in samples]), "mem": _mean([s.get("mem") for s in samples]), "n": len(samples)}


def evaluate(base, samples, shirudo_status, policy):
    """Return Verdict. Any single failed check marks the deployment unhealthy."""
    reasons = []
    st = (shirudo_status or {}).get("status")
    if shirudo_status is not None and st != "ok":
        reasons.append("shirudo status is %r (%s)" % (st, shirudo_status.get("reason")))
    if len(samples) >= policy.min_samples:
        cpu, mem = _mean([s.get("cpu") for s in samples]), _mean([s.get("mem") for s in samples])
        if cpu is not None:
            if cpu >= policy.cpu_abs_pct:
                reasons.append("cpu %.1f%% >= %.1f%%" % (cpu, policy.cpu_abs_pct))
            elif base.get("cpu") is not None and cpu - base["cpu"] >= policy.cpu_delta_pct:
                reasons.append("cpu rose %.1f points over baseline" % (cpu - base["cpu"]))
        if mem is not None:
            if mem >= policy.mem_abs_pct:
                reasons.append("memory %.1f%% >= %.1f%%" % (mem, policy.mem_abs_pct))
            elif base.get("mem") is not None and mem - base["mem"] >= policy.mem_delta_pct:
                reasons.append("memory rose %.1f points over baseline" % (mem - base["mem"]))
    return Verdict(not reasons, reasons)
