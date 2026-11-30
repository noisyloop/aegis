"""Probe for the CVE-2026-31431 AF_ALG mitigation (Shirudo catalog: cve-2026-31431-af-alg-block).

usage: probe_af_alg.py reachable|blocked
Exit 0 when the observed state equals the expected one, 1 when it differs, 2 when inconclusive
(e.g. the kernel has no AF_ALG at all, so the probe proves nothing).
"""
import socket
import sys

AF_ALG = 38
want = sys.argv[1] if len(sys.argv) > 1 else ""
if want not in ("reachable", "blocked"):
    sys.exit("usage: probe_af_alg.py reachable|blocked")
try:
    socket.socket(AF_ALG, socket.SOCK_SEQPACKET, 0).close()
    state = "reachable"
except PermissionError:          # the shield's lsm/socket_create returns -EPERM
    state = "blocked"
except OSError as e:             # EAFNOSUPPORT etc.: AF_ALG absent, probe is meaningless here
    print("inconclusive: %s" % e)
    sys.exit(2)
print(state)
sys.exit(0 if state == want else 1)
