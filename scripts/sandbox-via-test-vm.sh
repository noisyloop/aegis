#!/usr/bin/env bash
# Aegis sandbox command (contract: docs/SANDBOX.md) backed by a *second* Shirudo test VM.
#
# usage: sandbox-via-test-vm.sh <sandbox-vm-state-dir> <probe|none> <shield.upatch> <shield.unload>
#   probe = af_alg  also proves the CVE-2026-31431 mitigation changes behaviour (see probe_af_alg.py)
#
# Loads the shield into the sandbox VM, checks health and (optionally) the probe, soaks, unloads,
# and checks everything returned to baseline. Prints one JSON line; always exits 0 once started.
# NOT YET RUN AGAINST A REAL SHIRUDO VM: only against stubs (tests/test_sandbox_script.py).
set -uo pipefail

STATE=${1:?state dir} PROBE=${2:?probe name or none} UP=${3:?upatch} UN=${4:?unload}
HERE=$(cd "$(dirname "$0")" && pwd)
SOAK=${AEGIS_SANDBOX_SOAK:-20}
LOADED=0

emit() { python3 -c 'import json,sys; print(json.dumps({"passed": sys.argv[1] == "1", "detail": sys.argv[2][:900]}))' "$1" "$2"; exit 0; }
[ -s "$STATE/ssh.port" ] || emit 0 "no ssh.port in $STATE (is the sandbox VM running?)"
KEY="$STATE/ssh/id_ed25519"; [ -s "$STATE/ssh.key" ] && KEY=$(<"$STATE/ssh.key")
PORT=$(<"$STATE/ssh.port")
SSH=(ssh -i "$KEY" -p "$PORT" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
     -o LogLevel=ERROR -o ConnectTimeout=15 root@127.0.0.1)
SH=shirudo-runtime    # the test VM's wrapper for the trusted runtime binary

r() { "${SSH[@]}" "$@"; }
healthy() { r "$SH status --json" | python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("status") == "ok" else 1)'; }
nloaded() { r "$SH upatch list --json" | python3 -c 'import json,sys; print(sum(1 for u in json.load(sys.stdin)["upatches"] if u.get("loaded")))'; }
probe() { [ "$PROBE" = none ] || r "python3 - $1" < "$HERE/probe_af_alg.py"; }
unload() { r "$SH upatch unload --report=- $D/s.unload" 2>&1; }
fail() {
  local msg=$*
  if [ "$LOADED" = 1 ]; then unload >/dev/null 2>&1 && msg="$msg (shield was unloaded again)" || msg="$msg (WARNING: cleanup unload failed; sandbox VM needs a reset)"; fi
  emit 0 "$msg"
}

D=$(r 'mktemp -d /tmp/aegis-sbx.XXXXXX') || emit 0 "cannot reach sandbox VM over ssh"
r "cat > $D/s.upatch" < "$UP" && r "cat > $D/s.unload" < "$UN" || emit 0 "copying artifacts to the sandbox VM failed"

healthy || emit 0 "sandbox VM is not healthy (shirudo status != ok) before the test"
N0=$(nloaded) || emit 0 "cannot list upatches"
probe reachable || emit 0 "baseline probe failed: the vulnerable path is not reachable on the unshielded sandbox, so the test would prove nothing"

out=$(r "$SH upatch load --report=- $D/s.upatch" 2>&1) || emit 0 "shirudo upatch load failed: $out"
LOADED=1
[ "$(nloaded)" = "$((N0 + 1))" ] || fail "upatch list does not show exactly one new loaded upatch"
healthy || fail "shirudo status != ok after load"
probe blocked || fail "probe still sees the vulnerable path after load: the shield has no effect"
sleep "$SOAK"
healthy || fail "shirudo status != ok after ${SOAK}s soak"

out=$(unload) || { LOADED=0; emit 0 "shirudo upatch unload failed: $out"; }
LOADED=0
[ "$(nloaded)" = "$N0" ] || emit 0 "upatch still loaded after unload"
healthy || emit 0 "shirudo status != ok after unload"
probe reachable || emit 0 "vulnerable path did not come back after unload"
emit 1 "loaded; list +1; status ok; probe=${PROBE} blocked while loaded; ${SOAK}s soak ok; unloaded; baseline restored"
