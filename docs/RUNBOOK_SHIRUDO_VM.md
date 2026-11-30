# Runbook: prove Aegis against a real Shirudo target (roadmap item 1)

**Goal.** Run the Aegis host agent inside Shirudo's own test VM, push a *catalog* shield (CVE-2026-31431,
AF_ALG block) through Aegis' full pipeline, and watch it load, change kernel behaviour, and roll back, on a real
Shirudo target with a real TPM-backed `shirudo` runtime.

**Status of this document.** Written without access to a KVM host. Every Shirudo command comes from Shirudo's
docs/scripts (`Documentation/start/quickstart.rst`, `testing/vm/run.sh`, `testing/Makefile`). The Aegis side
(`scripts/lab.sh`, `scripts/sandbox-via-test-vm.sh`, the API calls) is tested in this repo against stand-ins.
**Nothing in this runbook has been run end to end.** Section 9 lists what I guessed; if a step fails, check that list
first, and send me the output so the code can be fixed.

Time: about 1 hour the first time (the first VM boot builds a disk image and bundle).

---

## 0. What you need

A Linux machine (x86-64 or arm64), **not** itself a container:

| Need | Check |
|---|---|
| KVM | `ls -l /dev/kvm` readable+writable by you; `grep -c -E 'vmx\|svm' /proc/cpuinfo` > 0 |
| 16 GB RAM, ~30 GB disk, 4+ cores | two VMs run at once (4 GB each by default) |
| `ulimit -l` = `unlimited` | Shirudo binaries refuse to run otherwise |
| clang/LLVM **23** as `/usr/bin/clang` | `/usr/bin/clang --version` (see Shirudo's developer guide if your distro lacks it) |
| OpenSSL 3.5+ | `openssl version` |
| Docker **or Podman** | builds the VM bundle (Podman is fine here) |
| Build deps | `make pkg-config` + dev files for OpenSSL, libelf, zlib, libcurl ≥7.75, tpm2-tss (`tss2-esys` ≥4.0, `tss2-tctildr`), LuaJIT |
| VM deps (Debian/Ubuntu names) | `qemu-system-x86` (or `-arm`), `qemu-utils`, `swtpm`, `swtpm-tools`, `tpm2-tools`, `libtss2-tcti-swtpm0t64`, `cloud-image-utils`, `libguestfs-tools`, `dracut-core`, `cryptsetup-bin`, `e2fsprogs`, `openssh-client`, `iproute2`, `isc-dhcp-client`, `curl`, `kmod`, `file`, static libelf/zlib/zstd/LuaJIT archives + static glibc |
| Aegis host side | `python3` ≥ 3.11, `jq`, `curl` |
| Network | the first boot downloads an Ubuntu cloud image and Shirudo's test kernel |

Shirudo's own scripts stop at the first missing command and print the install line, so it is fine to start and fix
as you go. Full list: `Documentation/start/quickstart.rst` → "Before you begin".

```sh
mkdir -p ~/lab && cd ~/lab
git clone https://github.com/shirudo-dev/shirudo.git
git clone -b claude/epic-hypatia-l7umse https://github.com/noisyloop/aegis.git
export SHIRUDO=~/lab/shirudo AEGIS=~/lab/aegis
```

## 1. Build Shirudo and get its test kernel

```sh
cd $SHIRUDO
testing/vm/kernel-artifact.sh fetch          # downloads the pinned CI kernel, checks its SHA-256
make && make shirudo-build
export PATH="$PWD:$PWD/tools/shirudo-build:$PATH"
```

**Pass:** `shirudo version` prints, and `ls artifacts/bpf-next-kernel-debs` shows a staged kernel.

## 2. Boot two VMs: a target and a sandbox

Boot them one after the other (the first build creates the shared bundle and throwaway signing key).

```sh
cd $SHIRUDO
make -C testing vm VM_NAME=aegis-target      # first run is slow
make -C testing vm VM_NAME=aegis-sandbox
```

Each prints `VM ready: ... state=<dir> ...`. Record both state directories:

```sh
export STATE_T=$SHIRUDO/build/test-vm/vms/aegis-target   # use the exact path printed in the log
export STATE_S=$SHIRUDO/build/test-vm/vms/aegis-sandbox
export KEYS=/tmp/shirudo-test-vm-private-$(id -u)/operator-keys/keys
ls $STATE_T/ssh.port $STATE_S/ssh.port $KEYS     # all must exist
```

A small ssh helper for the rest (uses the key/port Shirudo stored for each VM):

```sh
ssh_vm() { local S=$1; shift; local K=$S/ssh/id_ed25519; [ -s $S/ssh.key ] && K=$(cat $S/ssh.key)
  ssh -i "$K" -p "$(cat $S/ssh.port)" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR root@127.0.0.1 "$@"; }
```

**Pass (check both VMs):**
```sh
ssh_vm $STATE_T 'shirudo-runtime status --json' | jq '{status, reason}'      # {"status":"ok","reason":null}
ssh_vm $STATE_S 'shirudo-runtime status --json' | jq .status                 # "ok"
```
**Fail →** Shirudo's own quickstart is not working on your host; fix that first (it is independent of Aegis).

## 3. Choose the shield: does this kernel have AF_ALG?

The catalog shield blocks `socket(AF_ALG)`. That only proves something if the test kernel *has* AF_ALG:

```sh
ssh_vm $STATE_T 'python3 - reachable' < $AEGIS/scripts/probe_af_alg.py; echo "exit=$?"
```

* `reachable`, exit 0 → good, continue (this is the baseline: the vulnerable path is open).
* `inconclusive`, exit 2 → the kernel lacks AF_ALG. Use **Fallback A** (section 11) and skip the probe.

## 4. Build and sign the catalog shield on the host

The catalog shield's source is in Shirudo's tree. Build it with the bundle's test key, plus the signed unload directive
(Shirudo has no unsigned unload):

```sh
cd $SHIRUDO
SRC=upatches/kernel-cve/sources/cve-2026-31431-crypto-algif-aead-copy-fail/mitigation/cve-2026-31431-af-alg-block.bpf.c
mkdir -p ~/lab/out && cd ~/lab/out
shirudo build $SHIRUDO/$SRC --name cve-2026-31431-af-alg-block --keys-dir "$KEYS" --vmlinux $SHIRUDO/vendor/linux/vmlinux.h -o af-alg.upatch
PAYLOAD=$(shirudo upatch info --json af-alg.upatch | jq -r .payload_sha256)
shirudo build --unload cve-2026-31431-af-alg-block --payload-sha256 "$PAYLOAD" --keys-dir "$KEYS" -o af-alg.unload.upatch
ls -l af-alg.upatch af-alg.unload.upatch
```

**Pass:** both `wrote ...` lines appear. **Note the deviation:** this builds the shield's `.bpf.c` directly. It exercises
Shirudo's build/sign/load path and Aegis' catalog *matching*, but **not** Shirudo's Beefile/`bpm` packaging path.

## 5. Start Aegis on the host

```sh
cd $AEGIS
cat > ~/lab/aegis.toml <<EOF
db = "$HOME/lab/aegis-lab.db"
catalog_dir = "$SHIRUDO/upatches/kernel-cve"

[server]
bind = "127.0.0.1"
port = 8443

[engine.policy]
monitor_seconds = 120        # short window so the run is quick
min_samples = 3

[sandbox]
command = ["$AEGIS/scripts/sandbox-via-test-vm.sh", "$STATE_S", "af_alg"]   # use "none" instead of af_alg for Fallback A
timeout = 600
EOF
export AEGIS_CONFIG=~/lab/aegis.toml
for u in "admin admin" "alice analyst" "bob approver"; do set -- $u
  AEGIS_NEW_PASSWORD='lab-passphrase-123' python3 -m aegis create-user $1 --role $2; done
python3 -m aegis serve        # leave running in its own terminal
```

(`alice` authors, `bob` approves: Aegis refuses to let the author approve her own shield.)
Plain HTTP on loopback is fine for a lab.

In a second terminal:

```sh
source $AEGIS/scripts/lab.sh
ADMIN=$(aegis_login admin lab-passphrase-123); A=$(aegis_login alice lab-passphrase-123); B=$(aegis_login bob lab-passphrase-123)
aegis POST /api/hosts "$ADMIN" -d '{"name":"aegis-target"}' | tee ~/lab/host.json    # token is shown ONCE
HID=$(jq -r .id ~/lab/host.json); TOKEN=$(jq -r .token ~/lab/host.json)
```

The dashboard is at <http://127.0.0.1:8443> (sign in as `admin`).

## 6. Run the Aegis agent inside the target VM

```sh
tar -C $AEGIS -cz aegis | ssh_vm $STATE_T 'mkdir -p /opt/aegis && tar -xz -C /opt/aegis'
printf %s "$TOKEN" | ssh_vm $STATE_T 'mkdir -p /etc/aegis && umask 077 && cat > /etc/aegis/token'
ssh_vm $STATE_T 'curl -s -m 5 http://10.0.2.2:8443/healthz; echo; python3 --version; ls -l /run/shirudo/runtime/usr/bin/shirudo'
```

* `{"ok": true}` means the guest reaches your host's loopback via QEMU's `10.0.2.2` alias.
  If it does not, use a reverse tunnel instead and replace `10.0.2.2` with `127.0.0.1` below:
  `ssh -R 8443:127.0.0.1:8443 -i <key> -p <port> root@127.0.0.1` (keep that session open).
* The agent refuses cleartext `http://` to a non-loopback address unless you pass `--allow-insecure-http`. That flag is
  acceptable here only because `10.0.2.2` is QEMU's private link to your own host. With the reverse tunnel below the
  address is loopback and the flag is not needed. Never use it across a real network; use https.
* If `/run/shirudo/runtime/usr/bin/shirudo` is missing, pass `--shirudo $(command -v shirudo-runtime)` instead.

```sh
ssh_vm $STATE_T 'ulimit -l unlimited; cd /opt/aegis && setsid nohup python3 -m aegis.agent --server http://10.0.2.2:8443 --allow-insecure-http \
  --token-file /etc/aegis/token --interval 10 </dev/null >/var/log/aegis-agent.log 2>&1 &'
sleep 25; aegis GET /api/overview "$A" | jq '.hosts[] | {name, online, shirudo, protected}'
```

**Pass (the first real Shirudo-facing proof):** `online: true`, `shirudo: "ok"`, `protected: true`. This means the agent,
running as root in the guest, executed the real `shirudo status --json` and Aegis parsed it.

**Fail →** `ssh_vm $STATE_T 'cat /var/log/aegis-agent.log'`. `shirudo: null` / "no shirudo" means the agent could not
use the binary (path, or Shirudo's seal refusing the Python process); `shirudo: "unknown"` means `status` errored.

## 7. Run the shield through the pipeline

```sh
cd ~/lab/out
SID=$(aegis_new_shield "$A" "$B" CVE-2026-31431 cve-2026-31431-af-alg-block af-alg.upatch af-alg.unload.upatch); echo "shield=$SID"
```

Shirudo's catalog has **two** upatches for this CVE (`af-alg-block` blocks AF_ALG sockets outright; `alg-splice-block`
blocks only the zero-copy splice path). Aegis refuses to pick for you, so the name argument chooses the package.
This creates a finding, **matches it to the catalog** (`origin: catalog`), attaches your signed artifacts, **runs the
sandbox script against the sandbox VM**, requests approval, and approves as `bob`. The sandbox step takes a few
minutes. Watch the dashboard → Shields.

**Pass:** it prints `sandbox: {"passed": true, "detail": "loaded; list +1; status ok; probe=af_alg blocked while loaded; ...
baseline restored"}` and `shield #N approved`. That line means the shield loaded into a real Shirudo kernel, blocked
AF_ALG, and unloaded cleanly in the sandbox VM.

**Fail →** the `detail` says which check failed; run the script by hand for more output:
`scripts/sandbox-via-test-vm.sh $STATE_S af_alg af-alg.upatch af-alg.unload.upatch`.

## 8. Deploy to the target and verify, then exercise rollback

### 8a. Deploy

```sh
ssh_vm $STATE_T 'python3 - reachable' < $AEGIS/scripts/probe_af_alg.py        # baseline on the target: reachable
aegis_deploy "$B" "$SID" "$HID"
sleep 25; aegis_shield "$B" "$SID"                                              # deployment: monitoring
ssh_vm $STATE_T 'python3 - blocked' < $AEGIS/scripts/probe_af_alg.py            # exit 0: the shield is live
ssh_vm $STATE_T 'shirudo-runtime upatch list --json; shirudo-runtime status --json' | jq -c '.upatches // .status'
```

**Pass:** deployment `monitoring`, probe `blocked` (exit 0), `status: ok`, the upatch listed `loaded: true`. After
`monitor_seconds` (120 s) the deployment becomes `active`.

### 8b. Rollback scenarios

A rolled-back shield needs a fresh approval, so each scenario uses its own shield (about 3 minutes each):
`SID=$(aegis_new_shield ...)` as in section 7, then deploy.

| # | Do | Expect |
|---|---|---|
| R1 manual | `aegis_rollback "$B" "$SID"` | within ~10 s agent runs the unload: probe `reachable` again, upatch no longer loaded, deployment `rolled_back` |
| R2 on-host watchdog | right after deploying, load the guest's 4 CPUs for 90 s (self-terminating): `ssh_vm $STATE_T 'for i in 1 2 3 4; do timeout 90 sh -c "while :; do :; done" & done; wait'` | within ~40 s the **agent itself** unloads (no server round trip): critical alert "Host watchdog rolled back shield", probe `reachable` |
| R3 control plane lost | deploy, then stop `aegis serve` (`Ctrl-C`) for >60 s, inside the 120 s window | agent unloads on its own ("control plane unreachable"). Restart the server: the agent's queued event is delivered and the deployment shows `rolled_back`. The server may also queue its own unload because the host went silent; that unload should report `already_unloaded` and be harmless |
| R4 status fault | not safely reproducible without tampering with the VM; skip | covered by unit tests only |

Check every scenario in the dashboard Audit page ("hash chain intact") and that `shirudo-runtime status --json`
is `ok` afterwards. After R3, note what `shirudo-runtime status` says about the measured chain: a clean unload
should leave `ChainIntact: OK`.

## 9. What I guessed (check these first when something fails)

1. **Agent inside the guest can use Shirudo.** Shirudo's LSM gives state access only to tasks that executed the runtime
   binary. I assume a Python process that spawns `/run/shirudo/runtime/usr/bin/shirudo` is fine; the seal might refuse
   (`Permission denied`), or `os.access` on that path may fail. Section 6 tests this.
2. **Guest networking:** `10.0.2.2` reaching host loopback (standard QEMU user-mode networking; not verified for this
   VM's flags). Fallback: reverse tunnel.
3. **`upatch load --report=-` / unload output** and the string `already_unloaded` are read from the docs, not observed.
4. **`status --json` verdict while a shield is loaded** is `ok`: Aegis treats any other verdict as a health breach and
   rolls back. A benign verdict change would cause a spurious rollback (that would itself be a useful finding).
5. **Two VMs at once** from one checkout, sharing the same bundle/key, assumed supported (`VM_NAME` suggests so).
6. **Test kernel has AF_ALG** (section 3 checks it). **`vendor/linux/vmlinux.h`** builds the catalog source as it builds
   `basic.bpf.c`; the catalog source also uses `bpf_core_read.h`, which the quickstart fixture does not.
7. **Python in the guest:** the Ubuntu cloud image ships python3; the agent uses only the standard library and should
   run on ≥3.9, but I only tested on 3.13.
8. The sandbox VM is **long-lived**, not rebuilt per validation. It is only as "disposable" as you make it:
   `make -C testing vm-clean VM_NAME=aegis-sandbox` and boot it again for a clean slate.

## 10. Report back

Please send: the output of sections 6, 7 and 8a; `cat /var/log/aegis-agent.log` from the guest; the Audit page export
(`aegis GET /api/audit "$A" | jq`); and for any failure the exact command and its output. Roadmap item 1 is done when
sections 6, 7, 8a and rollback R1 and R2 all pass on a real VM, and I will then update the README's status table from
"test double" to "verified on a real Shirudo target" for exactly the parts that passed.

## 11. Fallback A: no AF_ALG in the test kernel

Use Shirudo's own fixture instead. It proves load/unload/rollback through Aegis but no behaviour change:

```sh
cd ~/lab/out
shirudo build $SHIRUDO/testing/fixtures/basic.bpf.c --name basic --keys-dir "$KEYS" --vmlinux $SHIRUDO/vendor/linux/vmlinux.h -o basic.upatch
shirudo build --unload basic --payload-sha256 "$(shirudo upatch info --json basic.upatch | jq -r .payload_sha256)" --keys-dir "$KEYS" -o basic.unload.upatch
```

Set the sandbox command's second argument to `"none"` in `aegis.toml`, restart `aegis serve`, and create shields with
`aegis_new_shield "$A" "$B" - basic basic.upatch basic.unload.upatch`. Skip the probe lines in 8a.

## 12. Clean up

```sh
cd $SHIRUDO && make -C testing vm-stop VM_NAME=aegis-target && make -C testing vm-stop VM_NAME=aegis-sandbox
make -C testing vm-clean VM_NAME=aegis-target; make -C testing vm-clean VM_NAME=aegis-sandbox
```
