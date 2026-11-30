# Glasswally's eBPF capture on a Shirudo-protected target (research only)

**Status: analysis, nothing built.** Written 2026-11-30. Nothing here was run against Shirudo; this environment has no
patched kernel, TPM or KVM (see [SHIRUDO_ASSESSMENT.md](SHIRUDO_ASSESSMENT.md)). Every claim is tagged:

* **[verified-code]** read directly in `noisyloop/Glasswally` at `eeee352` in this session;
* **[assessment]** taken from Aegis's own `SHIRUDO_ASSESSMENT.md` (written from a 2026-11-24 read of Shirudo's
  `main`); *not* re-read in this session, so second-hand;
* **[unverified]** inference or guess. Do not rely on it.

## 1. The conflict

* Glasswally's `--mode ebpf` loads its own BPF object from userspace with the `aya` crate
  (`EbpfLoader::new().load(bytes)`, `glasswally/src/loader.rs`) and attaches uprobes and kprobes. The object is
  compiled with nightly Rust + `bpf-linker` and embedded in the daemon. Nothing signs it. **[verified-code]**
* After `shirudo init`, the kernel accepts BPF loads only from signed loaders. **[assessment]** An unsigned
  `bpf(BPF_PROG_LOAD)` from a normal userspace process should therefore be refused. **[unverified]** whether the refusal
  is at `BPF_PROG_LOAD`, at attach, or per program type, and whether `CAP_BPF` changes it. Not tested.

So on a Shirudo target Glasswally's capture would likely fail to start. It would fail loudly: the loader returns an
error if the object does not load. **[verified-code]**; the kernel-side behaviour is **[unverified]**.

## 2. What Glasswally actually loads **[verified-code]**

| Program | Type | Attached to | Purpose |
|---|---|---|---|
| `ssl_write_enter` / `ssl_write_exit` | uprobe / uretprobe | `SSL_write` in libssl, BoringSSL; `PR_Write` (NSS); Go `crypto/tls` offsets | capture outbound TLS plaintext (up to 4096 B) |
| `ssl_read_enter` / `ssl_read_exit` | uprobe / uretprobe | `SSL_read` etc. | capture inbound plaintext |
| `tcp_connect_entry` | kprobe | `tcp_connect` | 5-tuple metadata |
| `udp_sendmsg_entry` | kprobe | `udp_sendmsg` | DoH detection |

Data leaves the kernel through three `PerfEventArray` maps (`SSL_EVENTS`, `CONN_EVENTS`, `DOH_EVENTS`) read by the
userspace daemon, plus hash/per-CPU maps for scratch state. The helpers include `bpf_probe_read_user_buf`.
The README says the programs use no CO-RE/BTF; the header comment in `glasswally-ebpf/src/main.rs` says
"BTF + CO-RE". One of them is stale.

Capture is privileged by nature: it reads **plaintext prompts and responses** of every process using a hooked TLS library
(`THREAT_MODEL.md` says so). Putting that inside a signed upatch widens what the signing key vouches for.

## 3. What packaging it as a signed upatch would take

Each item is a work item **and** an open question.

1. **Re-express the programs as Shirudo upatches.** Shirudo upatches are small BPF programs built with `shirudo build`
   (clang BPF C) and signed with the operator key. **[assessment]** Glasswally's are Rust/aya. Either port to C
   against Shirudo's headers **[unverified: which headers, which clang]** (the assessment notes clang 23 on the operator
   host), or find whether Shirudo accepts a Rust-built object. **[unverified]**
2. **Program types.** Does Shirudo permit uprobe/uretprobe and kprobe programs in upatches? Its documented examples are
   LSM/fentry/fmod_ret hooks **[assessment]** (Aegis's own `AuthorAgent` prompt says the same). Uprobes may be
   unsupported or need a different attach path. **[unverified, highest-risk unknown.]** If uprobes are not allowed, this
   design is blocked, not merely awkward.
3. **License.** The kernel refuses GPL-only helpers (`bpf_probe_read_user*` is one) from a program without a
   GPL-compatible license. A grep of `glasswally-ebpf/src/main.rs` found **no `license` section**. **[verified-code]**
   that none is declared there; **[unverified]** whether aya adds one at build time. If it does not, the object may not
   load even on a stock kernel. Shirudo's BPF programs are dual BSD/GPL **[assessment]**; Glasswally's crate says MIT.
4. **Getting data out.** Upatches are loaded by a signed loader; Glasswally's userspace reads perf buffers by map. How
   a Shirudo upatch exposes maps or events to an unsigned userspace reader, or whether the reader itself must be a signed
   agent, is **[unverified]**. Shirudo's `kernel-obs` package emits exec/network/privilege events via OTLP
   **[assessment]**, which suggests an observability upatch has some export path, but Glasswally would need
   TLS plaintext events, not OTLP spans.
5. **Per-process attach state.** `loader.rs` discovers libssl/NSS/Go binaries by path and symbol-table scan at load time and
   attaches per target. A signed upatch is a fixed artifact; discovery logic would have to stay in an unsigned
   userspace component that asks the kernel to attach, which is the same unsigned-actor problem again. **[unverified]**
6. **Signing and distribution.** Build with `shirudo build`, sign with the operator key (stays on the operator host in
   Aegis), publish to an OCI registry, load with `shirudo upatch load`. **[assessment]** Aegis already models this as a
   *shield* with a signed artifact **plus a signed unload directive**.
7. **Aegis approval path.** A Glasswally upatch would be a shield that passes the same gates: build, static check
   (needs source), sandbox, human approval by a different person, digest-bound deployment. Aegis's static check forbids
   `bpf_probe_write_user`, `bpf_override_return`, `bpf_send_signal*` and **does not** forbid `bpf_probe_read_user`;
   a plaintext-capture upatch would pass static checks while being a privacy-sensitive change. A human reviewer must be
   told what it reads. Nothing in Aegis today understands "this shield exfiltrates data". **[verified-code in Aegis]**
8. **Rollback.** Aegis's watchdog triggers on CPU/memory/`shirudo status`. A capture upatch that
   is slow rather than broken would not trip it. Uprobes on `SSL_write` sit on the hot path of every TLS write. Overhead
   is unmeasured: Glasswally's README says it has no throughput or latency benchmarks. **[verified-code]**
9. **Attestation.** Loading the upatch extends a TPM measurement **[assessment]**, so a capture upatch is visible in
   remote attestation, which is desirable, but Aegis does not verify TPM quotes **[verified-code in Aegis]**.

## 4. Alternatives that avoid the conflict

* **Do not capture on the Shirudo host.** Run Glasswally in `--mode tail` or `replay` on a separate, ordinary host
  against API-gateway logs. **[verified-code]**: these modes need no eBPF and are the documented primary path
  (README, `DEPLOYMENT.md`). Glasswally's own README notes that eBPF captures cannot see payment, ASN, geo or JA3 anyway,
  so gateway logs give richer signal. The Aegis bridge in `scripts/glasswally_bridge.py` works unchanged.
* **Terminate TLS at a gateway you control** and log there. No kernel component on the protected target.
* If kernel capture on a protected target is really required, ask Shirudo's maintainers whether uprobe-type
  upatches and a userspace event channel are in scope **before** porting anything.

## 5. Open questions, in the order they would block the work

1. Can a Shirudo upatch be a uprobe/uretprobe/kprobe program? (blocks everything)
2. What exact refusal does an unsigned aya load get on a Shirudo kernel, and at which syscall? (confirms the premise)
3. How does a signed upatch deliver per-event payloads to a reader, and must the reader be signed?
4. Does the aya-built object carry a GPL-compatible license section?
5. What is the measured overhead of the `SSL_write` probes under realistic TLS load?
6. Is it acceptable policy to have a signing key vouch for a plaintext-capture program?

Verification path: the KVM runbook ([RUNBOOK_SHIRUDO_VM.md](RUNBOOK_SHIRUDO_VM.md)) gives a Shirudo test VM; questions 1, 2
and 4 can be answered there with a few hours of work. Until then, treat sections 1 and 3 as hypotheses.
