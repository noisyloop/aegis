# Shirudo assessment

Reviewed: `github.com/shirudo-dev/shirudo` at `main` (commit `696a3da4`, 1,775 commits, version `0.0.0-dev`),
cloned and read on 2026-11-24. Evidence paths are relative to that checkout.

## What Shirudo is

A BPF-based security platform for Linux. After boot-time initialisation (`shirudo init`, from the initrd) the
kernel only accepts BPF loads from **signed loaders**. Operators build and sign small BPF programs called
**upatches**, targets pull them from an OCI registry, load them without a reboot, and every load/unload is
extended into a **TPM 2.0** register that can be verified remotely (`shirudo attest`). Java upatches (signed
agents) are also supported. (`README.md`, `Documentation/start/what-is-shirudo.rst`)

## Provenance, corrected

The request describes Shirudo as developed by Cisco and OpenAI. The repository says something narrower:
OpenAI and Cisco (Isovalent) each **published announcements** (README links). `MAINTAINERS.md` lists
Daniel Borkmann, John Fastabend and Michi Mutsuzaki (Isovalent at Cisco), KP Singh, and Puranjay Mohan (Meta).
`AUTHORS.md` lists 16 people, mostly Isovalent/kernel-community; none are identifiable as OpenAI staff from the
files. Treat "developed by Cisco and OpenAI" as unverified beyond the joint announcements.

## Licensing

* Shirudo: **BSD-2-Clause** (`LICENSE`, "Copyright (c) 2026 Authors of shirudo"). BPF programs are dual
  BSD/GPL. Vendored third-party files (e.g. `vendor/libbpf`) keep their own SPDX identifiers and notices.
* Aegis **does not copy, vendor, link or modify** Shirudo code. It runs the `shirudo` binary as a separate
  process, so no Shirudo licence text needs redistributing with Aegis. If you later vendor Shirudo files or the
  `.bee` catalog, keep their SPDX headers and add the BSD-2-Clause notice to `NOTICE`.
* Aegis itself: MIT (`LICENSE`).

## Capability matrix

| Requested capability | Shirudo provides it? | How Aegis handles it |
|---|---|---|
| Load eBPF mitigations without restarting services | **Yes.** `shirudo upatch load`, signed, live (`reference/cli/upatch-load.rst`) | Host agent runs it on approved jobs |
| Unload / rollback | **Partly.** `shirudo upatch unload` needs a directive **signed with the operator key**; no automatic rollback | Aegis stores a signed unload directive with every shield and drives rollback (manual, server-side, on-host watchdog) |
| Signed, tamper-evident state, remote proof | **Yes.** TPM-measured eventlog, `shirudo attest`, `status --json` | Agent reports `status --json`; `status != ok` fails health. **Aegis does not verify TPM quotes**, it trusts the host's self-report (docs say self-report proves nothing to a third party) |
| Shield catalogue for known CVEs | **Some.** `upatches/kernel-cve/*.bee` (5 Beefiles; manifest marks some `source_derived_unvalidated`) | `Catalog` matches CVE ids to Beefiles; building them uses Shirudo's own tooling |
| Generate shields with AI | **No.** Upatches are "small and readable by engineers and agents" but Shirudo ships no generator | `AuthorAgent` asks a configurable LLM for BPF C. Output is a *draft*; it still needs a real build, static check, sandbox run and human approval |
| Detect vulnerabilities | **Partly, elsewhere.** The ClickHouse backend does SBOM-to-CVE matching (`operate/backend/sbom-scan.rst`, `node_vulns`) | **Not implemented in Aegis.** Findings come from Shirudo verdicts, resource rules, a stale-host check, and analyst/scanner input. Wiring the backend is on the roadmap |
| Detect suspicious activity | **Yes, observability only.** `kernel-obs` package emits exec/network/privilege events via OTLP | Not consumed yet (roadmap). Aegis detection uses Shirudo's integrity verdicts and host metrics |
| Sandbox validation | **A test VM exists** (`testing/vm`, QEMU + swtpm + test kernel). No "validate this shield" command | Aegis defines a **sandbox command contract** and fails closed when none is configured |
| Human approval gate | **No** | Implemented: separation of duties, digest-bound approvals, expiry |
| Dashboard / RBAC / central multi-host management | **No daemon, no port, no UI, no RBAC.** Grafana/Splunk/Elastic integrations exist for telemetry | Implemented (server, dashboard, RBAC, audit) |
| Notifications | Telemetry export only | SSE + HMAC-signed webhooks |
| Local LLM support | n/a | `openai_compat` protocol covers Ollama, vLLM, llama.cpp, LM Studio; `anthropic` for hosted |

## Hard prerequisites (verified in `Documentation/operate/plan/system-requirements.rst`)

* Target kernel: **bpf-next with the signed-loader ABI plus Shirudo's patch set** (`tpm_command` LSM hook,
  sleepable inode hooks, `mm_read_access`, extra x86-64 ftrace fix), `bpf` in `CONFIG_LSM`, BTF, BPF JIT.
  "No compatibility mode and no fallback for an older kernel." Production kernels come from `shirudo-dev/kernel`.
* **TPM 2.0 on every target.** No mode without one.
* Operator host: `clang` **23** at a fixed path, OpenSSL 3.5+, tpm2-tss, LuaJIT, libelf/zlib/libcurl.
* Test VM: KVM, QEMU, swtpm, dracut, libguestfs, Docker/Podman, network to fetch a kernel artifact.
* Status: **pre-release, no stable releases, not production-ready** (FAQ). riscv64 unvalidated.

## What this environment can and cannot do

| Needed | Here |
|---|---|
| Patched bpf-next kernel | **No.** Stock `6.18.44` guest; no signed-loader ABI |
| TPM 2.0 | **No** (`CONFIG_TCG_TPM` unset, no `/dev/tpm*`) |
| KVM / QEMU / swtpm | **No** (`/dev/kvm` absent, no QEMU) |
| clang 23 | **No** (clang 18 present) |
| Docker daemon | **No** (client only; no socket) |

**Consequence: Shirudo itself was not run here.** No shield was loaded into any kernel. Everything
Shirudo-facing in Aegis (`aegis/shirudo.py`, the build path, the on-target load/unload) is verified only
against the *documented* command lines by `tests/test_shirudo_contract.py`, and exercised end to end only
against a test double. Do not treat it as proven against a real Shirudo target until step 1 of the roadmap
is done on a KVM-capable host.
