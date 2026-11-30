# Roadmap

**Done (this MVP, verified by the test-suite on a stock kernel):** control plane, RBAC, hash-chained audit,
approval workflow with digest binding and separation of duties, host agent with metrics + watchdog, 3-layer
rollback, detection rules, LLM client (OpenAI-compatible incl. local, Anthropic), catalog matching, dashboard,
SSE + signed webhooks, static BPF check using real clang.

| # | Milestone | Why / exit criterion |
|---|---|---|
| 1 | **Prove against real Shirudo** (runbook: [RUNBOOK_SHIRUDO_VM.md](RUNBOOK_SHIRUDO_VM.md), written, not yet run). On a KVM host: build Shirudo, boot its test VM, run the agent in the VM, load/unload a catalog upatch through Aegis | Replaces the test double; `tests/` gains a `@requires_shirudo_vm` tier. Until then every Shirudo call is unproven |
| 2 | Harden `scripts/sandbox-via-test-vm.sh` (written, only run against stubs) into a per-validation disposable sandbox | A real validation gate, not just a contract |
| 3 | Verify TPM quotes (`shirudo attest verify`) instead of trusting `status --json` | Host status becomes evidence |
| 4 | Vulnerability detection from Shirudo's ClickHouse `node_vulns` / SBOM scan; consume `kernel-obs` OTLP events | Real CVE and behaviour findings instead of manual/rule-based |
| 5 | Canary rollout (1 host, soak, then fleet) and per-fleet policies | Smaller blast radius |
| 6 | OIDC/SSO + MFA, TLS by default, token revocation UI, HSM-backed signing | Production auth |
| 7 | Postgres option, HA, retention for metrics/audit export | Scale beyond one operator host |
| 8 | Evaluate LLM-drafted shields against a corpus of known CVEs before trusting `origin=llm` | Measure draft quality; today it is unmeasured |
