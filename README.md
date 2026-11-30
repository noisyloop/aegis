# Aegis

A human-supervised control plane for [Shirudo](https://github.com/shirudo-dev/shirudo) upatches
(BSD-2-Clause, pre-release). Aegis adds what Shirudo deliberately does not have: central multi-host management,
RBAC, an approval workflow, audit, monitoring with automatic rollback, a dashboard, and LLM-assisted
detection/drafting. Python 3.11+, standard library only.

> **Read this first.** Shirudo needs a patched bpf-next kernel and a TPM 2.0 on every target. The environment this
> MVP was built in has neither (no KVM, QEMU or TPM), so **Shirudo itself has not been run and no shield has been
> loaded into a kernel.** The control plane, agents, gates and rollback logic are tested for real; the Shirudo-facing
> calls are checked against Shirudo's *documented* command lines and run against a test double.
> See [docs/SHIRUDO_ASSESSMENT.md](docs/SHIRUDO_ASSESSMENT.md) for what Shirudo does and does not provide.

## What works (and how it was verified)

| Feature | Status |
|---|---|
| Auth (scrypt, lockout, expiring tokens), 4 roles, host tokens | tested |
| Hash-chained audit log, tamper detection, verified in UI | tested |
| Shield pipeline: build → static check (real clang) → sandbox → approval → deploy | tested; sandbox is *your* command ([docs/SANDBOX.md](docs/SANDBOX.md)); **fails closed** if absent |
| Separation of duties, digest-bound approvals, expiry, agent-side digest check | tested |
| Rollback: on-host watchdog (incl. lost control plane), server monitor, manual | tested against a Shirudo test double |
| Host agent: CPU/mem/net/load from `/proc`, `shirudo status --json` | `/proc` path real; Shirudo path untested on a real target |
| Detection: Shirudo verdicts, stale hosts, saturation; LLM triage (advisory) | tested |
| LLM: OpenAI-compatible (Ollama, vLLM, llama.cpp…) and Anthropic protocols | tested against local protocol servers; no hosted model was called |
| Catalog match of CVE → Shirudo Beefile; several upatches for one CVE require an explicit human choice | tested with fixtures; indexing of Shirudo's real `kernel-cve` Beefiles checked by hand |
| Dashboard, live alerts (SSE), signed webhooks | UI checked in headless Chromium; webhooks unit-level only |

**Not implemented:** vulnerability scanning (use Shirudo's ClickHouse backend, roadmap #4), TPM quote verification,
`kernel-obs` event ingestion, canary rollout, SSO/MFA, a bundled sandbox. Docker files are provided but were not built
here (no Docker daemon). See [docs/ROADMAP.md](docs/ROADMAP.md).

**To prove the Shirudo-facing parts on a real target**, follow [docs/RUNBOOK_SHIRUDO_VM.md](docs/RUNBOOK_SHIRUDO_VM.md)
(needs a KVM host; written but not yet run).

## Quick start (control plane only, no Shirudo needed)

```sh
cp deploy/aegis.example.toml aegis.toml
AEGIS_NEW_PASSWORD='choose-a-long-passphrase' python3 -m aegis create-user admin --role admin
python3 -m aegis serve          # http://127.0.0.1:8443  (put TLS in front, or set tls_cert/tls_key)
python3 -m unittest discover -s tests -t .
```

Register a host in the dashboard (Admin), then on the target as root:
`python3 -m aegis.agent --server https://aegis.example --token-file /etc/aegis/token`.
Full steps in [docs/INSTALL.md](docs/INSTALL.md); design in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Glasswally bridge (advisory findings only)

`scripts/glasswally_bridge.py` tails [Glasswally](https://github.com/noisyloop/Glasswally)'s `analyst_queue.jsonl` and
posts each record as a finding of `kind` `abuse` (dashboard: "Threats and findings"). It logs in as a dedicated user with
role `analyst` (it refuses any other role), calls only `/api/login` and `/api/findings`, and cannot trigger shields,
deployments or suspensions. Findings are account-level API-abuse signals, not host events.

```sh
AEGIS_NEW_PASSWORD='a-long-passphrase' python3 -m aegis create-user glasswally-bridge --role analyst
AEGIS_BRIDGE_PASSWORD='a-long-passphrase' python3 scripts/glasswally_bridge.py --follow \
  --queue /path/to/glasswally_output/analyst_queue.jsonl --server https://aegis.example --user glasswally-bridge \
  --state /var/lib/aegis-bridge/state.json
```

Tested against real demo records (`tests/fixtures/`). Caveats and the eBPF/Shirudo question:
[docs/GLASSWALLY_ON_SHIRUDO.md](docs/GLASSWALLY_ON_SHIRUDO.md).

## Licences

Aegis is MIT ([LICENSE](LICENSE)). It executes the Shirudo binary as a separate program and contains no Shirudo
code; see [NOTICE](NOTICE).
