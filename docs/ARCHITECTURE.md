# Architecture

```
                 ┌───────────────────── operator host ─────────────────────┐
 analyst/approver│  aegis server (stdlib HTTP + SQLite)                    │
   browser ─────▶│  auth/RBAC · audit chain · lifecycle engine · agents    │──▶ LLM (local or hosted)
                 │  `shirudo build` (signing key stays here)               │──▶ sandbox command ──▶ disposable Shirudo VM
                 └───────────────▲─────────────────────────────────────────┘
                                 │ HTTPS, host token, pull-only (no inbound port on targets)
                 ┌───────────────┴──────── each Linux target ──────────────┐
                 │  aegis-agent (root): metrics · `shirudo status` ·       │
                 │  load/unload jobs · on-host watchdog                    │
                 │  shirudo runtime (init'd, TPM, signed-loader kernel)    │
                 └─────────────────────────────────────────────────────────┘
```

Aegis follows Shirudo's own model: nothing listens on targets; targets pull work and push state.

## Shield lifecycle and gates

`draft → built → pending_approval → approved → deployed → (rolled_back)`; `rejected` from pending.

| Transition | Enforced by the engine, not the UI |
|---|---|
| attach artifact | only while `draft/built/rejected`; digest recorded |
| request approval | passing **sandbox** record (and **static** if source exists) for *this digest*, younger than `validation_ttl_s`. No sandbox configured ⇒ impossible |
| approve/reject | role ≥ approver **and** not the author; revalidates gates; approval row stores the digest |
| deploy | approval covers current digest and is younger than `approval_ttl_s`; validations still fresh; every target host currently reporting |
| agent load | the **server** compares the stored artifact with the digest in the *approval record* (not just the shield row) before issuing a load job and again when serving the bytes; the **agent** then re-hashes what it downloaded. A mismatch fails the deployment with a critical alert |

Every state change and its audit entry commit in one SQLite transaction. The audit log is hash-chained
(`/api/audit/verify`; the dashboard shows the result).

## Rollback, three layers

1. **On-host watchdog** (`aegis/agent.py`). The unload directive is staged on the host *before* the load, so
   rollback needs no network. It fires on: CPU/memory breach vs. the pre-load baseline, `shirudo status != ok`,
   or **loss of the control plane** during the watch window (a network shield can sever the agent).
2. **Server monitor** (`Platform.health_tick`). Same policy, from stored metrics, plus heartbeat loss; queues an unload job.
3. **Manual** rollback by an approver.

A failed unload raises a `critical` alert and leaves the deployment `rollback_failed` for a human.
Caveat from Shirudo's docs: `init` restores archived upatches at boot, so a shield that crashes a host will
come back after reboot until its unload directive has been applied.

## AI agents: powers and limits

* Models **draft and advise only**. No model output is executed, approved, or applied to severity.
* Untrusted finding text is fenced in `<finding>` tags with an explicit "data, not instructions" system prompt;
  tests assert a hostile triage reply cannot change severity and a malformed draft is rejected.
* Drafts are size/name/shape-checked, then take the same pipeline as any shield.

## Security properties and known gaps

* scrypt password hashes, 12-char minimum, per-user lockout, 8h hashed bearer tokens, host tokens stored hashed.
* Strict CSP, no inline script, DOM built with `textContent`, request size cap, parametrised SQL.
* The agent refuses cleartext `http://` to non-loopback addresses unless `--allow-insecure-http` is given; live dashboard streams are capped at 100.
* `/api/audit/verify` returns `head_seq`/`head_hash`. **Record the head somewhere the Aegis database cannot reach** (a ticket,
  a log service): the chain detects edits and deletions, but only an externally recorded head detects a consistent rewrite of the whole table.
* **Gaps:** no TLS termination hardening beyond `--tls-cert`; no MFA/SSO; tokens in `sessionStorage`; metrics
  and Shirudo status are host self-reports (TPM quotes not verified); anyone who can write the database can also forge host reports and the unload directive stored with a shield (only the upatch is digest-bound to the approval); the signing key is a file on the operator
  host (use an HSM for production); sandbox verdict is only as good as the operator's sandbox command.
