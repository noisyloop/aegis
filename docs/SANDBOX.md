# Sandbox validation contract

Aegis will not let a shield reach approval without a passing sandbox record. It does not ship a sandbox,
because Shirudo's test VM needs KVM, QEMU, swtpm and a pinned patched kernel (see `testing/vm/` in Shirudo),
none of which exist in the environment this MVP was built in. You provide a command; Aegis runs it:

```toml
[sandbox]
command = ["/opt/aegis/sandbox.sh"]   # argv prefix
timeout = 900
```

Invocation: `command... <shield.upatch> <shield.unload>` with a minimal environment.
Required behaviour of your command:

1. Boot a **disposable** Shirudo target (signed-loader kernel, TPM, `shirudo init` completed) that trusts the
   key the artifact was signed with. Use a separate *test* signing key if production signing happens later.
2. `shirudo upatch load` the artifact; fail if it errors.
3. Run workload/smoke checks and compare CPU/memory/latency with an unshielded control run.
4. `shirudo upatch unload` with the directive; verify `shirudo status` returns `ok` and the register chain intact.
5. Destroy the VM. Print one final line of JSON: `{"passed": true|false, "detail": "..."}` and exit `0`.

Anything else (non-zero exit, timeout, malformed output, `passed != true`) records a **failed** validation.
`tests/helpers.py` contains a trivial *fixture* implementing the contract for the test-suite only; it validates nothing real.
