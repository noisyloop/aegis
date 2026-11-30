# Installation

## 1. Control plane (any Linux, Python 3.11+, no pip dependencies)

```sh
git clone <this repo> /opt/aegis && cd /opt/aegis
cp deploy/aegis.example.toml /etc/aegis.toml     # edit; see comments
export AEGIS_CONFIG=/etc/aegis.toml
AEGIS_NEW_PASSWORD='…' python3 -m aegis create-user admin --role admin
python3 -m aegis serve
```

* Terminate TLS with a reverse proxy, or set `[server] tls_cert/tls_key`. Aegis warns when bound off-loopback without TLS.
* Create separate users per person: `analyst` (propose/validate), `approver` (decide/deploy/rollback), `viewer`.
  An author can never approve their own shield, so run at least two people with `approver`/`analyst` roles.
* LLM: set `[llm]` (`provider = "openai_compat"` + `base_url = "http://localhost:11434/v1"` for Ollama; `"anthropic"` for hosted).
  Keys come from `AEGIS_LLM_API_KEY`, not the file. Without `[llm]` the agents still work via the Shirudo catalog and rules.
* Building shields from source needs the Shirudo operator toolchain (`[shirudo] binary`, `keys_dir`), clang 23 and a
  `vmlinux.h`. Alternatively upload artifacts you built and signed elsewhere (`PUT /api/shields/<id>/artifact`).
* Sandbox: see [SANDBOX.md](SANDBOX.md). Without it no shield can be approved.

## 2. Shirudo targets (follow Shirudo's own docs first)

Prerequisites are in Shirudo's `Documentation/operate/plan/system-requirements.rst`: patched bpf-next kernel, TPM 2.0,
`shirudo init` completed. To try Shirudo locally you need a KVM host: <https://docs.shirudo.dev/start/quickstart.html>.

## 3. Host agent (on each target, as root)

```sh
install -m 0600 /dev/stdin /etc/aegis/token <<< "<token shown once when registering the host>"
install -m 0644 deploy/aegis-agent.service /etc/systemd/system/ && systemctl enable --now aegis-agent
```

The agent refuses to start if the token file is group/world readable. It opens no port.

## 4. Docker (development; **not built or tested in the MVP environment**)

`docker compose -f deploy/docker-compose.yml up --build` runs the control plane. Targets cannot run in containers:
Shirudo needs its own kernel.

## 5. Tests

`python3 -m unittest discover -s tests -t .` (52 tests, ~30 s; the clang test skips without clang).
