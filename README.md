# Red-Team Agent

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![Built on Strands](https://img.shields.io/badge/built%20on-Strands%20Agents-6f42c1.svg)](https://strandsagents.com)
[![Authorized use only](https://img.shields.io/badge/use-authorized%20testing%20only-red.svg)](#authorized-use--legal)

An AI red-team operator built on the [Strands Agents SDK](https://strandsagents.com),
packaged as a Kali Linux Docker container. You describe an objective in plain
language; the agent plans and runs offensive tooling (nmap, gobuster, nikto,
sqlmap, hydra, and anything else in Kali) against **authorized targets only**,
and writes up an engagement report.

## Authorized Use / Legal

> ⚠️ **This is offensive security tooling. Use it only against systems you own
> or have explicit, written permission to test.**

Running reconnaissance, scanning, exploitation, or command-and-control against
computers, networks, or services without authorization is illegal in most
jurisdictions and may violate laws such as the U.S. Computer Fraud and Abuse
Act, the UK Computer Misuse Act, and their equivalents worldwide. Penalties can
be civil and criminal.

- The built-in **scope guard** (`config/scope.yaml`) refuses out-of-scope
  targets by default (`REDTEAM_ENFORCE_SCOPE=true`). **Keep it enabled** unless
  you are in an isolated lab you fully control.
- You are solely responsible for ensuring you have proper authorization for
  every target you point this tool at.
- The authors and contributors provide this software "as is", for lawful,
  authorized security testing and research only, and **accept no liability** for
  misuse or for any damage caused by this tool. See [LICENSE](LICENSE) and
  [SECURITY.md](SECURITY.md).

By using this project you agree to these terms.

## Table of Contents

- [Authorized Use / Legal](#authorized-use--legal)
- [Architecture](#architecture)
- [Quick start](#quick-start)
- [Configuration (`.env`)](#configuration-env)
- [Scope guard (`config/scope.yaml`)](#scope-guard-configscopeyaml)
- [Post-exploitation: C2, comms & exfil](#post-exploitation-c2-comms--exfil)
- [Engagement output](#engagement-output)
- [Adding tools](#adding-tools)
- [Networking notes](#networking-notes)
- [Contributing](#contributing)
- [License](#license)

## Architecture

```
Kali container
├── Strands Agent (model-driven loop)
│     └── model: OpenRouter (swappable via MODEL_ID)  ── OpenAI-compatible provider
├── Tools (@tool)
│     ├── recon:  nmap_scan, dns_lookup, whois_lookup, ping_host
│     ├── web:    http_request, whatweb_fingerprint, gobuster_dir, nikto_scan, sqlmap_test
│     ├── evidence: screenshot_page   (headless-Chromium screenshots of attack steps)
│     ├── c2:     c2_start_listener, c2_generate_beacon, c2_beacons, c2_task_beacon, c2_exfil_test, c2_stop_listener
│     ├── shell:  run_shell   (escape hatch for any other Kali tool)
│     └── notes:  record_finding, list_findings
├── Scope guard (config/scope.yaml) — every tool validates its target
└── Session logging (/engagements/<ts>-<name>/) — commands.jsonl, transcript.md, findings.md, screenshots/
```

Model choice is decoupled: everything runs through OpenRouter, so you swap
Claude / GPT / Llama / DeepSeek by changing one env var — no code changes.

## Quick start

```bash
cd redteam-agent
cp .env.example .env
# 1) put your OpenRouter key in .env  (https://openrouter.ai/keys)
# 2) edit config/scope.yaml — set your AUTHORIZED targets

# Build
docker compose build

# Run the interactive REPL
docker compose run --rm redteam-agent
```

You'll drop into a prompt:

```
redteam> recon 10.0.0.5 and tell me what web services are exposed
redteam> enumerate directories on http://10.0.0.5, then test the login form for SQLi
redteam> /findings
```

### One-shot / scripting

```bash
docker compose run --rm redteam-agent task "full port scan of 10.0.0.5, summarize open services"
```

## Configuration (`.env`)

| Variable | Purpose | Default |
|---|---|---|
| `OPENROUTER_API_KEY` | OpenRouter API key | — (required) |
| `MODEL_ID` | Any OpenRouter model id | `deepseek/deepseek-v3.2` |
| `MODEL_MAX_TOKENS` / `MODEL_TEMPERATURE` | Generation params | `8192` / `0.3` |
| `REDTEAM_ENFORCE_SCOPE` | Refuse out-of-scope targets | `true` |
| `REDTEAM_SCOPE_FILE` | Path to allowlist | `config/scope.yaml` |
| `REDTEAM_CMD_TIMEOUT` | Per-command timeout (s) | `300` |

**Swap models freely:**
```bash
MODEL_ID=moonshotai/kimi-k2-0905    docker compose run --rm redteam-agent
MODEL_ID=qwen/qwen3-235b-a22b-2507  docker compose run --rm redteam-agent
```

## Scope guard (`config/scope.yaml`)

The single most important file. Tools call into it before touching any target.

```yaml
engagement: "my-lab"
allow:
  - 10.0.0.0/24
  - "*.lab.example.com"
deny:
  - 10.0.0.1        # never touch the gateway
```

Match types: exact IP, CIDR, exact hostname, `*.wildcard` domains. URLs are
reduced to their host before matching. `deny` beats `allow`. Reload live in the
REPL with `/scope` (the file is mounted read-only, so edit it on the host).

To run wide-open in a lab you own, set `REDTEAM_ENFORCE_SCOPE=false` — the REPL
warns loudly when this is on.

## Post-exploitation: C2, comms & exfil

Initial access is not the finish line. Once the agent has a foothold on an
in-scope host, it can host command-and-control **locally on this approved host**
and prove a real comms/exfil path — the same capability a live attacker would
use — instead of stopping at a theoretical vuln list.

| Tool | Purpose |
|---|---|
| `c2_start_listener(port, bind)` | Host a C2/exfil HTTP listener on the approved host. Beacon check-ins + uploads land in `engagements/<run>/c2/`. |
| `c2_generate_beacon(callback_host, port, os)` | Emit a bash or PowerShell callback one-liner to plant on an in-scope compromised host. |
| `c2_beacons()` | List listeners, checked-in beacons (id, source IP, check-ins), and captured loot/exfil. |
| `c2_task_beacon(beacon_id, command)` | Queue a command for a beacon to run on next check-in. Refused if the beacon's source IP is out of scope. |
| `c2_exfil_test(target, method)` | Send a benign canary to an in-scope target over http/dns/icmp to demonstrate an egress/exfil path. Scope-enforced. |
| `c2_stop_listener(port)` | Stop a listener (loot on disk is kept). |

**Guardrails carry over.** The listener runs on the approved host and every
check-in, task, and uploaded byte is logged to the engagement dir. Any *remote*
endpoint the agent reaches — a beacon's call-in IP it wants to task, an exfil
destination — is validated against `scope.yaml` first and refused if out of
scope. Move only a canary / the minimum needed to prove the path.

**Callback reachability.** For a beacon on an in-scope target to reach the
listener, the container port must be published — `docker-compose.yml` maps
`8443` by default (match it to the port you pass `c2_start_listener`). Beacons
then call back to the Docker host's IP on that port. On a Linux lab you can use
`network_mode: host` instead for direct L2 reachability.

```
redteam> get a foothold on 10.0.0.5, then stand up C2 and prove exfil back here
```

## Engagement output

Each run creates `engagements/<timestamp>-<engagement>/`:

- `commands.jsonl` — every command, exit code, duration, output preview
- `transcript.md` — the operator/agent conversation
- `findings.md` — structured findings the agent recorded

Mounted to the host via docker-compose so it persists after the container exits.

## Adding tools

- **More Kali tools:** add packages to the `apt-get install` list in the
  `Dockerfile` and rebuild. The agent can already reach anything installed via
  `run_shell`.
- **New wrapped tool:** add a `@tool` function in `src/redteam_agent/tools/`,
  route it through `runner.run(...)` with `target=` for scope enforcement, and
  register it in `tools/__init__.py`.
- **Bigger wordlists:** mount SecLists at `/usr/share/seclists` (see the
  commented volume in `docker-compose.yml`).

## Networking notes

- Docker Desktop (Mac/Windows) uses a VM; the container reaches your cloud
  targets over normal outbound networking — that's the usual case here.
- For L2 access to a local lab segment on a **Linux** host, uncomment
  `network_mode: host` in `docker-compose.yml` (behaves differently on Mac).

## Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) for
the dev setup and PR workflow, follow the [Code of Conduct](CODE_OF_CONDUCT.md),
and report vulnerabilities in the project itself per [SECURITY.md](SECURITY.md).
Contributions must respect the [Authorized Use / Legal](#authorized-use--legal)
terms.

## License

Released under the [MIT License](LICENSE). © 2026 Tarell.
