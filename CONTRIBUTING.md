# Contributing

Thanks for your interest in improving the Red-Team Agent. Contributions are
welcome, with one firm condition: this is tooling for **authorized** security
testing only. Please read the [Authorized Use / Legal](README.md#authorized-use--legal)
section and [SECURITY.md](SECURITY.md) before contributing, and do not submit
features whose only purpose is to enable unauthorized access or to weaken the
built-in scope/authorization guardrails.

## Code of Conduct

This project adheres to a [Code of Conduct](CODE_OF_CONDUCT.md). By
participating, you are expected to uphold it.

## Development environment

The agent is designed to run inside its Kali container, but you can work on the
Python package on any host with Python 3.11+.

### Local (package development)

```bash
git clone https://github.com/<your-username>/redteam-agent.git
cd redteam-agent

python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate

pip install -e .                   # install the package + dependencies
pip install ruff                   # linter used in CI

cp .env.example .env               # add your OpenRouter key locally (never commit .env)
```

Quick smoke test that the package imports:

```bash
python -c "import redteam_agent; print(redteam_agent.__version__)"
```

### Container (full toolchain)

The offensive tooling (nmap, sqlmap, nikto, etc.) and the headless browser live
in the Docker image, so end-to-end runs happen there:

```bash
docker compose build
docker compose run --rm redteam-agent
```

## Before you open a pull request

- **Lint:** `ruff check .` should pass (CI runs a critical-error subset).
- **Scope safety:** any new tool that touches a network target **must** route
  through `runner.run(...)` with `target=` so the scope guard validates it.
  Register the tool in `src/redteam_agent/tools/__init__.py`.
- **No secrets:** never commit real API keys, engagement output, or anything
  under `engagements/`. Confirm `.env` is not staged.
- **Docs:** update `README.md` / `.env.example` when you add configuration or
  tools.

## Submitting changes

1. Fork the repo and create a feature branch (`git checkout -b feature/my-change`).
2. Make your change with clear, focused commits.
3. Push your branch and open a pull request against `main`, filling in the PR
   template.
4. Describe what changed, why, and how you tested it.

## Reporting bugs and requesting features

Use the GitHub issue templates (bug report / feature request). For security
vulnerabilities in the project itself, follow [SECURITY.md](SECURITY.md) instead
of opening a public issue.
