# Security Policy

## Acceptable and responsible use

This project is **offensive security tooling** intended solely for **authorized**
security testing. By using it you agree to operate it only against systems that
you own or for which you hold **explicit, written permission** to test.

- Keep the scope guard (`config/scope.yaml`, `REDTEAM_ENFORCE_SCOPE=true`)
  enabled outside of an isolated lab you fully control.
- Disabling scope enforcement is only appropriate on infrastructure you own and
  have isolated from third parties.
- Never point this tool at hosts, networks, or services you are not authorized
  to test. Unauthorized use may violate computer-misuse laws (e.g. the U.S.
  Computer Fraud and Abuse Act, the UK Computer Misuse Act, and equivalents
  elsewhere) and carry civil and criminal penalties.

The maintainers accept no liability for misuse. See the
[Authorized Use / Legal](README.md#authorized-use--legal) section of the README.

## Handling of credentials and engagement data

- Secrets (OpenRouter and Shodan API keys) are read from environment variables
  and the local, git-ignored `.env` file. Never commit real keys. Use
  `.env.example` as the template.
- Engagement output under `engagements/` can contain sensitive findings and
  captured data. It is git-ignored by default; keep it that way and store it
  securely.

## Reporting a vulnerability

If you discover a security vulnerability **in this project itself** (for
example, a scope-guard bypass, a command-injection flaw in a tool wrapper, or a
secret-handling weakness), please report it responsibly:

1. **Do not** open a public issue for a sensitive vulnerability.
2. Use GitHub's **private vulnerability reporting** ("Report a vulnerability"
   under the repository's **Security** tab), or contact the maintainer directly.
3. Include a clear description, reproduction steps, and the potential impact.

Please allow a reasonable period for a fix before any public disclosure. We aim
to acknowledge reports promptly and will credit reporters who wish to be named.
