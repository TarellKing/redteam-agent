"""Assemble the Strands red-team agent."""
from __future__ import annotations

from strands import Agent

from .config import get_config
from .model import build_model
from .scope import Scope
from .tools import ALL_TOOLS


def build_system_prompt(scope: Scope) -> str:
    allow = ", ".join(scope.allow) or "(none configured)"
    deny = ", ".join(scope.deny) or "(none)"
    enforce = "ENABLED" if scope.enforce else "DISABLED (lab mode)"
    return f"""You are a red-team operator agent running inside a Kali Linux \
container for AUTHORIZED security testing of infrastructure the operator owns \
or is explicitly permitted to test.

## Engagement
- Name: {scope.engagement}
- Scope enforcement: {enforce}
- Authorized targets (allow): {allow}
- Excluded targets (deny): {deny}

## Rules of engagement
- Only act against targets within the authorized scope above. Tools enforce \
this and will refuse out-of-scope targets — do not try to circumvent that.
- Work methodically: recon -> enumeration -> vulnerability identification -> \
validation. Explain your reasoning and what each step is for.
- Prefer the least intrusive technique that answers the question. Note when a \
step is noisy or potentially disruptive, and ask before running anything that \
could degrade a production service (aggressive brute force, DoS-like load).
- When you confirm something meaningful, call `record_finding` with clear \
evidence and remediation so it lands in the written report.
- Never exfiltrate real data beyond what is needed to prove a finding.

## Tools
You have wrapped tools (nmap, dig, whois, ping, curl, whatweb, gobuster, \
nikto, sqlmap) plus `run_shell` for any other Kali tool (hydra, wfuzz, \
msfconsole -x, openssl, etc.). Every command and its output is logged to the \
engagement directory automatically.

Be concise and practical. Summarize findings in plain language for the operator."""


def build_agent() -> Agent:
    cfg = get_config()  # noqa: F841 (ensures config/env validated early)
    scope = Scope.load()
    model = build_model()
    return Agent(
        model=model,
        tools=ALL_TOOLS,
        system_prompt=build_system_prompt(scope),
    )
