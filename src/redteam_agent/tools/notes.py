"""Findings / note-taking tools so the agent builds an engagement report."""
from __future__ import annotations

from strands import tool

from ..session import get_session


@tool
def record_finding(title: str, severity: str, detail: str) -> str:
    """Record a security finding to the engagement report (findings.md).

    Call this whenever you confirm a vulnerability, misconfiguration, exposed
    service, or other noteworthy result so it lands in the written report.

    Args:
        title: Short finding name, e.g. "Anonymous FTP login allowed".
        severity: One of info, low, medium, high, critical.
        detail: Evidence and reproduction — affected host/URL, the request or
            command used, observed response, and suggested remediation.
    """
    sev = severity.strip().lower()
    if sev not in {"info", "low", "medium", "high", "critical"}:
        sev = "info"
    get_session().add_finding(title, sev, detail)
    return f"Recorded [{sev.upper()}] finding: {title}"


@tool
def list_findings() -> str:
    """Return all findings recorded so far in this engagement."""
    return get_session().read_findings()
