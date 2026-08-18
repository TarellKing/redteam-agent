"""General shell access — the escape hatch for any Kali tool not wrapped above."""
from __future__ import annotations

from strands import tool

from .runner import run_raw


@tool
def run_shell(command: str, timeout: int = 300) -> str:
    """Run an arbitrary shell command in the Kali container and return its output.

    Use this for any offensive tool that does not have a dedicated wrapper
    (hydra, wfuzz, msfconsole -x '...', dirb, openssl, custom pipelines, etc.).

    Scope guard: when scope enforcement is on, the command is scanned for
    host/IP tokens and refused if any are out of scope. Commands with no
    detectable target (purely local operations) are allowed.

    Args:
        command: The full shell command to execute (bash -lc).
        timeout: Max seconds to allow before killing the command (default 300).
    """
    return run_raw(command, tool_name="shell", timeout=timeout)
