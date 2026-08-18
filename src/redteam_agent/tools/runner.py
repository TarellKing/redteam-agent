"""Shared subprocess runner: scope enforcement, timeouts, logging, truncation."""
from __future__ import annotations

import shlex
import subprocess
import time

from ..config import get_config
from ..scope import Scope, ScopeError, extract_targets
from ..session import get_session

# One Scope instance per process; reloaded lazily.
_scope: Scope | None = None


def _get_scope() -> Scope:
    global _scope
    if _scope is None:
        _scope = Scope.load()
    return _scope


def reload_scope() -> Scope:
    global _scope
    _scope = Scope.load()
    return _scope


MAX_OUTPUT = 20_000  # chars returned to the model per command


def _truncate(text: str) -> str:
    if len(text) <= MAX_OUTPUT:
        return text
    head = text[: MAX_OUTPUT // 2]
    tail = text[-MAX_OUTPUT // 2 :]
    omitted = len(text) - MAX_OUTPUT
    return f"{head}\n\n...[{omitted} chars truncated]...\n\n{tail}"


def run(
    argv: list[str],
    *,
    tool_name: str,
    target: str | None = None,
    timeout: int | None = None,
    check_scope: bool = True,
) -> str:
    """Run a command as an argv list. Returns a formatted result string.

    If `target` is given (and scope is enforced), it is validated first.
    """
    cfg = get_config()
    timeout = timeout or cfg.cmd_timeout
    scope = _get_scope()

    if check_scope and target is not None:
        try:
            scope.assert_in_scope(target)
        except ScopeError as e:
            return f"[SCOPE BLOCKED] {e}"

    cmd_str = " ".join(shlex.quote(a) for a in argv)
    start = time.monotonic()
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        out = (proc.stdout or "") + (
            f"\n[stderr]\n{proc.stderr}" if proc.stderr.strip() else ""
        )
        exit_code = proc.returncode
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or "") if isinstance(e.stdout, str) else ""
        out += f"\n[TIMEOUT after {timeout}s]"
        exit_code = 124
    except FileNotFoundError:
        return (
            f"[ERROR] Tool '{argv[0]}' is not installed in this image. "
            f"Install it (apt-get install ...) or choose another tool."
        )
    duration = time.monotonic() - start

    get_session().log_command(tool_name, cmd_str, exit_code, duration, out)
    result = _truncate(out.strip() or "(no output)")
    return f"$ {cmd_str}\n[exit {exit_code}, {duration:.1f}s]\n\n{result}"


def run_raw(command: str, *, tool_name: str = "shell", timeout: int | None = None) -> str:
    """Run an arbitrary shell command string. Best-effort scope check on any
    host/IP tokens found in the command when enforcement is on."""
    scope = _get_scope()
    if scope.enforce:
        for tgt in extract_targets(command):
            if not scope.is_allowed(tgt):
                return (
                    f"[SCOPE BLOCKED] Command references out-of-scope target "
                    f"'{tgt}'. Refusing to run: {command!r}"
                )
    cfg = get_config()
    timeout = timeout or cfg.cmd_timeout
    start = time.monotonic()
    try:
        proc = subprocess.run(
            ["bash", "-lc", command],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        out = (proc.stdout or "") + (
            f"\n[stderr]\n{proc.stderr}" if proc.stderr.strip() else ""
        )
        exit_code = proc.returncode
    except subprocess.TimeoutExpired:
        out = f"[TIMEOUT after {timeout}s]"
        exit_code = 124
    duration = time.monotonic() - start
    get_session().log_command(tool_name, command, exit_code, duration, out)
    result = _truncate(out.strip() or "(no output)")
    return f"$ {command}\n[exit {exit_code}, {duration:.1f}s]\n\n{result}"
