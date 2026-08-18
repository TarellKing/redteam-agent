"""Interactive red-team REPL."""
from __future__ import annotations

import sys

from rich.console import Console
from rich.panel import Panel

from .agent import build_agent
from .config import get_config
from .scope import Scope
from .session import get_session, start_session
from .tools.runner import reload_scope

console = Console()

BANNER = r"""
  ____          _   _____
 |  _ \ ___  __| | |_   _|__  __ _ _ __ ___
 | |_) / _ \/ _` |   | |/ _ \/ _` | '_ ` _ \
 |  _ <  __/ (_| |   | |  __/ (_| | | | | | |
 |_| \_\___|\__,_|   |_|\___|\__,_|_| |_| |_|   agent
"""

HELP = """
Commands:
  /help              Show this help
  /scope             Show the active scope, then reload it from disk
  /findings          Print findings recorded so far
  /output            Show the engagement output directory
  /clear             Reset the conversation (keeps the same engagement/logs)
  /quit, /exit       Leave

Anything else is sent to the agent as a task, e.g.:
  recon 10.0.0.5 and tell me what web services are exposed
  enumerate directories on http://10.0.0.5 then test the login for SQLi
"""


def _print_header(scope: Scope) -> None:
    cfg = get_config()
    console.print(f"[bold cyan]{BANNER}[/bold cyan]")
    enforce = (
        "[green]ENFORCED[/green]"
        if scope.enforce
        else "[bold red]DISABLED — lab mode[/bold red]"
    )
    body = (
        f"[bold]Engagement:[/bold] {scope.engagement}\n"
        f"[bold]Model:[/bold] {cfg.model_id} (via OpenRouter)\n"
        f"[bold]Scope:[/bold] {enforce}\n"
        f"[bold]Allow:[/bold] {', '.join(scope.allow) or '(none)'}\n"
        f"[bold]Output:[/bold] {get_session().dir}"
    )
    console.print(Panel(body, title="Authorized testing only", border_style="cyan"))
    if not scope.enforce:
        console.print(
            "[yellow]⚠ Scope enforcement is OFF. Tools will act on ANY target. "
            "Only do this on infrastructure you fully own.[/yellow]"
        )
    console.print("[dim]Type /help for commands.[/dim]\n")


def run_repl() -> int:
    cfg = get_config()
    scope = Scope.load()
    start_session(scope.engagement)

    try:
        agent = build_agent()
    except Exception as e:  # config/model errors are the common case
        console.print(f"[bold red]Startup failed:[/bold red] {e}")
        return 1

    _print_header(scope)
    session = get_session()

    while True:
        try:
            user = console.input("[bold green]redteam>[/bold green] ").strip()
        except (EOFError, KeyboardInterrupt):
            console.print("\n[dim]bye[/dim]")
            return 0

        if not user:
            continue

        low = user.lower()
        if low in {"/quit", "/exit", "/q"}:
            console.print("[dim]bye[/dim]")
            return 0
        if low == "/help":
            console.print(HELP)
            continue
        if low == "/scope":
            scope = reload_scope()
            console.print(
                f"engagement={scope.engagement} enforce={scope.enforce}\n"
                f"allow={scope.allow}\ndeny={scope.deny}"
            )
            continue
        if low == "/findings":
            console.print(session.read_findings())
            continue
        if low == "/output":
            console.print(str(session.dir))
            continue
        if low == "/clear":
            agent = build_agent()
            console.print("[dim]conversation reset[/dim]")
            continue

        session.log_transcript("Operator", user)
        console.print()
        try:
            result = agent(user)  # streams tool/model activity to stdout
        except KeyboardInterrupt:
            console.print("\n[yellow]interrupted[/yellow]")
            continue
        except Exception as e:
            console.print(f"[bold red]Agent error:[/bold red] {e}")
            continue
        console.print()
        session.log_transcript("Agent", str(result))

    # unreachable


def main() -> int:
    return run_repl()


if __name__ == "__main__":
    sys.exit(main())
