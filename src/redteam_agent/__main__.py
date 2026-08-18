"""Entrypoint: `redteam [cli|task "..."]`."""
from __future__ import annotations

import sys


def main() -> int:
    args = sys.argv[1:]
    mode = args[0] if args else "cli"

    if mode in {"cli", "repl"}:
        from .cli import run_repl
        return run_repl()

    if mode == "task":
        # One-shot: `redteam task "recon 10.0.0.5"` — useful for scripting.
        from .agent import build_agent
        from .scope import Scope
        from .session import start_session

        prompt = " ".join(args[1:]).strip()
        if not prompt:
            print('Usage: redteam task "your instruction"', file=sys.stderr)
            return 2
        scope = Scope.load()
        start_session(scope.engagement)
        agent = build_agent()
        result = agent(prompt)
        print(str(result))
        return 0

    print(f"Unknown mode: {mode!r}. Use 'cli' or 'task \"...\"'.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
