"""Per-engagement session state: output directory, command log, findings.

A single active session is held module-globally so `@tool` functions (which
take no hidden context) can append to it.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from .config import get_config


class Session:
    def __init__(self, engagement: str = "session") -> None:
        cfg = get_config()
        ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        safe = "".join(c if c.isalnum() or c in "-_" else "-" for c in engagement)
        self.dir: Path = Path(cfg.engagements_dir) / f"{ts}-{safe}"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.commands_path = self.dir / "commands.jsonl"
        self.transcript_path = self.dir / "transcript.md"
        self.findings_path = self.dir / "findings.md"
        self._init_files(engagement)

    def _init_files(self, engagement: str) -> None:
        header = (
            f"# Engagement: {engagement}\n\n"
            f"- Started (UTC): {datetime.now(timezone.utc).isoformat()}\n"
            f"- Model: {get_config().model_id}\n\n"
        )
        self.transcript_path.write_text(header)
        self.findings_path.write_text(f"# Findings — {engagement}\n\n")

    # --- logging ------------------------------------------------------
    def log_command(self, tool: str, command: str, exit_code: int,
                     duration_s: float, output: str) -> None:
        rec = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "tool": tool,
            "command": command,
            "exit_code": exit_code,
            "duration_s": round(duration_s, 2),
            "output_preview": output[:2000],
        }
        with self.commands_path.open("a") as f:
            f.write(json.dumps(rec) + "\n")

    def log_transcript(self, role: str, text: str) -> None:
        with self.transcript_path.open("a") as f:
            f.write(f"\n## {role} — {datetime.now(timezone.utc).isoformat()}\n\n{text}\n")

    def add_finding(self, title: str, severity: str, detail: str) -> None:
        with self.findings_path.open("a") as f:
            f.write(f"## [{severity.upper()}] {title}\n\n{detail}\n\n---\n\n")

    def read_findings(self) -> str:
        return self.findings_path.read_text()


_SESSION: Session | None = None


def start_session(engagement: str) -> Session:
    global _SESSION
    _SESSION = Session(engagement)
    return _SESSION


def get_session() -> Session:
    global _SESSION
    if _SESSION is None:
        _SESSION = Session("adhoc")
    return _SESSION
