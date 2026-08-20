"""Runtime configuration loaded from environment variables (and .env)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

# Load a local .env if present (no-op inside the container where env_file is used).
load_dotenv()


def _bool(name: str, default: bool) -> bool:
    val = os.getenv(name)
    if val is None:
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


@dataclass
class Config:
    # Model / OpenRouter
    openrouter_api_key: str = ""
    model_id: str = "deepseek/deepseek-v3.2"
    max_tokens: int = 8192
    temperature: float = 0.3
    openrouter_base_url: str = "https://openrouter.ai/api/v1"
    app_name: str = "redteam-agent"
    site_url: str = ""

    # Scope / authorization
    scope_file: Path = field(default_factory=lambda: Path("config/scope.yaml"))
    enforce_scope: bool = True

    # Engagement output
    engagements_dir: Path = field(default_factory=lambda: Path("./engagements"))
    cmd_timeout: int = 300

    # C2 / callback listener default port. Pick one that (a) you publish in
    # docker-compose so in-scope targets can reach it, and (b) target egress is
    # likely to permit outbound (443/8443/80). Override per engagement.
    c2_port: int = 8443

    @classmethod
    def from_env(cls) -> "Config":
        return cls(
            openrouter_api_key=os.getenv("OPENROUTER_API_KEY", ""),
            model_id=os.getenv("MODEL_ID", "deepseek/deepseek-v3.2"),
            max_tokens=int(os.getenv("MODEL_MAX_TOKENS", "8192")),
            temperature=float(os.getenv("MODEL_TEMPERATURE", "0.3")),
            app_name=os.getenv("OPENROUTER_APP_NAME", "redteam-agent"),
            site_url=os.getenv("OPENROUTER_SITE_URL", ""),
            scope_file=Path(os.getenv("REDTEAM_SCOPE_FILE", "config/scope.yaml")),
            enforce_scope=_bool("REDTEAM_ENFORCE_SCOPE", True),
            engagements_dir=Path(os.getenv("REDTEAM_ENGAGEMENTS_DIR", "./engagements")),
            cmd_timeout=int(os.getenv("REDTEAM_CMD_TIMEOUT", "300")),
            c2_port=int(os.getenv("REDTEAM_C2_PORT", "8443")),
        )


# Singleton-ish accessor used across the package.
_CONFIG: Config | None = None


def get_config() -> Config:
    global _CONFIG
    if _CONFIG is None:
        _CONFIG = Config.from_env()
    return _CONFIG
