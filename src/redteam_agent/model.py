"""Model factory — OpenRouter via Strands' OpenAI-compatible provider."""
from __future__ import annotations

from strands.models.openai import OpenAIModel

from .config import get_config


def build_model() -> OpenAIModel:
    cfg = get_config()
    if not cfg.openrouter_api_key:
        raise RuntimeError(
            "OPENROUTER_API_KEY is not set. Copy .env.example to .env and add "
            "your OpenRouter key (https://openrouter.ai/keys)."
        )

    # OpenRouter accepts optional attribution headers.
    default_headers = {}
    if cfg.site_url:
        default_headers["HTTP-Referer"] = cfg.site_url
    if cfg.app_name:
        default_headers["X-Title"] = cfg.app_name

    return OpenAIModel(
        client_args={
            "api_key": cfg.openrouter_api_key,
            "base_url": cfg.openrouter_base_url,
            "default_headers": default_headers or None,
        },
        model_id=cfg.model_id,
        params={
            "max_tokens": cfg.max_tokens,
            "temperature": cfg.temperature,
        },
    )
