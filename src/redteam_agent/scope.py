"""Scope / authorization enforcement.

Every target-touching tool routes through `assert_in_scope()`. When scope
enforcement is on, targets outside the allowlist (or inside the denylist) raise
`ScopeError`, which tools surface back to the model as a refusal string.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

import yaml

from .config import get_config


class ScopeError(Exception):
    """Raised when a target is not authorized by the loaded scope."""


@dataclass
class Scope:
    engagement: str = "unnamed"
    allow: list[str] = field(default_factory=list)
    deny: list[str] = field(default_factory=list)
    enforce: bool = True

    @classmethod
    def load(cls, path: Path | None = None, enforce: bool | None = None) -> "Scope":
        cfg = get_config()
        path = Path(path or cfg.scope_file)
        enforce = cfg.enforce_scope if enforce is None else enforce
        data: dict = {}
        if path.exists():
            data = yaml.safe_load(path.read_text()) or {}
        return cls(
            engagement=data.get("engagement", "unnamed"),
            allow=[str(x) for x in (data.get("allow") or [])],
            deny=[str(x) for x in (data.get("deny") or [])],
            enforce=enforce,
        )

    # --- matching -----------------------------------------------------
    def _matches(self, target: str, patterns: list[str]) -> bool:
        host = normalize_target(target)
        for pat in patterns:
            if _match_one(host, pat):
                return True
        return False

    def is_allowed(self, target: str) -> bool:
        if not self.enforce:
            return True
        if self._matches(target, self.deny):
            return False
        return self._matches(target, self.allow)

    def assert_in_scope(self, target: str) -> None:
        if self.is_allowed(target):
            return
        host = normalize_target(target)
        raise ScopeError(
            f"Target '{host}' is OUT OF SCOPE for engagement "
            f"'{self.engagement}'. Refusing to proceed. "
            f"Add it to the allow list in the scope file, or point the agent at "
            f"an authorized target."
        )


# --- helpers ----------------------------------------------------------
_HOST_RE = re.compile(r"^[A-Za-z0-9_.-]+$")


def normalize_target(target: str) -> str:
    """Reduce a URL / host:port / bare host to a comparable host token."""
    t = target.strip()
    if "://" in t:
        parsed = urlparse(t)
        t = parsed.hostname or t
    # strip :port (but keep IPv6 in brackets intact)
    if t.startswith("[") and "]" in t:  # [::1]:8080
        t = t[1:t.index("]")]
    elif t.count(":") == 1:  # host:port
        t = t.split(":", 1)[0]
    return t.strip().lower()


def _match_one(host: str, pattern: str) -> bool:
    pattern = pattern.strip().lower()

    # CIDR / IP-range match
    try:
        net = ipaddress.ip_network(pattern, strict=False)
        try:
            return ipaddress.ip_address(host) in net
        except ValueError:
            return False
    except ValueError:
        pass

    # Wildcard domain: *.example.com matches sub.example.com and example.com
    if pattern.startswith("*."):
        base = pattern[2:]
        return host == base or host.endswith("." + base)

    # Exact host / IP
    return host == pattern


def extract_targets(text: str) -> list[str]:
    """Best-effort extraction of host/IP-looking tokens from an arbitrary
    command string. Used to sanity-check raw shell commands against scope."""
    found: set[str] = set()

    # URLs
    for m in re.finditer(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^\s'\"]+", text):
        found.add(normalize_target(m.group(0)))

    # IPv4
    for m in re.finditer(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text):
        found.add(m.group(0))

    # Hostnames with a dot and a TLD-ish tail (avoids matching flags/files loosely)
    for m in re.finditer(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b", text):
        tok = m.group(0).lower()
        if _HOST_RE.match(tok):
            found.add(tok)

    return sorted(found)
