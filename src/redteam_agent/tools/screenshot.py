"""Screenshot capture: visual evidence of steps during an engagement.

Uses Playwright's headless Chromium to render a target URL (JS included) and
save a PNG into the active engagement's ``screenshots/`` folder, so the agent
can attach visual proof to findings as it works through an attack chain.

The browser binary is installed in the image with ``playwright install
chromium``. If Playwright or the browser is missing, the tool returns a clear,
actionable message instead of raising.
"""
from __future__ import annotations

import time
from datetime import datetime, timezone
from pathlib import Path

from strands import tool

from ..scope import ScopeError
from ..session import get_session
from . import runner


def _safe_name(label: str) -> str:
    cleaned = "".join(c if c.isalnum() or c in "-_" else "-" for c in label.strip())
    return cleaned.strip("-") or "shot"


@tool
def screenshot_page(
    url: str,
    label: str = "",
    full_page: bool = True,
    wait_selector: str = "",
    wait_ms: int = 0,
    width: int = 1280,
    height: int = 800,
    http_header: str = "",
    cookie: str = "",
) -> str:
    """Capture a screenshot of a web page as evidence for the engagement.

    Renders the URL in headless Chromium (JavaScript runs) and saves a PNG into
    the current engagement's ``screenshots/`` directory. Use it to document each
    notable step of an attack — a login page, an exposed admin panel, a
    reflected-XSS payload firing, a successful auth bypass — then reference the
    saved path in ``record_finding`` so the written report has visual proof. The
    URL's host is validated against scope.

    Args:
        url: Full URL to capture (host must be in scope).
        label: Short tag used in the filename, e.g. "admin-panel" or
            "xss-popup". A timestamp is always added to keep names unique.
        full_page: Capture the entire scrollable page (True) or just the
            viewport (False).
        wait_selector: Optional CSS selector to wait for before capturing, e.g.
            "#dashboard" — useful for single-page apps that render late.
        wait_ms: Optional extra milliseconds to wait after load (e.g. 1500) for
            animations or delayed content. Capped at 30000.
        width: Viewport width in pixels.
        height: Viewport height in pixels.
        http_header: Optional extra request header as "Name: value" (e.g. an
            "Authorization: Bearer ..." token) to capture authenticated pages.
        cookie: Optional cookie string as "name=value" to capture a page behind
            a session cookie.
    """
    # Scope check (same enforcement path as every other target-touching tool).
    scope = runner._get_scope()
    try:
        scope.assert_in_scope(url)
    except ScopeError as e:
        return f"[SCOPE BLOCKED] {e}"

    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return (
            "[ERROR] Playwright is not installed. Install it with "
            "`pip install playwright && playwright install --with-deps chromium` "
            "(the Docker image does this automatically)."
        )

    shots_dir: Path = get_session().dir / "screenshots"
    shots_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    out_path = shots_dir / f"{ts}-{_safe_name(label)}.png"

    extra_headers: dict[str, str] = {}
    if http_header and ":" in http_header:
        name, value = http_header.split(":", 1)
        extra_headers[name.strip()] = value.strip()

    start = time.monotonic()
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(args=["--no-sandbox"])
            context = browser.new_context(
                viewport={"width": max(1, width), "height": max(1, height)},
                ignore_https_errors=True,  # self-signed certs are common on targets
            )
            if extra_headers:
                context.set_extra_http_headers(extra_headers)
            if cookie and "=" in cookie:
                from urllib.parse import urlparse

                host = urlparse(url).hostname or ""
                cname, cval = cookie.split("=", 1)
                context.add_cookies(
                    [{"name": cname.strip(), "value": cval.strip(), "domain": host, "path": "/"}]
                )
            page = context.new_page()
            page.goto(url, wait_until="load", timeout=60_000)
            if wait_selector:
                page.wait_for_selector(wait_selector, timeout=30_000)
            if wait_ms:
                page.wait_for_timeout(min(int(wait_ms), 30_000))
            page.screenshot(path=str(out_path), full_page=full_page)
            title = page.title()
            browser.close()
    except Exception as e:  # noqa: BLE001 - surface any Playwright error to the model
        duration = time.monotonic() - start
        msg = f"[ERROR] Screenshot of {url} failed after {duration:.1f}s: {e}"
        get_session().log_command("screenshot", f"screenshot {url}", 1, duration, msg)
        return msg

    duration = time.monotonic() - start
    size_kb = out_path.stat().st_size / 1024
    summary = (
        f"Saved screenshot: {out_path}\n"
        f"Page title: {title!r} | {size_kb:.0f} KB | full_page={full_page}"
    )
    get_session().log_command("screenshot", f"screenshot {url} -> {out_path}", 0, duration, summary)
    return (
        f"$ screenshot {url}\n[exit 0, {duration:.1f}s]\n\n{summary}\n\n"
        f"Reference this path in record_finding() as evidence."
    )
