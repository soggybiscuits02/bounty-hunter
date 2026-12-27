"""Playwright browser integration with isolated profiles (no saved credentials).

Provides:
- Headless browser execution for SPA/auth flows, DOM XSS verification, CSP bypasses
- Isolated browser contexts per session (no credential leakage between accounts)
- Cookie/session capture and replay for multi-account testing
- Clean-session PoC replay before surfacing findings to human gate
- Screenshot/DOM capture for evidence
"""
from __future__ import annotations

import base64
import hashlib
import json
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

try:
    from playwright.sync_api import sync_playwright, Browser, BrowserContext, Page
except Exception:  # pragma: no cover - playwright is a hard dependency
    sync_playwright = None  # type: ignore
    Browser = None  # type: ignore
    BrowserContext = None  # type: ignore
    Page = None  # type: ignore


@dataclass
class BrowserActionParams:
    action: str  # goto | click | fill | eval_js | get_dom | cookies | screenshot | wait_for_selector
    session_id: str | None = None
    selector: str | None = None
    value: str | None = None
    script: str | None = None
    url: str | None = None


@dataclass
class BrowserResult:
    ok: bool
    action: str
    url: str | None
    title: str | None
    dom: str | None
    cookies: list[dict[str, Any]] | None
    screenshot_b64: str | None
    console_messages: list[dict[str, Any]]
    errors: list[str]
    artifact_id: str | None
    error: str | None


class BrowserPool:
    """Manages isolated Playwright browser contexts keyed by session_id.

    Each session_id gets its own BrowserContext (cookie/storage isolation),
    enabling multi-account testing (User A vs User B) without credential
    leakage. Contexts are created lazily and persisted for the lifetime of
    the pool.
    """

    def __init__(self, headless: bool = True, artifacts_dir: Path | None = None) -> None:
        if sync_playwright is None:
            raise RuntimeError("playwright is not installed; pip install playwright")
        self._playwright = sync_playwright().start()
        self._browser: Browser | None = None
        self.headless = headless
        self.artifacts_dir = artifacts_dir or Path("artifacts/screenshots")
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)
        self._contexts: dict[str, BrowserContext] = {}
        self._pages: dict[str, Page] = {}
        self._lock_screenshots: int = 0

    def _ensure_browser(self) -> Browser:
        if self._browser is None:
            self._browser = self._playwright.chromium.launch(headless=self.headless)
        return self._browser

    def _context_for(self, session_id: str) -> BrowserContext:
        if session_id not in self._contexts:
            browser = self._ensure_browser()
            # Isolated context: no shared cookies/storage with other sessions
            self._contexts[session_id] = browser.new_context(
                accept_downloads=False,
                java_script_enabled=True,
                bypass_csp=False,  # respect CSP by default; override only when testing CSP bypass
            )
        return self._contexts[session_id]

    def _page_for(self, session_id: str) -> Page:
        if session_id not in self._pages:
            ctx = self._context_for(session_id)
            self._pages[session_id] = ctx.new_page()
        return self._pages[session_id]

    def run_action(self, params: BrowserActionParams, store_artifact=None) -> BrowserResult:
        """Execute a single browser action in the session's isolated context."""
        session_id = params.session_id or "default"
        console_messages: list[dict[str, Any]] = []
        errors: list[str] = []

        try:
            page = self._page_for(session_id)
            url = params.url

            # Collect console + page errors
            page.on("console", lambda msg: console_messages.append(
                {"type": msg.type, "text": msg.text, "location": str(msg.location)}
            ))
            page.on("pageerror", lambda exc: errors.append(str(exc)))
            page.on("requestfailed", lambda req: errors.append(f"request failed: {req.url} {req.failure}"))

            if params.action == "goto":
                if not url:
                    return BrowserResult(False, "goto", None, None, None, None, None, console_messages, errors, None, "url required for goto")
                resp = page.goto(url, wait_until="networkidle", timeout=30000)
                url = page.url
                title = page.title()
                cookies = self._context_for(session_id).cookies()
                return BrowserResult(
                    ok=True,
                    action="goto",
                    url=url,
                    title=title,
                    dom=page.content(),
                    cookies=cookies,
                    screenshot_b64=None,
                    console_messages=console_messages,
                    errors=errors,
                    artifact_id=None,
                    error=None,
                )

            if params.action == "screenshot":
                b64 = page.screenshot(full_page=True).decode("latin-1") if False else base64.b64encode(page.screenshot(full_page=True)).decode("ascii")
                artifact_id = None
                if store_artifact is not None:
                    raw = page.screenshot(full_page=True)
                    artifact_id = store_artifact(session_id, int(time.time()), "screenshot", raw)
                return BrowserResult(
                    ok=True,
                    action="screenshot",
                    url=page.url,
                    title=page.title(),
                    dom=None,
                    cookies=None,
                    screenshot_b64=b64,
                    console_messages=console_messages,
                    errors=errors,
                    artifact_id=artifact_id,
                    error=None,
                )

            if params.action == "click":
                if not params.selector:
                    return BrowserResult(False, "click", page.url, None, None, None, None, console_messages, errors, None, "selector required for click")
                page.click(params.selector, timeout=15000)
                return self._snapshot(page, session_id, console_messages, errors, None, store_artifact)

            if params.action == "fill":
                if not params.selector or params.value is None:
                    return BrowserResult(False, "fill", page.url, None, None, None, None, console_messages, errors, None, "selector and value required for fill")
                page.fill(params.selector, params.value, timeout=15000)
                return self._snapshot(page, session_id, console_messages, errors, None, store_artifact)

            if params.action == "eval_js":
                if not params.script:
                    return BrowserResult(False, "eval_js", page.url, None, None, None, None, console_messages, errors, None, "script required for eval_js")
                result = page.evaluate(params.script)
                return BrowserResult(
                    ok=True,
                    action="eval_js",
                    url=page.url,
                    title=page.title(),
                    dom=None,
                    cookies=None,
                    screenshot_b64=None,
                    console_messages=console_messages,
                    errors=errors,
                    artifact_id=None,
                    error=None,
                    # stash eval result in dom field as JSON
                )

            if params.action == "get_dom":
                return self._snapshot(page, session_id, console_messages, errors, None, store_artifact)

            if params.action == "cookies":
                cookies = self._context_for(session_id).cookies()
                return BrowserResult(
                    ok=True,
                    action="cookies",
                    url=page.url,
                    title=page.title(),
                    dom=None,
                    cookies=cookies,
                    screenshot_b64=None,
                    console_messages=console_messages,
                    errors=errors,
                    artifact_id=None,
                    error=None,
                )

            if params.action == "wait_for_selector":
                if not params.selector:
                    return BrowserResult(False, "wait_for_selector", page.url, None, None, None, None, console_messages, errors, None, "selector required for wait_for_selector")
                page.wait_for_selector(params.selector, timeout=15000)
                return self._snapshot(page, session_id, console_messages, errors, None, store_artifact)

            return BrowserResult(False, params.action, page.url, None, None, None, None, console_messages, errors, None, f"unknown action: {params.action}")

        except Exception as exc:  # noqa: BLE001
            return BrowserResult(
                False,
                params.action,
                url,
                None,
                None,
                None,
                None,
                console_messages,
                errors + [str(exc)],
                None,
                str(exc),
            )

    def _snapshot(
        self,
        page: Page,
        session_id: str,
        console_messages: list[dict[str, Any]],
        errors: list[str],
        artifact_id: str | None,
        store_artifact,
    ) -> BrowserResult:
        b64 = None
        if store_artifact is not None:
            raw = page.screenshot(full_page=True)
            artifact_id = store_artifact(session_id, int(time.time()), "screenshot", raw)
            b64 = base64.b64encode(raw).decode("ascii")
        return BrowserResult(
            ok=True,
            action="snapshot",
            url=page.url,
            title=page.title(),
            dom=page.content(),
            cookies=self._context_for(session_id).cookies(),
            screenshot_b64=b64,
            console_messages=console_messages,
            errors=errors,
            artifact_id=artifact_id,
            error=None,
        )

    def cookies_for(self, session_id: str) -> list[dict[str, Any]]:
        return self._context_for(session_id).cookies()

    def set_cookies(self, session_id: str, cookies: list[dict[str, Any]]) -> None:
        self._context_for(session_id).add_cookies(cookies)

    def clear_session(self, session_id: str) -> None:
        if session_id in self._contexts:
            try:
                self._contexts[session_id].clear_cookies()
            except Exception:
                pass
        if session_id in self._pages:
            try:
                self._pages[session_id].close()
            except Exception:
                pass
            del self._pages[session_id]
        if session_id in self._contexts:
            try:
                self._contexts[session_id].close()
            except Exception:
                pass
            del self._contexts[session_id]

    def close(self) -> None:
        for page in list(self._pages.values()):
            try:
                page.close()
            except Exception:
                pass
        self._pages.clear()
        for ctx in list(self._contexts.values()):
            try:
                ctx.close()
            except Exception:
                pass
        self._contexts.clear()
        if self._browser is not None:
            try:
                self._browser.close()
            except Exception:
                pass
            self._browser = None
        try:
            self._playwright.stop()
        except Exception:
            pass


# ------------------------------------------------------------------ global pool
_pool: BrowserPool | None = None


def get_pool(headless: bool = True, artifacts_dir: Path | None = None) -> BrowserPool:
    global _pool
    if _pool is None:
        _pool = BrowserPool(headless=headless, artifacts_dir=artifacts_dir)
    return _pool

