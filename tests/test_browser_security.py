"""Real-browser checks for RedStrike's standalone and C2Stack UI paths."""

from __future__ import annotations

import json
import os
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager

import pytest
import uvicorn

from redstrike.api.server import create_app

playwright_sync_api = pytest.importorskip("playwright.sync_api")
Browser = playwright_sync_api.Browser
Page = playwright_sync_api.Page
sync_playwright = playwright_sync_api.sync_playwright


@contextmanager
def _serve_api() -> Iterator[str]:
    server = uvicorn.Server(
        uvicorn.Config(
            create_app(),
            host="127.0.0.1",
            port=0,
            log_level="error",
            access_log=False,
        )
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 15
    while not server.started and thread.is_alive() and time.monotonic() < deadline:
        time.sleep(0.05)
    if not server.started or not server.servers:
        server.should_exit = True
        thread.join(timeout=3)
        raise RuntimeError("RedStrike test API did not start")
    port = server.servers[0].sockets[0].getsockname()[1]
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=5)


@contextmanager
def _browser() -> Iterator[Browser]:
    with sync_playwright() as playwright:
        options = {"channel": "chrome"} if sys.platform == "win32" and not os.getenv("CI") else {}
        browser = playwright.chromium.launch(headless=True, **options)
        try:
            yield browser
        finally:
            browser.close()


def test_standalone_and_c2stack_views_enforce_csp_and_escape_hostile_sessions() -> None:
    hostile = (
        '</code><img src=x onerror="window.__redstrikeXss = 1">'
        '<svg onload="window.__redstrikeXss = 2">'
    )
    with _serve_api() as base_url, _browser() as browser:
        page: Page = browser.new_page()
        dialogs: list[str] = []
        page.on("dialog", lambda dialog: dialogs.append(dialog.message))
        response = page.goto(f"{base_url}/ui/", wait_until="domcontentloaded")
        assert response is not None and response.status == 200
        csp = response.headers.get("content-security-policy", "")
        script_policy = next(
            (directive for directive in csp.split(";") if directive.strip().startswith("script-src ")),
            "",
        )
        assert script_policy.strip() == "script-src 'self'"
        page.get_by_text("Connected", exact=True).wait_for(state="visible")

        page.evaluate(
            """() => {
              window.__redstrikeXss = 0;
              const probe = document.createElement('button');
              probe.setAttribute('onclick', 'window.__redstrikeXss = 3');
              document.body.appendChild(probe);
              probe.click();
            }"""
        )
        assert page.evaluate("window.__redstrikeXss") == 0

        page.route(
            "**/c2/stack/sessions",
            lambda route: route.fulfill(
                status=200,
                content_type="application/json",
                body=(
                    '{"sessions":[{"session_id":'
                    + json.dumps(hostile)
                    + ',"backend":"havoc","hostname":"host",'
                    '"username":"user","liveness":"alive"}],"backends":{}}'
                ),
            ),
        )
        page.locator('.nav-tab[data-tab="c2"]').click()
        page.locator("#btnRefreshC2").click()
        cell = page.locator("#c2TableBody tr td").first
        assert hostile in (cell.text_content() or "")
        assert page.locator("#c2TableBody img, #c2TableBody svg").count() == 0
        assert page.evaluate("window.__redstrikeXss") == 0
        assert not dialogs
        page.close()


def test_cockpit_loads_bundled_graph_and_renders_nodes_cleanly() -> None:
    console_errors: list[str] = []
    page_errors: list[str] = []
    graph_payloads: list[dict] = []
    with _serve_api() as base_url, _browser() as browser:
        page: Page = browser.new_page()
        page.on(
            "console",
            lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
        )
        page.on("pageerror", lambda exc: page_errors.append(str(exc)))

        def record_graph_response(response) -> None:
            if response.url.endswith("/campaign/graph") and response.request.method == "POST":
                try:
                    requested = json.loads(response.request.post_data or "{}")
                    graph_payloads.append({
                        "status": response.status,
                        "request_graph": requested.get("graph"),
                        "json": response.json(),
                    })
                except (ValueError, TypeError):
                    pass

        page.on("response", record_graph_response)
        response = page.goto(f"{base_url}/ui/", wait_until="domcontentloaded")
        assert response is not None and response.status == 200
        csp = response.headers.get("content-security-policy", "")
        assert "script-src 'self'" in csp

        page.wait_for_function(
            """() => {
              const el = document.querySelector('#graphNameDisplay');
              return Boolean(el && el.textContent.includes('Generic Active Directory'));
            }""",
            timeout=15000,
        )
        page.wait_for_function(
            "() => Number(document.querySelector('#cntTotal')?.textContent || 0) > 0",
            timeout=15000,
        )

        assert graph_payloads, "Cockpit did not call POST /campaign/graph"
        latest = graph_payloads[-1]
        assert latest["status"] == 200
        assert latest["request_graph"] == "redstrike/data/generic-ad-recon.yaml"
        body = latest["json"]
        assert body["graph_name"].startswith("Generic Active Directory")
        assert body["nodes"]
        assert any(node["id"] == "RECON-01-CERTIPY" for node in body["nodes"])
        assert page.locator("#cntTotal").inner_text() == str(len(body["nodes"]))
        assert page.locator("#cy canvas").count() > 0
        assert not console_errors, console_errors
        assert not page_errors, page_errors
        page.close()
