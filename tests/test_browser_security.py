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


def test_cockpit_c2_route_controls_and_audit_history_use_safe_dom() -> None:
    hostile_note = '</code><img src=x onerror="window.__auditXss = 1">'
    run_payloads: list[dict] = []
    console_errors: list[str] = []
    page_errors: list[str] = []
    status_payload = {
        "engagement_id": "demo",
        "state": {
            "status": "complete",
            "beachhead": "windows",
            "operator": "linux",
            "pending_gate": None,
            "approved_gates": ["dcsync"],
            "approvals": [
                {"gate": "dcsync", "note": hostile_note, "ts": "2027-01-01T00:00:00Z"}
            ],
            "reveals": [{"name": "seed", "ts": "2027-01-01T00:01:00Z"}],
        },
        "credentials": [],
        "teardown": [],
        "completed_nodes": {},
        "attempted_nodes": [],
        "pending_gate": None,
    }
    with _serve_api() as base_url, _browser() as browser:
        page: Page = browser.new_page()
        page.on(
            "console",
            lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
        )
        page.on("pageerror", lambda exc: page_errors.append(str(exc)))
        page.route(
            "**/campaign/status",
            lambda route: route.fulfill(
                status=200,
                content_type="application/json",
                body=json.dumps(status_payload),
            ),
        )

        def record_run(route) -> None:
            try:
                run_payloads.append(json.loads(route.request.post_data or "{}"))
            except (ValueError, TypeError):
                run_payloads.append({})
            route.fulfill(
                status=200,
                content_type="application/json",
                body=json.dumps({"steps": [], "verified_count": 0, "summary": {}}),
            )

        page.route("**/campaign/run_phase", record_run)
        response = page.goto(f"{base_url}/ui/", wait_until="domcontentloaded")
        assert response is not None and response.status == 200
        page.get_by_text("Connected", exact=True).wait_for(state="visible")

        page.locator('.nav-tab[data-tab="campaign"]').click()
        approvals = page.locator("#approvalHistoryList")
        reveals = page.locator("#revealHistoryList")
        approvals.get_by_text("dcsync", exact=False).first.wait_for(state="visible")
        assert hostile_note in (approvals.text_content() or "")
        assert approvals.locator("img, svg").count() == 0
        assert page.evaluate("window.__auditXss || 0") == 0
        assert "seed" in (reveals.text_content() or "")

        page.locator("#runC2Enabled").check()
        page.locator("#runC2Backend").select_option("mythic")
        page.locator("#runC2Session").fill("callback-42")
        page.locator("#btnDryRun").click()
        page.wait_for_function("() => true")
        for _ in range(50):
            if run_payloads:
                break
            page.wait_for_timeout(100)
        assert run_payloads, "Cockpit did not issue /campaign/run_phase"
        payload = run_payloads[-1]
        assert payload["engagement_id"] == "demo"
        assert payload["dry_run"] is True
        assert payload["c2_enabled"] is True
        assert payload["c2_backend"] == "mythic"
        assert payload["c2_session"] == "callback-42"
        assert "c2_endpoint" not in payload
        assert not console_errors, console_errors
        assert not page_errors, page_errors
        page.close()
