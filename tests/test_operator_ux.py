"""Tests for the narrow PEND-02 cockpit operator-UX slice."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from redstrike.api import server
from redstrike.runtime.activity import ActivityJournal
from redstrike.runtime.hitl import EngagementStore

ROOT = Path(__file__).resolve().parents[1]
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature123456789"


def test_activity_journal_recursively_scrubs_arbitrary_fields(tmp_path: Path) -> None:
    path = tmp_path / "run.jsonl"
    journal = ActivityJournal(path)
    record = journal.emit(
        "step_end",
        node_id="N1",
        title="normal title",
        note=f"Authorization: Bearer {JWT}",
        password="hunter2-secret",
        nested={
            "token": "token-secret",
            "detail": "password=plain-secret",
            "argv": ["nxc", "-p", "nested-argv-secret"],
        },
        argv=["nxc", "-p", "argv-secret"],
    )
    raw = path.read_text(encoding="utf-8")
    text_log = path.with_suffix(".log").read_text(encoding="utf-8")
    for secret in (
        "hunter2-secret",
        "token-secret",
        "plain-secret",
        "nested-argv-secret",
        "argv-secret",
        JWT,
    ):
        assert secret not in raw
        assert secret not in text_log
    parsed = json.loads(raw.strip())
    assert parsed["title"] == "normal title"
    assert parsed["password"] == "***REDACTED***"
    assert parsed["nested"]["token"] == "***REDACTED***"
    assert parsed["note"].startswith("Authorization:")
    assert "REDACTED" in parsed["note"]
    assert JWT not in parsed["note"]
    assert record["password"] == "***REDACTED***"


def test_events_endpoint_streams_scrubbed_journal(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("REDSTRIKE_HOME", str(tmp_path / "home"))
    store = EngagementStore("sse-scrub")
    store.get_or_create()
    journal = ActivityJournal(store.dir / "activity-sse-scrub.jsonl")
    journal.emit(
        "step_end",
        node_id="N1",
        title="safe title",
        note=f"Authorization: Bearer {JWT}",
        password="hunter2-secret",
    )
    client = TestClient(server.create_app())
    with client.stream("GET", "/campaign/events/sse-scrub?follow_seconds=1") as response:
        assert response.status_code == 200
        body = "".join(chunk for chunk in response.iter_text())
    assert "step_end" in body
    assert "safe title" in body
    assert "***REDACTED***" in body
    assert "hunter2-secret" not in body
    assert JWT not in body


def test_campaign_status_exposes_approval_and_reveal_audit_trails(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("REDSTRIKE_HOME", str(tmp_path / "home"))
    store = EngagementStore("ux-audit")
    state = store.get_or_create()
    state.status = "complete"
    state.approve("dcsync", note="approved for cockpit test")
    state.reveals.append({"name": "seed", "ts": "2027-01-01T00:00:00+00:00"})
    store.save(state)
    client = TestClient(server.create_app())
    response = client.post("/campaign/status", json={"engagement_id": "ux-audit"})
    assert response.status_code == 200
    state_payload = response.json()["state"]
    assert state_payload["approvals"][-1]["gate"] == "dcsync"
    assert state_payload["approvals"][-1]["note"] == "approved for cockpit test"
    assert state_payload["reveals"][-1]["name"] == "seed"


def test_cockpit_operator_ux_static_contract() -> None:
    app_js = (ROOT / "redstrike" / "ui" / "dist" / "app.js").read_text(encoding="utf-8")
    index_html = (ROOT / "redstrike" / "ui" / "dist" / "index.html").read_text(encoding="utf-8")
    for element_id in (
        "runC2Enabled",
        "runC2Backend",
        "runC2Session",
        "runC2SessionList",
        "approvalHistoryList",
        "revealHistoryList",
    ):
        assert f'id="{element_id}"' in index_html
    for marker in (
        "body.c2_enabled = true",
        "body.c2_backend",
        "body.c2_session",
        "renderAuditHistory",
        "stState.approvals",
        "stState.reveals",
        "renderC2SessionOptions",
    ):
        assert marker in app_js
    assert "provider" not in app_js.lower()
    assert "steering" not in app_js.lower()
