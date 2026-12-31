"""Regression tests for the Phase 2 standalone completion workstream."""

from __future__ import annotations

import base64
import importlib.util
import json
import logging
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from redstrike.api import server
from redstrike.api.campaign import c2_shell, campaign_credential_reveal
from redstrike.api.jobs import JobStatus, JobStore
from redstrike.api.server import C2ShellRequest, CredentialRevealRequest
from redstrike.builders.entra import EntraBuilder
from redstrike.c2.meridian import MeridianClient
from redstrike.c2.mythic import MythicClient
from redstrike.c2.sliver import SliverClient
from redstrike.cli.campaign import main as campaign_cli_main
from redstrike.core.audit import audit_event
from redstrike.core.models import (
    ADRequest,
    CallKind,
    CallSpec,
    CommandResult,
    OperationResponse,
)
from redstrike.core.runner import CommandRunner
from redstrike.runtime.hitl import EngagementState
from redstrike.runtime.intents import IntentRegistry
from redstrike.runtime.ledger import Credential, CredentialLedger
from redstrike.runtime.session import CampaignSession
from redstrike.runtime.windows_transport import wrap_argv_for_windows

ROOT = Path(__file__).resolve().parents[1]


class _OkService:
    def __init__(self, _policy: object | None = None) -> None:
        pass

    def __getattr__(self, _name: str):
        def _handler(_request: ADRequest) -> OperationResponse:
            return OperationResponse(success=True)

        return _handler


def _load_agent_module():
    path = ROOT / "examples" / "agent" / "redstrike_agent.py"
    spec = importlib.util.spec_from_file_location("redstrike_agent_under_test", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ---------------------------------------------------------------------------
# PEND-03 audit logging
# ---------------------------------------------------------------------------

def test_audit_event_writes_sanitized_jsonl_without_secrets(tmp_path, monkeypatch, caplog) -> None:
    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("REDSTRIKE_AUDIT_LOG", str(audit_path))
    caplog.set_level(logging.INFO, logger="redstrike.audit")
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature123456789"

    record = audit_event(
        "auth_denied",
        api_key="sk-super-secret",
        password="hunter2",
        token="tok-secret",
        nt_hash="a" * 32,
        argv=["nxc", "smb", "dc01", "-p", "plain-secret"],
        detail=f"Authorization: Bearer {jwt}",
    )

    lines = audit_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    written = json.loads(lines[0])
    assert written["event"] == "auth_denied"
    assert written["api_key"] == "***REDACTED***"
    assert written["password"] == "***REDACTED***"
    assert written["token"] == "***REDACTED***"
    assert written["nt_hash"] == "***REDACTED***"
    assert written["argv"][4] == "***REDACTED***"
    raw = audit_path.read_text(encoding="utf-8")
    for secret in ("sk-super-secret", "hunter2", "tok-secret", "a" * 32, "plain-secret", jwt):
        assert secret not in raw
    assert record["event"] == "auth_denied"
    assert any("auth_denied" in rec.getMessage() for rec in caplog.records)


def test_audit_events_wired_for_api_and_actions(tmp_path, monkeypatch) -> None:
    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("REDSTRIKE_AUDIT_LOG", str(audit_path))
    monkeypatch.setattr(server, "ActiveDirectoryAssessmentService", _OkService)

    client = TestClient(server.create_app(api_key="secret"))
    assert client.get("/campaign/graphs").status_code == 401
    assert client.post(
        "/c2/shell",
        json={"session_id": "s", "command": "whoami"},
        headers={"X-API-Key": "secret"},
    ).status_code == 403

    state = EngagementState(engagement_id="audit-eng")
    state.approve("dcsync", note="operator approved")

    monkeypatch.setenv("REDSTRIKE_HOME", str(tmp_path / "home"))
    ledger = CredentialLedger("audit-eng")
    ledger.put(Credential(name="seed", username="analyst", password="hunter2"))
    campaign_credential_reveal(
        CredentialRevealRequest(engagement_id="audit-eng", name="seed")
    )

    class _FakeC2:
        def shell(self, session_id: str, command: str, timeout_seconds: int = 60):
            return CommandResult(
                command=["c2:fake", "shell", session_id, command],
                return_code=0,
                stdout="ok",
                stderr="",
                duration_seconds=0.0,
            )

    c2_shell(
        C2ShellRequest(
            backend="sliver",
            session_id="s1",
            command="whoami --password hunter2",
            target="192.0.2.7",
        ),
        client=_FakeC2(),
    )

    events = [json.loads(line)["event"] for line in audit_path.read_text(encoding="utf-8").splitlines()]
    assert "auth_denied" in events
    assert "scope_denied" in events
    assert "hitl_approved" in events
    assert "credential_revealed" in events
    assert "c2_dispatched" in events
    raw = audit_path.read_text(encoding="utf-8")
    assert "hunter2" not in raw
    assert "secret" not in raw.replace('"***REDACTED***"', "")


def test_audit_hitl_blocked_and_rate_limited(tmp_path, monkeypatch) -> None:
    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("REDSTRIKE_AUDIT_LOG", str(audit_path))
    monkeypatch.setattr(server, "ActiveDirectoryAssessmentService", _OkService)

    class _OneRequestLimiter(server.RateLimiter):
        def __init__(self, max_requests: int, window_seconds: float) -> None:
            super().__init__(1, 60.0)

    monkeypatch.setattr(server, "RateLimiter", _OneRequestLimiter)
    client = TestClient(server.create_app(api_key="key"))
    headers = {"X-API-Key": "key"}
    assert client.get("/campaign/graphs", headers=headers).status_code == 200
    assert client.get("/campaign/graphs", headers=headers).status_code == 429

    from redstrike.runtime.beachhead import Beachhead, OperatorMode
    from redstrike.runtime.orchestrator import CampaignOrchestrator

    automation = tmp_path / "auto"
    script = automation / "s/a.sh"
    script.parent.mkdir(parents=True)
    script.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    graph = tmp_path / "g.yaml"
    graph.write_text(
        "version: 1\nname: gated\nnodes:\n"
        "  - id: A\n    phase: 1\n    title: gated\n    path: linux\n"
        "    beachheads: [linux]\n    script: s/a.sh\n    hitl_gate: dcsync\n",
        encoding="utf-8",
    )
    orch = CampaignOrchestrator(
        engagement_id="blocked-eng",
        beachhead=Beachhead.LINUX,
        operator=OperatorMode.LINUX,
        automation_root=automation,
        graph_path=graph,
        ledger_root=tmp_path / "ledgers",
        node_ids="A",
    )
    orch.run("1", dry_run=True, stop_on_hitl=False)

    events = [json.loads(line)["event"] for line in audit_path.read_text(encoding="utf-8").splitlines()]
    assert "rate_limited" in events
    assert "hitl_blocked" in events


# ---------------------------------------------------------------------------
# DES-02 read-only session / CLI inspection
# ---------------------------------------------------------------------------

def test_read_only_status_teardown_approve_do_not_mutate_disk(tmp_path, monkeypatch, capsys) -> None:
    ledger_root = tmp_path / "ledgers"
    monkeypatch.setenv("REDSTRIKE_HOME", str(tmp_path / "home"))

    rc_status = campaign_cli_main(
        [
            "status",
            "--engage",
            "missing-status",
            "--ledger-root",
            str(ledger_root),
            "--json",
        ]
    )
    assert rc_status == 0
    assert not (ledger_root / "missing-status").exists()
    capsys.readouterr()

    rc_td = campaign_cli_main(
        [
            "teardown",
            "--engage",
            "missing-td",
            "--ledger-root",
            str(ledger_root),
            "--json",
        ]
    )
    assert rc_td == 0
    assert not (ledger_root / "missing-td").exists()
    capsys.readouterr()

    rc_approve = campaign_cli_main(
        [
            "approve",
            "--engage",
            "missing-approve",
            "--gate",
            "dcsync",
            "--ledger-root",
            str(ledger_root),
            "--json",
        ]
    )
    assert rc_approve == 2
    assert not (ledger_root / "missing-approve").exists()
    assert "does not exist" in capsys.readouterr().err

    # Existing engagement: read-only status with different CLI defaults must
    # not overwrite stored beachhead/operator on disk.
    session = CampaignSession(
        "existing-eng",
        beachhead="windows",
        operator="windows",
        ledger_root=ledger_root,
    )
    session.start()
    state_path = ledger_root / "existing-eng" / "state.json"
    before = state_path.read_bytes()
    rc_existing = campaign_cli_main(
        [
            "status",
            "--engage",
            "existing-eng",
            "--beachhead",
            "linux",
            "--operator",
            "linux",
            "--ledger-root",
            str(ledger_root),
            "--json",
        ]
    )
    assert rc_existing == 0
    capsys.readouterr()
    assert state_path.read_bytes() == before
    stored = json.loads(before)
    assert stored["beachhead"] == "windows"
    assert stored["operator"] == "windows"

    # Direct session API stays read-only until start()/run_phase().
    missing = CampaignSession("direct-missing", ledger_root=ledger_root)
    status = missing.status()
    assert status["engagement_id"] == "direct-missing"
    assert not (ledger_root / "direct-missing").exists()
    with pytest.raises(FileNotFoundError):
        missing.approve("dcsync")


# ---------------------------------------------------------------------------
# DES-05 Windows SSH EncodedCommand + fail fast
# ---------------------------------------------------------------------------

def test_windows_transport_encoded_command_and_missing_host(monkeypatch) -> None:
    monkeypatch.setattr("shutil.which", lambda name: "ssh")
    monkeypatch.setenv("REDSTRIKE_WINDOWS_HOST", "10.0.0.5")
    monkeypatch.setenv("REDSTRIKE_WINDOWS_USER", "operator")
    argv = wrap_argv_for_windows(["tool.exe", 'quote"inside', "%TEMP%"])
    assert "-EncodedCommand" in argv[-1]
    encoded = argv[-1].rsplit(" ", 1)[-1]
    script = base64.b64decode(encoded).decode("utf-16-le")
    assert "tool.exe" in script
    assert '\'quote"inside\'' in script
    assert "'%TEMP%'" in script

    monkeypatch.delenv("REDSTRIKE_WINDOWS_HOST", raising=False)
    with pytest.raises(ValueError, match="REDSTRIKE_WINDOWS_HOST"):
        wrap_argv_for_windows(["tool.exe"])


# ---------------------------------------------------------------------------
# DES-06 C2 direct client last_error
# ---------------------------------------------------------------------------

def test_direct_c2_clients_record_last_error(monkeypatch) -> None:
    sliver = SliverClient(sliver_binary="/nonexistent/sliver-client")
    assert sliver.last_error is None
    assert sliver.list_sessions() == []
    assert sliver.last_error and "not found" in sliver.last_error

    meridian = MeridianClient(command=["/nonexistent/meridian-cli"])
    assert meridian.last_error is None
    assert meridian.list_sessions() == []
    assert meridian.last_error and "not found" in meridian.last_error

    mythic = MythicClient(endpoint="http://127.0.0.1:7443", api_key="token")
    from urllib.error import URLError

    monkeypatch.setattr(
        "redstrike.c2.mythic.urlopen",
        lambda *a, **k: (_ for _ in ()).throw(URLError("connection refused")),
    )
    result = mythic._post("/api/v1.4/create_task_webhook", b"{}", headers={})
    assert result and result["status"] == "error"
    assert mythic.last_error and "connection refused" in mythic.last_error

    mythic2 = MythicClient(endpoint="http://127.0.0.1:7443", api_key="token")
    monkeypatch.setattr(
        "subprocess.run",
        lambda *a, **k: (_ for _ in ()).throw(FileNotFoundError("docker")),
    )
    assert mythic2._psql("SELECT 1;") == []
    assert mythic2.last_error and "psql failed" in mythic2.last_error


# ---------------------------------------------------------------------------
# CODE-02 container python_module probe
# ---------------------------------------------------------------------------

def test_container_python_module_probe_reports_version(monkeypatch) -> None:
    from redstrike.core import manifest as manifest_mod
    from redstrike.core.manifest import TOOL_MANIFEST, probe_tool_version

    captured: list[list[str]] = []

    class _Done:
        def __init__(self, rc: int, out: str, err: str = "") -> None:
            self.returncode = rc
            self.stdout = out
            self.stderr = err

    def fake_run(cmd, **kwargs):
        captured.append(list(cmd))
        if "importlib.metadata" in " ".join(cmd):
            return _Done(0, "2.5.5\n")
        return _Done(0, "/usr/local/bin/bloodyAD\n")

    monkeypatch.setattr(manifest_mod.subprocess, "run", fake_run)
    spec = next(s for s in TOOL_MANIFEST if s.name == "bloodyAD")
    status = probe_tool_version(spec, exec_prefix=("docker", "exec", "-i", "c2stack-kali"))
    assert status.found is True
    assert status.version == "2.5.5"
    assert status.is_compatible is True
    assert any(
        "importlib.metadata" in " ".join(cmd) and "bloodyad" in " ".join(cmd)
        for cmd in captured
    )


# ---------------------------------------------------------------------------
# CODE-03 JobStore thread-safety + engagement id dedupe
# ---------------------------------------------------------------------------

def test_job_store_locking_and_engagement_dedupe() -> None:
    store = JobStore()
    req_a = ADRequest(
        target="192.168.1.7",
        domain="ignite.local",
        username="raaz",
        engagement_id="eng-a",
    )
    req_b = req_a.model_copy(update={"engagement_id": "eng-b"})
    started = threading.Event()
    release = threading.Event()

    def worker(_request: ADRequest) -> OperationResponse:
        return OperationResponse(success=True)

    job_a = store.create("domain_users", req_a, worker)
    job_b = store.create("domain_users", req_b, worker)
    assert job_a.id != job_b.id
    duplicate_a = store.create("domain_users", req_a, worker)
    assert duplicate_a.id == job_a.id

    def blocking_worker(_request: ADRequest) -> OperationResponse:
        started.set()
        release.wait(2)
        return OperationResponse(success=True)

    req_c = req_a.model_copy(update={"engagement_id": "eng-c"})
    blocking = store.create("domain_users", req_c, blocking_worker)
    assert started.wait(2)
    snapshot = store.get(blocking.id)
    assert snapshot is not None
    assert snapshot.status == JobStatus.RUNNING
    snapshot.status = JobStatus.FAILED
    current = store.get(blocking.id)
    assert current is not None and current.status == JobStatus.RUNNING
    release.set()
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        final = store.get(blocking.id)
        if final is not None and final.status == JobStatus.COMPLETED:
            break
        time.sleep(0.01)
    assert store.get(blocking.id).status == JobStatus.COMPLETED


# ---------------------------------------------------------------------------
# CODE-05 HTTP scheme enforcement
# ---------------------------------------------------------------------------

def test_runner_http_rejects_non_http_schemes() -> None:
    runner = CommandRunner()
    for url in ("file:///etc/passwd", "ftp://example.com/x", "javascript:alert(1)"):
        spec = CallSpec(kind=CallKind.HTTP, url=url, method="GET")
        result = runner.run(spec)
        assert result.return_code == 2
        assert "only http/https" in result.stderr
        assert "unsupported HTTP URL scheme" in result.stderr


# ---------------------------------------------------------------------------
# CODE-07 service-principal credential alias auto-wiring
# ---------------------------------------------------------------------------

def test_entra_service_principal_credential_aliases(tmp_path) -> None:
    argv = EntraBuilder().az_login_service_principal(
        username="app-id-123",
        password="s3cret",
        tenant="contoso.onmicrosoft.com",
    )
    assert argv == [
        "az",
        "login",
        "--service-principal",
        "--username",
        "app-id-123",
        "--password",
        "s3cret",
        "--tenant",
        "contoso.onmicrosoft.com",
        "--allow-no-subscriptions",
    ]

    ledger = CredentialLedger("sp-eng", root=tmp_path)
    ledger.put(
        Credential(
            name="sp",
            username="app-id-123",
            password="s3cret",
            domain="contoso.onmicrosoft.com",
        )
    )
    spec = IntentRegistry().build_spec(
        "entra.az_login",
        {"tenant": "contoso.onmicrosoft.com"},
        ledger=ledger,
        cred_name="sp",
    )
    assert spec.argv == argv


# ---------------------------------------------------------------------------
# BUG-12 reference agent dry-run/auth/phase logic
# ---------------------------------------------------------------------------

class _FakeResponse:
    def __init__(self, payload: dict) -> None:
        self.payload = payload

    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict:
        return self.payload


def test_agent_dry_run_previews_each_actionable_once_with_api_key(monkeypatch) -> None:
    agent_mod = _load_agent_module()
    calls: list[tuple[str, dict, dict]] = []

    def fake_post(url, json=None, headers=None, timeout=None):
        calls.append((url, dict(json or {}), dict(headers or {})))
        if url.endswith("/campaign/recommend"):
            return _FakeResponse(
                {
                    "recommendations": [
                        {"node_id": "N1", "phase": 1.5, "actionable": True},
                        {"node_id": "N2", "phase": 3, "actionable": True},
                        {"node_id": "N3", "phase": 4, "actionable": False},
                    ]
                }
            )
        return _FakeResponse(
            {"steps": [{"node_id": json["nodes"], "verified": False, "dry_run": True}]}
        )

    monkeypatch.setattr(agent_mod.requests, "post", fake_post)
    rc = agent_mod.run(
        "http://api", agent_mod.OfflineStub(), "eng", execute=False, api_key="secret-key"
    )
    assert rc == 0
    assert len(calls) == 3  # one recommend + one preview per actionable node
    assert calls[0][0].endswith("/campaign/recommend")
    assert calls[0][2]["X-API-Key"] == "secret-key"
    previews = calls[1:]
    assert [payload["nodes"] for _, payload, _ in previews] == ["N1", "N2"]
    assert [payload["phase"] for _, payload, _ in previews] == ["1.5", "3"]
    assert all(payload["dry_run"] is True for _, payload, _ in previews)


def test_agent_live_uses_picked_node_phase_and_env_key(monkeypatch) -> None:
    agent_mod = _load_agent_module()
    monkeypatch.setenv("REDSTRIKE_API_KEY", "env-key")
    calls: list[tuple[str, dict, dict]] = []
    recommend_calls = {"n": 0}

    class _PickSecond:
        def next_action(self, _state: dict, recommendations: list[dict]) -> dict:
            return {"node_id": "N2"}

    def fake_post(url, json=None, headers=None, timeout=None):
        calls.append((url, dict(json or {}), dict(headers or {})))
        if url.endswith("/campaign/recommend"):
            recommend_calls["n"] += 1
            if recommend_calls["n"] == 1:
                return _FakeResponse(
                    {
                        "recommendations": [
                            {"node_id": "N1", "phase": 1, "actionable": True},
                            {"node_id": "N2", "phase": 2.5, "actionable": True},
                        ]
                    }
                )
            return _FakeResponse({"recommendations": []})
        return _FakeResponse(
            {"steps": [{"node_id": json["nodes"], "verified": True, "return_code": 0}]}
        )

    monkeypatch.setattr(agent_mod.requests, "post", fake_post)
    rc = agent_mod.run(
        "http://api", _PickSecond(), "eng", execute=True, api_key=None
    )
    assert rc == 0
    assert calls[0][2]["X-API-Key"] == "env-key"
    run_calls = [payload for url, payload, _ in calls if url.endswith("/campaign/run_phase")]
    assert len(run_calls) == 2
    assert all(payload["phase"] == "2.5" for payload in run_calls)
    assert [payload["dry_run"] for payload in run_calls] == [True, False]


# ---------------------------------------------------------------------------
# Cockpit static contract checks
# ---------------------------------------------------------------------------

def test_cockpit_ui_contract_regressions() -> None:
    app_js = (ROOT / "redstrike" / "ui" / "dist" / "app.js").read_text(encoding="utf-8")
    assert "new EventSource" not in app_js
    assert "AbortController" in app_js
    assert "X-API-Key" in app_js
    assert "res.verified_count" in app_js
    assert "st.teardown" in app_js
    assert "node.check_command" not in app_js
    assert "node.teardown.action" not in app_js
    assert "action.name" in app_js
    assert "rec.verify_status" in app_js
