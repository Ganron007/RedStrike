"""Regression tests for the Phase 1 standalone stabilization workstream."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

import redstrike
from redstrike.ad.service import ActiveDirectoryAssessmentService
from redstrike.api import server
from redstrike.api.campaign import campaign_recommend
from redstrike.cli import console as console_cli
from redstrike.cli import ui as ui_cli
from redstrike.cli.campaign import build_parser as campaign_parser_build
from redstrike.cli.campaign import main as campaign_cli_main
from redstrike.cli.main import main as redstrike_main
from redstrike.core.models import (
    ADRequest,
    C2Backend,
    CommandResult,
    OperationResponse,
)
from redstrike.core.policy import ScopePolicy
from redstrike.core.runner import CommandRunner, redact_argv
from redstrike.runtime.beachhead import Beachhead, OperatorMode
from redstrike.runtime.hitl import EngagementStore
from redstrike.runtime.intents import DEFAULT_REGISTRY
from redstrike.runtime.ledger import CredentialLedger
from redstrike.runtime.orchestrator import CampaignOrchestrator
from redstrike.runtime.teardown import TeardownQueue, load_queue, save_queue

ROOT = Path(__file__).resolve().parents[1]


class _OkService:
    def __init__(self, _policy: object | None = None) -> None:
        pass

    def __getattr__(self, _name: str):
        def _handler(_request: ADRequest) -> OperationResponse:
            return OperationResponse(success=True)

        return _handler


def _job_payload() -> dict:
    return {
        "action": "domain_users",
        "request": {
            "target": "192.168.1.7",
            "domain": "ignite.local",
            "username": "raaz",
        },
    }


def test_get_job_requires_auth_and_returns_with_key(monkeypatch) -> None:
    monkeypatch.setattr(server, "ActiveDirectoryAssessmentService", _OkService)
    monkeypatch.delenv("REDSTRIKE_API_KEY", raising=False)
    client = TestClient(server.create_app(api_key="secret"))

    assert client.post("/jobs", json=_job_payload()).status_code == 401
    created = client.post(
        "/jobs", json=_job_payload(), headers={"X-API-Key": "secret"}
    )
    assert created.status_code == 200
    job_id = created.json()["id"]

    assert client.get(f"/jobs/{job_id}").status_code == 401
    fetched = client.get(f"/jobs/{job_id}", headers={"X-API-Key": "secret"})
    assert fetched.status_code == 200
    assert fetched.json()["id"] == job_id


def test_create_app_uses_redstrike_api_key_env(monkeypatch) -> None:
    monkeypatch.setattr(server, "ActiveDirectoryAssessmentService", _OkService)
    monkeypatch.setenv("REDSTRIKE_API_KEY", "env-secret")
    client = TestClient(server.create_app())
    payload = {"target": "192.168.1.7", "domain": "ignite.local", "username": "raaz"}

    assert client.post("/ad/users", json=payload).status_code == 401
    ok = client.post("/ad/users", json=payload, headers={"X-API-Key": "env-secret"})
    assert ok.status_code == 200


def test_server_main_env_host_port_and_effective_key(monkeypatch, tmp_path) -> None:
    import uvicorn

    monkeypatch.setattr(server, "ActiveDirectoryAssessmentService", _OkService)
    monkeypatch.setenv("REDSTRIKE_HOST", "0.0.0.0")
    monkeypatch.setenv("REDSTRIKE_PORT", "9911")
    monkeypatch.setenv("REDSTRIKE_API_KEY", "env-secret")
    monkeypatch.setenv("REDSTRIKE_HOME", str(tmp_path / "home"))
    captured: dict[str, object] = {}

    def fake_run(app, **kwargs):
        captured["app"] = app
        captured.update(kwargs)

    monkeypatch.setattr(uvicorn, "run", fake_run)
    server.main([])

    assert captured["host"] == "0.0.0.0"
    assert captured["port"] == 9911
    client = TestClient(captured["app"])
    assert client.get("/campaign/graphs").status_code == 401
    ok = client.get("/campaign/graphs", headers={"X-API-Key": "env-secret"})
    assert ok.status_code == 200


def test_remote_rate_limit_applies_to_campaign_routes(monkeypatch) -> None:
    monkeypatch.setattr(server, "ActiveDirectoryAssessmentService", _OkService)
    monkeypatch.delenv("REDSTRIKE_API_KEY", raising=False)

    class _TinyLimiter(server.RateLimiter):
        def __init__(self, max_requests: int, window_seconds: float) -> None:
            super().__init__(2, 60.0)

    monkeypatch.setattr(server, "RateLimiter", _TinyLimiter)
    client = TestClient(server.create_app(api_key="secret"))
    headers = {"X-API-Key": "secret"}

    assert client.get("/campaign/graphs").status_code == 401
    assert client.get("/campaign/graphs", headers=headers).status_code == 200
    assert client.get("/campaign/graphs", headers=headers).status_code == 200
    assert client.get("/campaign/graphs", headers=headers).status_code == 429


def test_ui_parser_handles_ipv6_and_rejects_non_loopback_without_key(
    monkeypatch, capsys
) -> None:
    assert ui_cli._parse_api_bind("http://[::1]:8890") == ("::1", 8890)
    assert ui_cli._parse_api_bind("https://[2001:db8::1]:9443") == (
        "2001:db8::1",
        9443,
    )
    monkeypatch.delenv("REDSTRIKE_API_KEY", raising=False)
    with pytest.raises(SystemExit) as exc:
        ui_cli.main(["--api", "http://192.0.2.10:8890", "--no-browser"])
    assert exc.value.code == 2
    assert "Non-loopback" in capsys.readouterr().err


def test_ui_resolves_env_key_rate_limit_db_and_ipv6_loop(monkeypatch, tmp_path) -> None:
    import urllib.request

    monkeypatch.setenv("REDSTRIKE_API_KEY", "ui-secret")
    monkeypatch.setenv("REDSTRIKE_HOME", str(tmp_path))
    monkeypatch.delenv("REDSTRIKE_RATE_LIMIT_DB", raising=False)
    assert ui_cli._default_rate_limit_db() == str(tmp_path / "rate-limit.db")
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: object())
    monkeypatch.setattr(
        ui_cli.time,
        "sleep",
        lambda *_a: (_ for _ in ()).throw(KeyboardInterrupt()),
    )
    opened: list[str] = []
    monkeypatch.setattr(ui_cli.webbrowser, "open", lambda url: opened.append(url))

    assert ui_cli.main(["--api", "http://[::1]:8890", "--no-browser"]) == 0
    assert opened == []


def test_invalidated_node_tombstones_survive_save(tmp_path) -> None:
    store = EngagementStore("tomb", root=tmp_path)
    state = store.get_or_create()
    state.completed_nodes["A"] = {"verified_at": "t", "phase": "1", "intent": ""}
    state.attempted_nodes["A"] = {"at": "t", "verified": True, "phase": "1"}
    state.completed_nodes["B"] = {"verified_at": "t", "phase": "1", "intent": ""}
    store.save(state)

    loaded = store.load()
    assert loaded is not None
    loaded.completed_nodes.pop("A", None)
    loaded.attempted_nodes.pop("A", None)
    loaded._invalidated_nodes.add("A")
    store.save(loaded)

    reloaded = store.load()
    assert reloaded is not None
    assert "A" not in reloaded.completed_nodes
    assert "A" not in reloaded.attempted_nodes
    assert "B" in reloaded.completed_nodes
    assert loaded._invalidated_nodes == set()


class _MarkerRunner:
    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    def run(self, argv, **kwargs) -> CommandResult:
        self.calls.append(list(argv))
        marker = "A_OK" if "a.sh" in " ".join(argv) else "B_OK"
        return CommandResult(
            command=list(argv),
            return_code=0,
            stdout=f"{marker}\n",
            stderr="",
            duration_seconds=0.0,
        )


def _write_two_node_fixture(tmp_path: Path) -> tuple[Path, Path]:
    automation = tmp_path / "auto"
    for rel in ("s/a.sh", "s/b.sh"):
        path = automation / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    graph = tmp_path / "rerun.yaml"
    graph.write_text(
        "version: 1\nname: rerun-graph\nnodes:\n"
        "  - id: A\n    phase: 1\n    title: a\n    path: linux\n"
        "    beachheads: [linux]\n    script: s/a.sh\n"
        "  - id: B\n    phase: 1\n    title: b\n    path: linux\n"
        "    beachheads: [linux]\n    script: s/b.sh\n",
        encoding="utf-8",
    )
    return graph, automation


def test_rerun_does_not_resurrect_skipped_nodes_across_saves(tmp_path) -> None:
    graph, automation = _write_two_node_fixture(tmp_path)
    ledger_root = tmp_path / "ledgers"
    orch1 = CampaignOrchestrator(
        engagement_id="rerun-eng",
        beachhead=Beachhead.LINUX,
        operator=OperatorMode.LINUX,
        automation_root=automation,
        graph_path=graph,
        ledger_root=ledger_root,
        runner=_MarkerRunner(),
        node_ids="A,B",
    )
    first = orch1.run("1", dry_run=False, stop_on_hitl=False)
    assert all(step.verified for step in first)

    runner2 = _MarkerRunner()
    orch2 = CampaignOrchestrator(
        engagement_id="rerun-eng",
        beachhead=Beachhead.LINUX,
        operator=OperatorMode.LINUX,
        automation_root=automation,
        graph_path=graph,
        ledger_root=ledger_root,
        runner=runner2,
        node_ids="A,B",
    )
    second = orch2.run("1", dry_run=False, stop_on_hitl=False, resume=True, rerun=True)
    assert [step.plan.node_id for step in second] == ["A", "B"]
    assert all(step.verified for step in second)
    assert len(runner2.calls) == 2
    state = EngagementStore("rerun-eng", root=ledger_root).load()
    assert state is not None
    assert {"A", "B"} <= set(state.completed_nodes)


def test_replay_constructor_does_not_create_engagement_files(tmp_path) -> None:
    graph, automation = _write_two_node_fixture(tmp_path)
    ledger_root = tmp_path / "ledgers"
    CampaignOrchestrator(
        engagement_id="missing-replay",
        beachhead=Beachhead.LINUX,
        operator=OperatorMode.LINUX,
        automation_root=automation,
        graph_path=graph,
        ledger_root=ledger_root,
        replay_mode=True,
        node_ids="A",
    )
    engagement_dir = ledger_root / "missing-replay"
    assert not (engagement_dir / "state.json").exists()
    assert not (engagement_dir / "creds.json").exists()
    assert not (engagement_dir / "teardown.json").exists()


def test_replay_mode_writes_no_state_credentials_or_teardown(tmp_path, monkeypatch) -> None:
    import redstrike.runtime.orchestrator as orchestrator_module

    automation = tmp_path / "auto"
    script = automation / "s/a.sh"
    script.parent.mkdir(parents=True, exist_ok=True)
    script.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    graph = tmp_path / "replay.yaml"
    graph.write_text(
        "version: 1\nname: replay-graph\nnodes:\n"
        "  - id: A\n    phase: 1\n    title: a\n    path: linux\n"
        "    beachheads: [linux]\n    script: s/a.sh\n"
        "    produces_cred: replay_cred\n"
        "    teardown:\n      description: cleanup\n"
        "      command: [echo, cleanup]\n",
        encoding="utf-8",
    )
    ledger_root = tmp_path / "ledgers"

    class _ReplayRunner:
        def run(self, argv, **kwargs) -> CommandResult:
            return CommandResult(
                command=list(argv),
                return_code=0,
                stdout="A_OK\n",
                stderr="",
                duration_seconds=0.0,
            )

    orch = CampaignOrchestrator(
        engagement_id="replay-eng",
        beachhead=Beachhead.LINUX,
        operator=OperatorMode.LINUX,
        automation_root=automation,
        graph_path=graph,
        ledger_root=ledger_root,
        runner=_ReplayRunner(),
        node_ids="A",
    )
    recorded = orch.run("1", dry_run=False, stop_on_hitl=False, record_replay=True)
    assert recorded[0].verified is True
    state_path = orch.store.dir / "state.json"
    creds_path = orch.store.dir / "creds.json"
    teardown_path = orch.store.dir / "teardown.json"
    assert state_path.is_file() and creds_path.is_file() and teardown_path.is_file()
    snapshot = {
        "state": state_path.read_bytes(),
        "creds": creds_path.read_bytes(),
        "teardown": teardown_path.read_bytes(),
    }

    class _NoRunRunner:
        def run(self, argv, **kwargs):
            raise AssertionError("replay must not execute commands")

    orch2 = CampaignOrchestrator(
        engagement_id="replay-eng",
        beachhead=Beachhead.LINUX,
        operator=OperatorMode.LINUX,
        automation_root=automation,
        graph_path=graph,
        ledger_root=ledger_root,
        runner=_NoRunRunner(),
        node_ids="A",
    )
    writes = {"state": 0, "ledger": 0, "teardown": 0}
    original_save = EngagementStore.save

    def spy_state_save(self, state):
        writes["state"] += 1
        return original_save(self, state)

    original_ledger_save = CredentialLedger.save

    def spy_ledger_save(self):
        writes["ledger"] += 1
        return original_ledger_save(self)

    def spy_teardown_save(*args, **kwargs):
        writes["teardown"] += 1

    monkeypatch.setattr(EngagementStore, "save", spy_state_save)
    monkeypatch.setattr(CredentialLedger, "save", spy_ledger_save)
    monkeypatch.setattr(
        orchestrator_module, "save_teardown_queue", spy_teardown_save
    )

    replayed = orch2.run("1", dry_run=False, stop_on_hitl=False, replay_mode=True)
    assert replayed[0].verified is True
    assert writes == {"state": 0, "ledger": 0, "teardown": 0}
    assert state_path.read_bytes() == snapshot["state"]
    assert creds_path.read_bytes() == snapshot["creds"]
    assert teardown_path.read_bytes() == snapshot["teardown"]


class _TaskClient:
    backend = C2Backend.MERIDIAN

    def __init__(self, with_task: bool) -> None:
        self.task_call: dict | None = None
        self.shell_calls: list[str] = []
        if with_task:
            self.task = self._task  # type: ignore[method-assign]

    def _task(self, *, session_id: str, body: dict, timeout_seconds: int) -> CommandResult:
        self.task_call = {
            "session_id": session_id,
            "body": body,
            "timeout_seconds": timeout_seconds,
        }
        return CommandResult(
            command=["c2:meridian", "task"],
            return_code=0,
            stdout="task-ok",
            stderr="",
            duration_seconds=0.0,
        )

    def shell(self, session_id: str, command: str, timeout_seconds: int = 60) -> CommandResult:
        self.shell_calls.append(command)
        return CommandResult(
            command=["c2:meridian", "shell", session_id, command],
            return_code=0,
            stdout="shell-ok",
            stderr="",
            duration_seconds=0.0,
        )


def test_meridian_task_dispatches_body_via_task_or_serialized_shell() -> None:
    spec = DEFAULT_REGISTRY.build_spec(
        "c2.meridian.task",
        {
            "session_id": "sess-1",
            "module": "shell",
            "action": "exec",
            "params": {"command": "whoami"},
        },
    )
    with_task = _TaskClient(with_task=True)
    runner = CommandRunner(c2_client=with_task)
    result = runner.run(spec)
    assert result.success
    assert with_task.task_call == {
        "session_id": "sess-1",
        "body": {"module": "shell", "action": "exec", "params": {"command": "whoami"}},
        "timeout_seconds": runner.timeout_seconds,
    }
    assert with_task.shell_calls == []

    shell_only = _TaskClient(with_task=False)
    result2 = CommandRunner(c2_client=shell_only).run(spec)
    assert result2.success
    assert shell_only.shell_calls == ["whoami"]

    module_only_spec = DEFAULT_REGISTRY.build_spec(
        "c2.meridian.task",
        {
            "session_id": "sess-2",
            "module": "download",
            "action": "get",
            "params": {"id": 7},
        },
    )
    shell_only_2 = _TaskClient(with_task=False)
    CommandRunner(c2_client=shell_only_2).run(module_only_spec)
    assert shell_only_2.shell_calls == ['download/get {"id": 7}']


def test_redact_argv_equals_secret_and_inline_at_dot() -> None:
    out = redact_argv(
        [
            "tool",
            "--password=p@ss.word",
            "--url=https://example.com/v1/users",
            "--access-token=tok123",
        ]
    )
    assert out[1] == "--password=***REDACTED***"
    assert out[2] == "--url=https://example.com/v1/users"
    assert out[3] == "--access-token=***REDACTED***"

    inline = redact_argv(["Rubeus.exe", "asktgt", "/password:p@ss.word", "/rc4:deadbeef"])
    assert inline[2] == "/password:***REDACTED***"
    assert inline[3] == "/rc4:***REDACTED***"


KERBEROAST_SECRET = (
    "$krb5tgs$23$*svc_sql$CORP.LOCAL$MSSQLSvc/sql01.corp.local:1433*$"
    "1a2b3c4d5e6f7081920a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6"
    "0718293a4b5c6d7e8f90a1b2c3d4e5f607182930a"
)
ASREP_SECRET = (
    "$krb5asrep$23$user@CORP.LOCAL:"
    "1a2b3c4d5e6f7081920a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6"
    "0718293a4b5c6d7e8f90a1b2c3d4e5f607182930a"
)


class _CaptureRunner:
    def __init__(self, stdout: str = "", stderr: str = "") -> None:
        self.argv: list[str] | None = None
        self.stdout = stdout
        self.stderr = stderr

    def run(self, argv: list[str]) -> CommandResult:
        self.argv = list(argv)
        return CommandResult(
            command=list(argv),
            return_code=0,
            stdout=self.stdout,
            stderr=self.stderr,
            duration_seconds=0.0,
        )


def test_ad_service_scrubs_evidence_and_sanitizes_ipv6_filenames() -> None:
    runner = _CaptureRunner(stdout=f"{KERBEROAST_SECRET}\n", stderr=ASREP_SECRET)
    service = ActiveDirectoryAssessmentService(ScopePolicy(), runner=runner)  # type: ignore[arg-type]
    response = service.domain_users(
        ADRequest(target="dc01.corp.local", domain="corp.local", username="u")
    )
    assert response.evidence is not None
    assert KERBEROAST_SECRET not in response.evidence.raw_output
    assert "[REDACTED:kerberoast]" in response.evidence.raw_output
    assert ASREP_SECRET not in response.evidence.parsed["stderr"]
    assert "[REDACTED:asrep]" in response.evidence.parsed["stderr"]

    asrep_runner = _CaptureRunner()
    service_asrep = ActiveDirectoryAssessmentService(
        ScopePolicy(), runner=asrep_runner  # type: ignore[arg-type]
    )
    service_asrep.asrep_roastable(
        ADRequest(target="2001:db8::1", domain="corp.local", username="u")
    )
    assert asrep_runner.argv is not None
    asrep_name = Path(asrep_runner.argv[-1]).name
    assert ":" not in asrep_name
    assert asrep_name == "redstrike_asrep_2001_db8__1.txt"

    kerb_runner = _CaptureRunner()
    service_kerb = ActiveDirectoryAssessmentService(
        ScopePolicy(), runner=kerb_runner  # type: ignore[arg-type]
    )
    service_kerb.kerberoastable(
        ADRequest(target="2001:db8::1", domain="corp.local", username="u")
    )
    assert kerb_runner.argv is not None
    kerb_name = Path(kerb_runner.argv[-1]).name
    assert ":" not in kerb_name
    assert kerb_name == "redstrike_kerberoast_2001_db8__1.txt"


RECOMMEND_GRAPH = """
version: 1
name: recommend-graph
nodes:
  - id: BASE
    phase: 1
    title: base
    path: linux
    beachheads: [linux]
    script: s/base.sh
  - id: DEP
    phase: 2
    title: dep
    path: linux
    beachheads: [linux]
    script: s/dep.sh
    depends_on: [BASE]
  - id: CONDV
    phase: 2
    title: condv
    path: linux
    beachheads: [linux]
    script: s/condv.sh
    when:
      verified: [BASE]
  - id: CONDUNV
    phase: 2
    title: condunv
    path: linux
    beachheads: [linux]
    script: s/condunv.sh
    when:
      unverified: [BASE]
  - id: CONDCRED
    phase: 2
    title: condcred
    path: linux
    beachheads: [linux]
    script: s/condcred.sh
    when:
      cred: [need_token]
  - id: REQCRED
    phase: 2
    title: reqcred
    path: linux
    beachheads: [linux]
    script: s/reqcred.sh
    requires_cred: need_hash
"""


def test_campaign_recommend_evaluates_depends_on_and_when(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("REDSTRIKE_HOME", str(tmp_path / "home"))
    graph = tmp_path / "recommend.yaml"
    graph.write_text(RECOMMEND_GRAPH, encoding="utf-8")
    store = EngagementStore("rec-eng")
    state = store.get_or_create()
    store.save(state)
    req = SimpleNamespace(
        engagement_id="rec-eng", objective="Domain Admins", graph=str(graph), limit=20
    )

    first = {item["node_id"]: item for item in campaign_recommend(req)["recommendations"]}
    assert first["BASE"]["actionable"] is True
    assert first["DEP"]["actionable"] is False
    assert "depends on 'BASE'" in first["DEP"]["blocked_by"]
    assert first["CONDV"]["actionable"] is False
    assert "when.verified" in first["CONDV"]["blocked_by"]
    assert first["CONDUNV"]["actionable"] is True
    assert first["CONDCRED"]["actionable"] is False
    assert "when.cred" in first["CONDCRED"]["blocked_by"]
    assert first["REQCRED"]["actionable"] is False
    assert "requires credential" in first["REQCRED"]["blocked_by"]

    state = store.load()
    assert state is not None
    state.completed_nodes["BASE"] = {
        "verified_at": "2026-12-31T00:00:00+00:00",
        "phase": "1",
        "intent": "s/base.sh",
    }
    store.save(state)
    second = {item["node_id"]: item for item in campaign_recommend(req)["recommendations"]}
    assert second["DEP"]["actionable"] is True
    assert second["CONDV"]["actionable"] is True
    assert second["CONDUNV"]["actionable"] is False
    assert "when.unverified falsified" in second["CONDUNV"]["blocked_by"]


def test_cli_teardown_requires_scope_and_scrubs_output(tmp_path, monkeypatch, capsys) -> None:
    ledger_root = tmp_path / "ledgers"
    engagement_dir = ledger_root / "td-eng"
    queue = TeardownQueue()
    marker = tmp_path / "ran.txt"
    secret_script = f"print({KERBEROAST_SECRET!r})"
    queue.register(
        "T01",
        "10.0.0.1",
        [sys.executable, "-c", secret_script],
        "cleanup",
    )
    save_queue(engagement_dir / "teardown.json", queue)

    # Missing scope fails closed and runs nothing.
    rc = campaign_cli_main(
        [
            "teardown",
            "--engage",
            "td-eng",
            "--execute",
            "--ledger-root",
            str(ledger_root),
            "--json",
        ]
    )
    assert rc == 2
    assert "requires --scope" in capsys.readouterr().err
    assert len(load_queue(engagement_dir / "teardown.json").pending) == 1

    scope = tmp_path / "scope.yaml"
    scope.write_text(
        'allowed_targets: ["10.0.0.0/24"]\nallowed_domains: ["corp.local"]\n',
        encoding="utf-8",
    )

    # Out-of-scope target fails closed before any command runs.
    bad_queue = TeardownQueue()
    bad_queue.register(
        "BAD",
        "203.0.113.9",
        [sys.executable, "-c", f"open({str(marker)!r}, 'w').write('x')"],
        "bad cleanup",
    )
    bad_dir = ledger_root / "td-bad"
    save_queue(bad_dir / "teardown.json", bad_queue)
    rc_bad = campaign_cli_main(
        [
            "teardown",
            "--engage",
            "td-bad",
            "--execute",
            "--ledger-root",
            str(ledger_root),
            "--scope",
            str(scope),
            "--json",
        ]
    )
    assert rc_bad == 2
    assert "outside allowed scope" in capsys.readouterr().err
    assert not marker.exists()
    assert len(load_queue(bad_dir / "teardown.json").pending) == 1

    # In-scope execution redacts captured secrets in the CLI JSON summary.
    rc_ok = campaign_cli_main(
        [
            "teardown",
            "--engage",
            "td-eng",
            "--execute",
            "--ledger-root",
            str(ledger_root),
            "--scope",
            str(scope),
            "--json",
        ]
    )
    assert rc_ok == 0
    body = json.loads(capsys.readouterr().out)
    stdout = body["executed"][0]["stdout"]
    assert KERBEROAST_SECRET not in stdout
    assert "[REDACTED:kerberoast]" in stdout


def test_stream_forwards_scope_path_and_policy(monkeypatch) -> None:
    captured: dict[str, object] = {}
    sentinel = object()

    class _FakeSession:
        def __init__(self, *args, **kwargs):
            captured.setdefault("sessions", []).append(kwargs)
            self.policy = sentinel

        def run_phase(self, *args, **kwargs):
            return {
                "engagement_id": "e",
                "beachhead": "linux",
                "operator": "linux",
                "graph": "g",
                "branches": "E",
                "steps": [],
            }

    def fake_hitl(profile, policy=None):
        captured["hitl_policy"] = policy
        return True

    monkeypatch.setattr("redstrike.cli.campaign.CampaignSession", _FakeSession)
    monkeypatch.setattr("redstrike.cli.campaign.hitl_required", fake_hitl)
    rc = campaign_cli_main(
        [
            "stream",
            "E",
            "--engage",
            "e",
            "--scope",
            "scope.yaml",
            "--no-preflight",
            "--json",
        ]
    )
    assert rc == 0
    sessions = captured["sessions"]
    assert any(item.get("scope_path") == "scope.yaml" for item in sessions)
    assert captured["hitl_policy"] is sentinel


def test_redstrike_version_and_passthrough_help(capsys) -> None:
    with pytest.raises(SystemExit) as exc:
        redstrike_main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == f"redstrike {redstrike.__version__}"

    with pytest.raises(SystemExit) as exc:
        redstrike_main(["campaign", "--help"])
    assert exc.value.code == 0
    help_text = capsys.readouterr().out
    assert "redstrike-campaign" in help_text
    assert "teardown" in help_text
    assert "usage: redstrike campaign" not in help_text


def test_campaign_subcommand_help_is_ascii(capsys) -> None:
    campaign_parser_build().format_help().encode("ascii")
    for command in ("check", "start", "approve", "teardown", "run", "status", "stream"):
        with pytest.raises(SystemExit) as exc:
            campaign_cli_main([command, "--help"])
        assert exc.value.code == 0
        capsys.readouterr().out.encode("ascii")


def test_console_material_includes_token() -> None:
    assert console_cli._credential_material({"has_password": True, "has_token": True}) == (
        "password + token"
    )
    assert console_cli._credential_material({"has_token": True}) == "token"
    assert console_cli._credential_material({}) == "-"


def test_ui_and_docs_use_packaged_paths() -> None:
    index = (ROOT / "redstrike" / "ui" / "dist" / "index.html").read_text(encoding="utf-8")
    app_js = (ROOT / "redstrike" / "ui" / "dist" / "app.js").read_text(encoding="utf-8")
    assert "redstrike/data/generic-ad-recon.yaml" in index
    assert "redstrike/data/generic-ad-recon.yaml" in app_js
    assert "examples/" not in index
    assert "examples/" not in app_js
    setup = (ROOT / "docs" / "SETUP.md").read_text(encoding="utf-8")
    practice = (ROOT / "docs" / "PRACTICE-GUIDE.md").read_text(encoding="utf-8")
    assert r"Copy-Item redstrike\data\scope.example.yaml scope.yaml" in setup
    assert r"Copy-Item redstrike\data\scope.example.yaml scope.yaml" in practice
    assert "REDSTRIKE_API_KEY=<strong-random-key>" in setup
