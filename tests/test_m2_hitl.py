from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from redstrike.api.server import create_app
from redstrike.core.models import CommandResult
from redstrike.core.policy import ScopePolicy
from redstrike.mcp import server as mcp_server
from redstrike.runtime.beachhead import Beachhead
from redstrike.runtime.graph import load_campaign_graph, parse_phase_filter
from redstrike.runtime.hitl import HitlGate
from redstrike.runtime.session import CampaignSession

DATA_DIR = Path(__file__).resolve().parents[1] / "redstrike" / "data"
DEFAULT_GRAPH = DATA_DIR / "campaign-graph.m1.yaml"
SEED = DATA_DIR / "seed.example.json"


@pytest.fixture
def automation_root(tmp_path: Path) -> Path:
    root = tmp_path / "linux"
    for rel in (
        "campaign-a/T003-asrep-windows-host.sh",
        "campaign-a/T002-kerb-windows-host.sh",
        "campaign-a/T041-xpcmd-windows-host.sh",
        "campaign-a/T043-impersonate-windows-host.sh",
        "campaign-a/T009-dcsync-windows-host.sh",
        "campaign-a/T010-golden-windows-host.sh",
        "campaign-a/T011-silver-windows-host.sh",
        "campaign-a/T012-diamond-windows-host.sh",
        "campaign-a/T033-xforest-windows-host.sh",
        "campaign-a/T042-clr-windows-host.sh",
        "campaign-a/T028-nullsession.sh",
        "attacks/WT017-printerbug-spoolsample.sh",
        "campaign-a/demo-recon.sh",
        "campaign-a/demo-creds.sh",
        "campaign-a/demo-exec.sh",
        "campaign-a/demo-lateral.sh",
        "campaign-a/demo-gated.sh",
    ):
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("#!/bin/bash\necho ok\n", encoding="utf-8")
    return root


def test_m2_graph_covers_spine_phases() -> None:
    graph = load_campaign_graph(DEFAULT_GRAPH)
    phases = {n.phase for n in graph.nodes}
    assert 1 in phases and 6 in phases
    gated = {n.id: n.hitl_gate for n in graph.nodes if n.hitl_gate}
    assert gated.get("DEMO-HITL") == "dcsync"


def test_parse_phase_filter_half_phases() -> None:
    match = parse_phase_filter("0.5-3")
    assert match(0.5) and match(1) and match(3)
    assert not match(0) and not match(4)


@pytest.fixture(autouse=True)
def _standalone_hitl_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("REDSTRIKE_REQUIRE_HITL", raising=False)
    monkeypatch.delenv("REDSTRIKE_UNGATED", raising=False)
    monkeypatch.delenv("CADRE_ROOT", raising=False)


def test_hitl_blocks_until_approved_standalone(automation_root: Path, tmp_path: Path) -> None:
    demo = DEFAULT_GRAPH
    seed = SEED
    session = CampaignSession(
        "hitl-demo",
        beachhead="windows",
        automation_root=automation_root,
        graph_path=demo,
        ledger_root=tmp_path / "ledgers",
        seed_path=seed,
    )
    summary = session.run_phase("6", dry_run=True, include_preflight=False)
    by_id = {s["node_id"]: s for s in summary["steps"]}
    assert by_id["DEMO-HITL"]["awaiting_approval"] is True

    session.approve(HitlGate.DCSYNC.value)
    summary2 = session.run_phase("6", dry_run=True, include_preflight=False)
    by_id2 = {s["node_id"]: s for s in summary2["steps"]}
    assert by_id2["DEMO-HITL"]["awaiting_approval"] is False
    assert by_id2["DEMO-HITL"]["skipped"] is False


def test_execute_stops_on_first_gate(automation_root: Path, tmp_path: Path) -> None:
    session = CampaignSession(
        "hitl-stop",
        beachhead="windows",
        automation_root=automation_root,
        graph_path=DEFAULT_GRAPH,
        ledger_root=tmp_path / "ledgers",
        seed_path=SEED,
    )
    summary = session.run_phase("6", dry_run=False, stop_on_hitl=True, include_preflight=False)
    assert summary["state"]["status"] == "paused"
    assert summary["state"]["pending_gate"] == "dcsync"
    assert len(summary["steps"]) == 1
    assert summary["steps"][0]["awaiting_approval"] is True


def test_autonomous_profile_does_not_bypass_standalone_hitl(automation_root: Path, tmp_path: Path) -> None:
    session = CampaignSession(
        "hitl-auto",
        beachhead="windows",
        automation_root=automation_root,
        graph_path=DEFAULT_GRAPH,
        ledger_root=tmp_path / "ledgers",
        seed_path=SEED,
        profile="autonomous",
    )
    summary = session.run_phase("6", dry_run=False, stop_on_hitl=False, include_preflight=False)
    by_id = {s["node_id"]: s for s in summary["steps"]}
    assert by_id["DEMO-HITL"]["awaiting_approval"] is True
    assert by_id["DEMO-HITL"]["skipped"] is True
    assert summary["state"]["status"] == "paused"


def test_cadre_integration_can_disable_hitl_unless_forced(
    automation_root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CADRE_ROOT", str(tmp_path / "CADRE"))
    session = CampaignSession(
        "hitl-cadre",
        beachhead="windows",
        automation_root=automation_root,
        graph_path=DEFAULT_GRAPH,
        ledger_root=tmp_path / "ledgers",
        seed_path=SEED,
        profile="autonomous",
        scope_policy=ScopePolicy(allow_high_risk=True),
    )
    summary = session.run_phase("6", dry_run=False, stop_on_hitl=False, include_preflight=False)
    by_id = {s["node_id"]: s for s in summary["steps"]}
    assert by_id["DEMO-HITL"]["awaiting_approval"] is False
    assert by_id["DEMO-HITL"]["skipped"] is False

    monkeypatch.setenv("REDSTRIKE_REQUIRE_HITL", "1")
    forced = CampaignSession(
        "hitl-cadre-forced",
        beachhead="windows",
        automation_root=automation_root,
        graph_path=DEFAULT_GRAPH,
        ledger_root=tmp_path / "ledgers",
        seed_path=SEED,
        profile="autonomous",
        scope_policy=ScopePolicy(allow_high_risk=True),
    ).run_phase("6", dry_run=False, stop_on_hitl=False, include_preflight=False)
    forced_steps = {s["node_id"]: s for s in forced["steps"]}
    assert forced_steps["DEMO-HITL"]["awaiting_approval"] is True


def test_cadre_integration_requires_high_risk_policy_when_hitl_is_disabled(
    automation_root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CADRE_ROOT", str(tmp_path / "CADRE"))

    class _RecordingRunner:
        calls = 0

        def run(self, _argv, **_kwargs):
            self.calls += 1
            return CommandResult(
                command=list(_argv), return_code=0, stdout="ok", stderr="", duration_seconds=0.01
            )

    runner = _RecordingRunner()
    from redstrike.runtime import orchestrator as runtime_orchestrator

    monkeypatch.setattr(runtime_orchestrator, "CommandRunner", lambda **_kwargs: runner)
    session = CampaignSession(
        "hitl-cadre-high-risk-policy",
        beachhead="windows",
        automation_root=automation_root,
        graph_path=DEFAULT_GRAPH,
        ledger_root=tmp_path / "ledgers",
        seed_path=SEED,
        node_ids="DEMO-HITL",
        profile="autonomous",
        scope_policy=ScopePolicy(allow_high_risk=False),
    )

    summary = session.run_phase("6", dry_run=False, stop_on_hitl=False, include_preflight=False)

    assert len(summary["steps"]) == 1
    assert summary["steps"][0]["skipped"] is True
    assert summary["steps"][0]["awaiting_approval"] is False
    assert "allow_high_risk=true" in summary["steps"][0]["skip_reason"]
    assert runner.calls == 0


def test_require_hitl_blocks_ungated_intent_before_dispatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from redstrike.api import server as api_server

    class _RecordingRunner:
        calls = 0

        def run(self, _argv):
            self.calls += 1
            raise AssertionError("HITL-denied command must not be dispatched")

    monkeypatch.setenv("REDSTRIKE_REQUIRE_HITL", "1")
    recording_runner = _RecordingRunner()
    monkeypatch.setattr(api_server, "CommandRunner", lambda: recording_runner)
    app = create_app(scope_path=str(DATA_DIR / "scope.example.yaml"), ungated=True)
    response = TestClient(app).post(
        "/builders/execute",
        json={
            "intent": "certipy.find",
            "args": {"target": "192.0.2.7", "domain": "example.lab", "username": "operator"},
        },
    )
    assert response.status_code == 403
    assert "operator approval" in response.json()["detail"]
    assert recording_runner.calls == 0


def test_stage_still_requires_flag(automation_root: Path) -> None:
    from redstrike.runtime.beachhead import BeachheadRouter

    router = BeachheadRouter(automation_root=automation_root, allow_stage=False)
    with pytest.raises(PermissionError):
        router.effective_path(declared_path="stage", beachhead=Beachhead.WINDOWS)


def test_api_campaign_routes(automation_root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("REDSTRIKE_HOME", str(tmp_path / "rs"))
    client = TestClient(create_app(profile="campaign"))
    start = client.post(
        "/campaign/start",
        json={
            "engagement_id": "api-lab",
            "beachhead": "windows",
            "operator": "linux",
            "automation_root": str(automation_root),
            "graph": str(DATA_DIR / "campaign-graph.m1.yaml"),
            "seed": str(DATA_DIR / "seed.example.json"),
        },
    )
    assert start.status_code == 200
    assert start.json()["ok"] is True
    assert start.json()["operator"] == "linux"

    run = client.post(
        "/campaign/run_phase",
        json={
            "engagement_id": "api-lab",
            "beachhead": "windows",
            "operator": "linux",
            "phase": "1-3",
            "dry_run": True,
            "automation_root": str(automation_root),
            "graph": str(DATA_DIR / "campaign-graph.m1.yaml"),
            "seed": str(DATA_DIR / "seed.example.json"),
        },
    )
    assert run.status_code == 200
    assert run.json()["windows_exec_count"] >= 1
    assert run.json()["operator"] == "linux"

    status = client.post("/campaign/status", json={"engagement_id": "api-lab"})
    assert status.status_code == 200
    assert status.json()["engagement_id"] == "api-lab"


def test_mcp_exposes_campaign_tools(monkeypatch) -> None:
    import sys
    from types import ModuleType

    class FakeMCP:
        def __init__(self, name: str) -> None:
            self.name = name
            self.tools = {}

        def tool(self):
            def decorator(func):
                self.tools[func.__name__] = func
                return func

            return decorator

    mcp_module = ModuleType("mcp")
    mcp_server_module = ModuleType("mcp.server")
    mcp_fastmcp_module = ModuleType("mcp.server.fastmcp")
    mcp_fastmcp_module.FastMCP = FakeMCP
    fastmcp_module = ModuleType("fastmcp")
    fastmcp_module.FastMCP = FakeMCP
    monkeypatch.setitem(sys.modules, "mcp", mcp_module)
    monkeypatch.setitem(sys.modules, "mcp.server", mcp_server_module)
    monkeypatch.setitem(sys.modules, "mcp.server.fastmcp", mcp_fastmcp_module)
    monkeypatch.setitem(sys.modules, "fastmcp", fastmcp_module)
    monkeypatch.setattr(
        mcp_server,
        "_post",
        lambda api_url, path, payload, **_kwargs: {"path": path, "payload": payload},
    )

    mcp = mcp_server.create_mcp("http://127.0.0.1:8890")
    for name in (
        "campaign_start",
        "campaign_approve",
        "campaign_run_phase",
        "campaign_status",
        "build_intent",
        "execute_intent",
    ):
        assert name in mcp.tools
    assert mcp.tools["campaign_approve"]("e1", "dcsync")["path"] == "/campaign/approve"
    assert mcp.tools["build_intent"]("certipy.find", {"target": "dc"})["path"] == "/builders/preview"
    assert mcp.tools["execute_intent"]("certipy.find", {"target": "dc01", "domain": "lab"})["path"] == "/builders/execute"


def test_ungated_flag_does_not_bypass_standalone_hitl(
    automation_root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("REDSTRIKE_UNGATED", "1")
    demo = DATA_DIR / "campaign-graph.m1.yaml"
    seed = DATA_DIR / "seed.example.json"
    session = CampaignSession(
        "hitl-ungated",
        beachhead="windows",
        automation_root=automation_root,
        graph_path=demo,
        ledger_root=tmp_path / "ledgers",
        seed_path=seed,
    )
    summary = session.run_phase("6", dry_run=False, stop_on_hitl=True, include_preflight=False)
    by_id = {s["node_id"]: s for s in summary["steps"]}
    assert by_id["DEMO-HITL"]["awaiting_approval"] is True
    assert summary["state"]["status"] == "paused"


def test_create_app_ungated_requires_scope() -> None:
    with pytest.raises(ValueError, match="requires --scope"):
        create_app(profile="lab-ungated", ungated=True)


def test_cadre_integrated_ungated_api_execute_and_health(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("REDSTRIKE_UNGATED", raising=False)
    monkeypatch.setenv("CADRE_ROOT", str(tmp_path / "CADRE"))
    scope = tmp_path / "scope.yaml"
    scope.write_text(
        "allowed_targets:\n  - 192.168.1.0/24\nallowed_domains:\n  - example.lab\n",
        encoding="utf-8",
    )

    class _FakeRunner:
        def run(self, argv):
            from redstrike.core.models import CommandResult

            return CommandResult(command=list(argv), return_code=0, stdout="ok", stderr="", duration_seconds=0.01)

    from redstrike.api import server as api_server

    monkeypatch.setattr(api_server, "CommandRunner", lambda: _FakeRunner())
    app = create_app(scope_path=str(scope), ungated=True)
    client = TestClient(app)
    health = client.get("/health")
    assert health.status_code == 200
    body = health.json()
    assert body["ungated"] is True
    assert body["require_scope"] is True
    assert body["allow_high_risk"] is True
    assert "validate" in body["allowed_modes"]

    denied = client.post(
        "/builders/execute",
        json={"intent": "certipy.find", "args": {"target": "10.0.0.1", "domain": "example.lab"}},
    )
    assert denied.status_code == 403

    ok = client.post(
        "/builders/execute",
        json={
            "intent": "certipy.find",
            "args": {"target": "dc01.example.lab", "domain": "example.lab", "username": "u"},
        },
    )
    assert ok.status_code == 200, ok.text
    assert ok.json()["success"] is True


def test_builder_execute_enforces_cloud_tenant_scope_before_dispatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CADRE_ROOT", str(tmp_path / "CADRE"))
    scope = tmp_path / "scope.yaml"
    scope.write_text(
        "allowed_targets: [192.0.2.0/24]\n"
        "allowed_domains: [example.lab]\n"
        "allowed_tenants: [contoso.onmicrosoft.com]\n",
        encoding="utf-8",
    )

    class _RecordingRunner:
        def __init__(self):
            self.calls: list[list[str]] = []

        def run(self, argv):
            self.calls.append(list(argv))
            return CommandResult(
                command=list(argv), return_code=0, stdout="ok", stderr="", duration_seconds=0.01
            )

    from redstrike.api import server as api_server

    runner = _RecordingRunner()
    monkeypatch.setattr(api_server, "CommandRunner", lambda: runner)
    client = TestClient(create_app(scope_path=str(scope), ungated=True))
    payload = {
        "intent": "entra.az_login",
        "args": {
            "target": "192.0.2.10",
            "domain": "example.lab",
            "app_id": "app-id",
            "secret": "test-secret",
            "tenant": "attacker.onmicrosoft.com",
        },
    }

    denied = client.post("/builders/execute", json=payload)
    assert denied.status_code == 403
    assert "outside allowed scope" in denied.json()["detail"]
    assert runner.calls == []

    payload["args"]["tenant"] = "contoso.onmicrosoft.com"
    allowed = client.post("/builders/execute", json=payload)
    assert allowed.status_code == 200
    assert runner.calls[-1][runner.calls[-1].index("--tenant") + 1] == "contoso.onmicrosoft.com"

    # A caller cannot use an allowed metadata label to authorize a builder
    # that silently drops the tenant and acts in the ambient Azure context.
    prior_calls = len(runner.calls)
    for target_key in ("tenant", "tenant_id", "tenant_name", "cloud_domain"):
        unbound = {
            "intent": "entra.account_show",
            "args": {
                "target": "192.0.2.10",
                "domain": "example.lab",
                target_key: "contoso.onmicrosoft.com",
            },
        }
        denied_unbound = client.post("/builders/execute", json=unbound)
        assert denied_unbound.status_code == 403
        assert "does not accept an explicit tenant" in denied_unbound.json()["detail"]
    assert len(runner.calls) == prior_calls


def test_standalone_api_blocks_intent_execute() -> None:
    client = TestClient(create_app())
    response = client.post(
        "/builders/execute",
        json={"intent": "certipy.find", "args": {"target": "192.168.1.7", "domain": "example.lab"}},
    )
    assert response.status_code == 403

