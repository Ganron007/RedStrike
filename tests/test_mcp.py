import sys
from types import ModuleType

from redstrike.mcp import server


class FakeMCP:
    def __init__(self, name: str) -> None:
        self.name = name
        self.tools = {}

    def tool(self):
        def decorator(func):
            self.tools[func.__name__] = func
            return func

        return decorator


def test_mcp_exposes_admin_count_and_adcs_tools(monkeypatch) -> None:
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
        server,
        "_post",
        lambda api_url, path, payload, **_kwargs: {"api_url": api_url, "path": path, "payload": payload},
    )

    mcp = server.create_mcp("http://127.0.0.1:8890")

    assert "find_admin_count_accounts" in mcp.tools
    assert "enumerate_adcs" in mcp.tools
    assert mcp.tools["find_admin_count_accounts"]("dc01")["path"] == "/ad/admin-count"
    assert mcp.tools["enumerate_adcs"]("dc01")["path"] == "/ad/adcs"


def test_mcp_passes_integration_metadata(monkeypatch) -> None:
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
        server,
        "_post",
        lambda api_url, path, payload, **_kwargs: {"api_url": api_url, "path": path, "payload": payload},
    )

    mcp = server.create_mcp("http://127.0.0.1:8890")
    response = mcp.tools["enumerate_domain_users"](
        "dc01",
        engagement_id="eng-001",
        operator_id="op-1",
        run_id="run-001",
        source_system="redstrike",
        evidence_tags=["users", "phase1"],
    )

    payload = response["payload"]
    assert payload["engagement_id"] == "eng-001"
    assert payload["operator_id"] == "op-1"
    assert payload["run_id"] == "run-001"
    assert payload["source_system"] == "redstrike"
    assert payload["evidence_tags"] == ["users", "phase1"]


def test_mcp_campaign_tools_dispatch(monkeypatch) -> None:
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
        server,
        "_post",
        lambda api_url, path, payload, timeout=300: {
            "api_url": api_url,
            "path": path,
            "payload": payload,
            "timeout": timeout,
        },
    )

    mcp = server.create_mcp("http://127.0.0.1:8890")
    started = mcp.tools["campaign_start"]("llm-lab", beachhead="windows", profile="gated")["payload"]
    assert started["engagement_id"] == "llm-lab"
    assert started["beachhead"] == "windows"
    assert started["profile"] == "gated"
    assert started["branches"] == "all"

    ran = mcp.tools["campaign_run_phase"]("llm-lab", phase="1-3", beachhead="windows")
    assert ran["timeout"] == 7200
    payload = ran["payload"]
    assert payload["engagement_id"] == "llm-lab"
    assert payload["phase"] == "1-3"
    assert payload["beachhead"] == "windows"


def test_mcp_rejects_non_local_http_api() -> None:
    try:
        server.create_mcp("http://example.com:8890")
        assert False, "Expected non-local HTTP API URL to be rejected"
    except ValueError as exc:
        assert "HTTPS" in str(exc)


def _install_fake_fastmcp(monkeypatch) -> None:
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


def test_mcp_http_get_and_post_forward_api_key_and_reject_remote_http(monkeypatch) -> None:
    import pytest

    calls = []

    class FakeResponse:
        def __init__(self):
            self.raised = False

        def raise_for_status(self):
            self.raised = True

        def json(self):
            return {"ok": True}

    def fake_post(url, json=None, headers=None, timeout=None):
        calls.append(("post", url, json, dict(headers or {}), timeout))
        return FakeResponse()

    def fake_get(url, headers=None, timeout=None):
        calls.append(("get", url, None, dict(headers or {}), timeout))
        return FakeResponse()

    monkeypatch.setattr(server.requests, "post", fake_post)
    monkeypatch.setattr(server.requests, "get", fake_get)
    monkeypatch.setenv("REDSTRIKE_API_KEY", "mcp-secret-key")

    assert server._post("http://127.0.0.1:8890", "/ad/users", {"target": "dc01"}) == {"ok": True}
    assert server._get("https://api.example", "/campaign/graphs", timeout=15) == {"ok": True}
    assert calls[0] == (
        "post",
        "http://127.0.0.1:8890/ad/users",
        {"target": "dc01"},
        {"X-API-Key": "mcp-secret-key"},
        300,
    )
    assert calls[1] == (
        "get",
        "https://api.example/campaign/graphs",
        None,
        {"X-API-Key": "mcp-secret-key"},
        15,
    )
    with pytest.raises(ValueError, match="HTTPS"):
        server._get("http://example.com:8890", "/campaign/graphs")
    with pytest.raises(ValueError, match="absolute"):
        server._post("not-a-url", "/ad/users", {})
    assert len(calls) == 2


def test_mcp_new_parity_tools_and_parameter_forwarding(monkeypatch) -> None:
    import pytest

    _install_fake_fastmcp(monkeypatch)
    monkeypatch.delenv("REDSTRIKE_API_KEY", raising=False)
    posts: list[tuple[str, dict, int]] = []
    gets: list[tuple[str, int]] = []

    def fake_post(api_url, path, payload, *, timeout=300):
        posts.append((path, payload, timeout))
        return {"api_url": api_url, "path": path, "payload": payload, "timeout": timeout}

    def fake_get(api_url, path, *, timeout=60):
        gets.append((path, timeout))
        return {"api_url": api_url, "path": path}

    monkeypatch.setattr(server, "_post", fake_post)
    monkeypatch.setattr(server, "_get", fake_get)
    mcp = server.create_mcp("https://api.example")

    for tool in (
        "campaign_teardown",
        "campaign_graph",
        "campaign_graphs",
        "campaign_credential_reveal",
        "c2_stack_capabilities",
        "c2_stack_catalogues",
        "job_create",
        "job_status",
    ):
        assert tool in mcp.tools

    assert mcp.tools["campaign_teardown"]("eng-1", execute=True, scope="scope.yaml")["payload"] == {
        "engagement_id": "eng-1",
        "execute": True,
        "scope": "scope.yaml",
    }
    assert mcp.tools["campaign_graph"]("eng-1", "redstrike/data/generic-ad-recon.yaml")["payload"] == {
        "engagement_id": "eng-1",
        "graph": "redstrike/data/generic-ad-recon.yaml",
    }
    assert mcp.tools["campaign_graphs"]()["path"] == "/campaign/graphs"
    assert mcp.tools["campaign_credential_reveal"]("eng-1", "seed")["payload"] == {
        "engagement_id": "eng-1",
        "name": "seed",
    }
    assert mcp.tools["c2_stack_capabilities"]("https://portal.example")["payload"] == {
        "endpoint": "https://portal.example",
    }
    assert mcp.tools["c2_stack_catalogues"]("havoc", "https://portal.example")["payload"] == {
        "backend": "havoc",
        "endpoint": "https://portal.example",
    }
    created = mcp.tools["job_create"](
        "domain_users",
        "dc01.lab.local",
        domain="lab.local",
        username="analyst",
        password="secret",
        nt_hash="ab" * 16,
        mode="assess",
        engagement_id="eng-1",
    )
    assert created["path"] == "/jobs"
    assert created["payload"]["action"] == "domain_users"
    assert created["payload"]["request"] == {
        "target": "dc01.lab.local",
        "domain": "lab.local",
        "username": "analyst",
        "password": "secret",
        "nt_hash": "ab" * 16,
        "mode": "assess",
        "engagement_id": "eng-1",
    }
    assert mcp.tools["job_status"]("job/with space")["path"] == "/jobs/job%2Fwith%20space"

    recommended = mcp.tools["recommend_next_steps"](
        "eng-1", graph="redstrike/data/generic-ad-recon.yaml"
    )
    assert recommended["payload"]["graph"] == "redstrike/data/generic-ad-recon.yaml"
    assert "graph" not in mcp.tools["recommend_next_steps"]("eng-1")["payload"]

    ran = mcp.tools["campaign_run_phase"](
        "eng-1",
        c2_enabled=True,
        c2_backend="mythic",
        c2_session_id="42",
        c2_endpoint="http://127.0.0.1:8000",
    )
    assert ran["payload"]["c2_enabled"] is True
    assert ran["payload"]["c2_backend"] == "mythic"
    assert ran["payload"]["c2_session"] == "42"
    assert ran["payload"]["c2_endpoint"] == "http://127.0.0.1:8000"
    plain = mcp.tools["campaign_run_phase"]("eng-1")
    for key in ("c2_enabled", "c2_backend", "c2_session", "c2_endpoint"):
        assert key not in plain["payload"]

    tasked = mcp.tools["c2_stack_task"](
        "mythic",
        "42",
        "",
        task_command="execute_assembly",
        params={"assembly": "Rubeus.exe", "args": ["kerberoast"]},
    )
    assert tasked["payload"]["task_command"] == "execute_assembly"
    assert tasked["payload"]["params"] == {
        "assembly": "Rubeus.exe",
        "args": ["kerberoast"],
    }
    default_task = mcp.tools["c2_stack_task"]("havoc", "d1", "whoami")
    assert "task_command" not in default_task["payload"]
    assert "params" not in default_task["payload"]

    assert [path for path, _payload, _timeout in posts] == [
        "/campaign/teardown",
        "/campaign/graph",
        "/campaign/credential/reveal",
        "/c2/stack/capabilities",
        "/c2/stack/catalogues",
        "/jobs",
        "/campaign/recommend",
        "/campaign/recommend",
        "/campaign/run_phase",
        "/campaign/run_phase",
        "/c2/stack/task",
        "/c2/stack/task",
    ]
    assert gets == [("/campaign/graphs", 60), ("/jobs/job%2Fwith%20space", 60)]
    with pytest.raises(ValueError, match="HTTPS"):
        server.create_mcp("http://remote.example:8890")
