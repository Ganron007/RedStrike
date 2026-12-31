"""Opt-in HTTP contract test against a source checkout of C2Stack.

Set C2STACK_ROOT explicitly to exercise the cross-repository portal contract.
The test stubs every framework adapter and only reads the sessions endpoint.
"""

from __future__ import annotations

import importlib
import json
import os
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest
import uvicorn

from redstrike.c2.portal import PortalClient
from redstrike.c2.stack import C2StackClient
from redstrike.core.models import C2Backend

_C2STACK_ROOT = Path(os.environ.get("C2STACK_ROOT", "")).expanduser()
_PORTAL_DIR = _C2STACK_ROOT / "Docker" / "portal"
if not (_PORTAL_DIR / "app.py").is_file():
    pytest.skip(
        "set C2STACK_ROOT to the C2Stack checkout to run the optional HTTP contract test",
        allow_module_level=True,
    )

sys.path.insert(0, str(_PORTAL_DIR))
_app_module = importlib.import_module("app")
_c2_app = _app_module.app
_c2_backends = importlib.import_module("c2backends")
_havoc = importlib.import_module("havoc_client")
_adaptix = importlib.import_module("adaptix_client")
_sliver = importlib.import_module("sliver_client")


@contextmanager
def _serve_c2stack() -> Iterator[str]:
    server = uvicorn.Server(
        uvicorn.Config(
            _c2_app,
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
        raise RuntimeError("C2Stack source portal did not start")
    port = server.servers[0].sockets[0].getsockname()[1]
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=5)


def test_redstrike_portal_client_authenticates_to_c2stack_source(monkeypatch) -> None:
    class EmptyHavoc:
        def list_sessions(self):
            return []

    class EmptyAdaptix:
        def login(self):
            return None

        def list_agents(self):
            return []

    monkeypatch.setenv("C2STACK_API_KEY", "contract-test-key")
    monkeypatch.setattr(_c2_backends, "mythic_psql", lambda *args, **kwargs: [])
    monkeypatch.setattr(_c2_backends, "meridian_sessions", list)
    monkeypatch.setattr(_havoc, "HavocClient", EmptyHavoc)
    monkeypatch.setattr(_havoc, "_run", lambda value: value)
    monkeypatch.setattr(_adaptix, "AdaptixClient", EmptyAdaptix)
    monkeypatch.setattr(_sliver, "sessions", list)

    with _serve_c2stack() as endpoint:
        client = PortalClient(backend=C2Backend.HAVOC, endpoint=endpoint, timeout_seconds=5)
        assert client.list_sessions() == []
        assert client.last_error is None

        unauthenticated = PortalClient(
            backend=C2Backend.HAVOC,
            endpoint=endpoint,
            timeout_seconds=5,
        )
        unauthenticated.api_key = None
        assert unauthenticated.list_sessions() == []
        assert unauthenticated.last_error and "HTTP 401" in unauthenticated.last_error


# ---------------------------------------------------------------------------
# In-process cross-repo contract tests (NEW-07)
# ---------------------------------------------------------------------------

def _install_base_stubs(monkeypatch: pytest.MonkeyPatch) -> None:
    """Stub only external framework/Docker adapters; routes stay real."""
    monkeypatch.setenv("C2STACK_API_KEY", "contract-test-key")
    monkeypatch.delenv("PORTAL_API_KEY", raising=False)

    class EmptyHavoc:
        def list_sessions(self):
            return []

        def run(self, *_args, **_kwargs):
            return {"output": "", "errors": ""}

    class EmptyAdaptix:
        def login(self):
            return None

        def list_agents(self):
            return []

        def list_listeners(self):
            return []

    monkeypatch.setattr(_c2_backends, "mythic_psql", lambda *args, **kwargs: [])
    monkeypatch.setattr(_c2_backends, "meridian_sessions", list)
    monkeypatch.setattr(_c2_backends, "victim_reachable", lambda: False)
    monkeypatch.setattr(
        _c2_backends,
        "probe_redirector",
        lambda path="/", headers=None, method="GET", timeout=None: {
            "ok": True, "url": "http://redirector/", "status": 200,
            "bytes": 406, "is_decoy": True, "verdict": "decoy",
            "explanation": "stub decoy", "preview": "CloudEdge",
        },
    )
    monkeypatch.setattr(_havoc, "HavocClient", EmptyHavoc)
    monkeypatch.setattr(_havoc, "_run", lambda value: value)
    monkeypatch.setattr(_adaptix, "AdaptixClient", EmptyAdaptix)
    monkeypatch.setattr(_sliver, "sessions", list)

    monkeypatch.setattr(_app_module, "get_docker_containers", list)
    monkeypatch.setattr(_app_module, "probe_tcp_port", lambda *args, **kwargs: False)
    monkeypatch.setattr(_app_module, "probe_dns_txt_port", lambda *args, **kwargs: False)


def test_stack_client_readonly_routes_require_valid_key(monkeypatch) -> None:
    _install_base_stubs(monkeypatch)
    captured: list[tuple[str, dict[str, str], str]] = []

    def fake_probe(path, headers=None, method="GET", **_kwargs):
        captured.append((path, dict(headers or {}), method))
        return {
            "ok": True, "verdict": "decoy", "is_decoy": True, "status": 200,
        }

    monkeypatch.setattr(_c2_backends, "probe_redirector", fake_probe)

    with _serve_c2stack() as endpoint:
        valid = C2StackClient(endpoint=endpoint)
        valid.api_key = "contract-test-key"

        status = valid.status()
        assert status.get("ok") is not False
        assert "services" in status

        sessions = valid.sessions()
        assert sessions.get("ok") is not False
        assert sessions["count"] == 0
        assert sessions["sessions"] == []
        assert set(sessions["backends"]) == {
            "mythic", "meridian", "havoc", "adaptix", "sliver",
        }

        catalogues = valid.catalogues()
        assert {"havoc", "adaptix", "meridian", "sliver", "mythic"} <= set(catalogues)

        capabilities = valid.capabilities()
        assert capabilities.get("ok") is not False
        assert capabilities["mythic"]["ok"] is True
        assert capabilities["meridian"]["ok"] is True

        probe = valid.probe_redirector(
            "/gateway/v1/telemetry",
            headers={"X-Request-ID": "cadre-c2"},
            method="GET",
        )
        assert probe["ok"] is True
        assert probe["verdict"] == "decoy"
        assert captured[-1] == (
            "/gateway/v1/telemetry",
            {"X-Request-ID": "cadre-c2"},
            "GET",
        )

        for bad_key in ("wrong-key", None):
            invalid = C2StackClient(endpoint=endpoint)
            invalid.api_key = bad_key
            results = (
                invalid.status(),
                invalid.sessions(),
                invalid.catalogues(),
                invalid.probe_redirector("/", method="GET"),
            )
            for result in results:
                assert result["ok"] is False
                assert "HTTP 401" in str(result["error"])
                assert "contract-test-key" not in json.dumps(result)


def test_portal_meridian_async_correlation_through_c2stack(monkeypatch) -> None:
    _install_base_stubs(monkeypatch)
    monkeypatch.setattr(
        _c2_backends,
        "meridian_exec",
        lambda session_id, command: {
            "queued": "task-mer-1", "session_id": session_id, "command": command,
        },
    )
    monkeypatch.setattr(
        _c2_backends,
        "meridian_results",
        lambda session_id=None: [
            {
                "task_id": "other", "status": "done", "exit_code": 0,
                "stdout": "stale", "stderr": "",
            },
            {
                "task_id": "task-mer-1", "status": "done", "exit_code": 7,
                "stdout": "meridian-stdout", "stderr": "meridian-stderr",
            },
        ],
    )
    with _serve_c2stack() as endpoint:
        client = PortalClient(
            backend=C2Backend.MERIDIAN, endpoint=endpoint, timeout_seconds=5,
        )
        res = client.shell("sess-1", "whoami", timeout_seconds=5)
    assert res.return_code == 7
    assert res.stdout == "meridian-stdout"
    assert res.stderr == "meridian-stderr"


def test_portal_mythic_async_correlation_through_c2stack(monkeypatch) -> None:
    _install_base_stubs(monkeypatch)
    posted: list[tuple[str, dict[str, Any]]] = []
    polled: list[int] = []

    class FakeMythicClient:
        def post(self, path, payload):
            posted.append((path, payload))
            return {"status": "success", "id": 501}

    monkeypatch.setattr(_c2_backends, "MythicClient", FakeMythicClient)
    monkeypatch.setattr(
        _c2_backends,
        "mythic_task_output",
        lambda task_id: polled.append(task_id) or ["mythic-line-1", "mythic-line-2"],
    )

    with _serve_c2stack() as endpoint:
        client = PortalClient(
            backend=C2Backend.MYTHIC, endpoint=endpoint, timeout_seconds=5,
        )
        res = client.shell("7", "whoami", timeout_seconds=5)
    assert res.return_code == 0
    assert res.stdout == "mythic-line-1\nmythic-line-2"
    assert res.stderr == ""
    assert posted[-1][0] == "/api/v1.4/create_task_webhook"
    assert posted[-1][1] == {
        "input": {"command": "shell", "params": "whoami", "callback_id": 7},
    }
    assert polled == [501]


def test_portal_adaptix_task_id_filter_through_c2stack(monkeypatch) -> None:
    _install_base_stubs(monkeypatch)
    calls: list[tuple[str, str, Any]] = []

    class FakeAdaptixClient:
        def login(self):
            return "token"

        def agent_command_raw(self, agent_id, cmdline):
            calls.append(("task", agent_id, cmdline))
            return {"ok": True, "task_id": "task-ax-9"}

        def completed_tasks(self, agent_id, limit=50):
            calls.append(("results", agent_id, limit))
            return [
                {
                    "a_task_id": "other", "a_status": "completed",
                    "a_completed": True, "a_text": "stale",
                },
                {
                    "a_task_id": "task-ax-9", "a_status": "completed",
                    "a_completed": True, "a_text": "adaptix-output",
                },
            ]

    monkeypatch.setattr(_adaptix, "AdaptixClient", FakeAdaptixClient)

    with _serve_c2stack() as endpoint:
        client = PortalClient(
            backend=C2Backend.ADAPTIX, endpoint=endpoint, timeout_seconds=5,
        )
        res = client.shell("agent-1", "shell whoami", timeout_seconds=5)
    assert res.return_code == 0
    assert res.stdout == "adaptix-output"
    assert ("task", "agent-1", "shell whoami") in calls
    assert ("results", "agent-1", 100) in calls


def test_portal_sliver_beacon_async_correlation_through_c2stack(monkeypatch) -> None:
    _install_base_stubs(monkeypatch)
    task_calls: list[tuple[str, str]] = []
    poll_calls: list[str] = []

    def fake_task(session_id: str, command: str) -> dict[str, Any]:
        task_calls.append((session_id, command))
        return {
            "ok": True, "backend": "sliver", "session_id": session_id,
            "command": command, "queued": "task-beacon-9", "async": True,
            "output": "",
        }

    def fake_beacon_tasks(beacon_id: str) -> list[dict[str, Any]]:
        poll_calls.append(beacon_id)
        return [
            {"id": "other-task", "state": "Completed", "type": "Execute"},
            {
                "id": "task-beacon-9", "state": "Completed", "type": "Execute",
                "created": "2026-12-31T00:00:00Z",
                "sent": "2026-12-31T00:00:01Z",
                "completed": "2026-12-31T00:00:02Z",
            },
        ]

    monkeypatch.setattr(_sliver, "task", fake_task)
    monkeypatch.setattr(_sliver, "beacon_tasks", fake_beacon_tasks)

    with _serve_c2stack() as endpoint:
        client = PortalClient(
            backend=C2Backend.SLIVER, endpoint=endpoint, timeout_seconds=5,
        )
        res = client.shell("beacon-1", "whoami", timeout_seconds=5)
    assert res.return_code == 0
    assert res.timed_out is False
    assert task_calls == [("beacon-1", "whoami")]
    assert poll_calls == ["beacon-1"]


def test_portal_havoc_sync_shell_through_c2stack(monkeypatch) -> None:
    _install_base_stubs(monkeypatch)
    calls: list[tuple[str, str, float, Any]] = []

    class FakeHavocClient:
        def list_sessions(self):
            return []

        def run(self, session_id, command, wait=25.0, upload_data_b64=None):
            calls.append((session_id, command, wait, upload_data_b64))
            return {"output": "havoc-output", "errors": ""}

    monkeypatch.setattr(_havoc, "HavocClient", FakeHavocClient)
    monkeypatch.setattr(_havoc, "_run", lambda value: value)

    with _serve_c2stack() as endpoint:
        client = PortalClient(
            backend=C2Backend.HAVOC, endpoint=endpoint, timeout_seconds=5,
        )
        res = client.shell("demon-1", "whoami", timeout_seconds=5)
    assert res.return_code == 0
    assert res.stdout == "havoc-output"
    assert calls == [("demon-1", "whoami", 5.0, None)]


def test_portal_execute_assembly_havoc_and_mythic_through_c2stack(monkeypatch) -> None:
    _install_base_stubs(monkeypatch)
    havoc_calls: list[tuple[str, str]] = []
    posted: list[tuple[str, dict[str, Any]]] = []
    polled: list[int] = []

    class FakeHavocClient:
        def list_sessions(self):
            return []

        def run(self, session_id, command, wait=25.0, upload_data_b64=None):
            havoc_calls.append((session_id, command))
            return {"output": "dotnet-output", "errors": ""}

    class FakeMythicClient:
        def post(self, path, payload):
            posted.append((path, payload))
            return {"status": "success", "id": 601}

    monkeypatch.setattr(_havoc, "HavocClient", FakeHavocClient)
    monkeypatch.setattr(_havoc, "_run", lambda value: value)
    monkeypatch.setattr(_c2_backends, "MythicClient", FakeMythicClient)
    monkeypatch.setattr(
        _c2_backends,
        "mythic_task_output",
        lambda task_id: polled.append(task_id) or ["assembly-output"],
    )

    with _serve_c2stack() as endpoint:
        havoc = PortalClient(
            backend=C2Backend.HAVOC, endpoint=endpoint, timeout_seconds=5,
        )
        res = havoc.execute_assembly(
            "demon-1", "/tmp/Rubeus.exe", args=["kerberoast"], timeout_seconds=5,
        )
        mythic = PortalClient(
            backend=C2Backend.MYTHIC, endpoint=endpoint, timeout_seconds=5,
        )
        res2 = mythic.execute_assembly(
            "7", "/tmp/Rubeus.exe", args=["kerberoast"], timeout_seconds=5,
        )

    assert res.return_code == 0
    assert res.stdout == "dotnet-output"
    assert havoc_calls == [("demon-1", "dotnet /tmp/Rubeus.exe kerberoast")]

    assert res2.return_code == 0
    assert res2.stdout == "assembly-output"
    assert posted[-1][0] == "/api/v1.4/create_task_webhook"
    assert posted[-1][1]["input"]["command"] == "execute_assembly"
    assert json.loads(posted[-1][1]["input"]["params"]) == {
        "assembly": "/tmp/Rubeus.exe",
        "args": ["kerberoast"],
    }
    assert posted[-1][1]["input"]["callback_id"] == 7
    assert polled == [601]


def test_portal_execute_assembly_rejects_unsupported_backends_without_tasking(
    monkeypatch,
) -> None:
    _install_base_stubs(monkeypatch)
    calls: list[str] = []

    class RecordingAdaptix:
        def login(self):
            calls.append("adaptix-login")

        def agent_command_raw(self, *_args, **_kwargs):
            calls.append("adaptix-task")
            return {"ok": True, "task_id": "never"}

        def completed_tasks(self, *_args, **_kwargs):
            calls.append("adaptix-results")
            return []

    monkeypatch.setattr(_adaptix, "AdaptixClient", RecordingAdaptix)
    monkeypatch.setattr(
        _c2_backends,
        "meridian_exec",
        lambda *_args, **_kwargs: calls.append("meridian-task") or {"queued": "never"},
    )
    monkeypatch.setattr(
        _sliver,
        "task",
        lambda *_args, **_kwargs: calls.append("sliver-task") or {
            "ok": True, "queued": "never", "async": True,
        },
    )

    with _serve_c2stack() as endpoint:
        for backend in (C2Backend.ADAPTIX, C2Backend.MERIDIAN, C2Backend.SLIVER):
            client = PortalClient(backend=backend, endpoint=endpoint, timeout_seconds=5)
            res = client.execute_assembly("sess-1", "/tmp/Rubeus.exe")
            assert res.return_code == 2
    assert calls == []
