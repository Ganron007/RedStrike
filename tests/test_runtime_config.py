"""Tests for immutable RuntimeConfig resolution and API/UI wiring."""

from __future__ import annotations

from dataclasses import FrozenInstanceError

import pytest
from fastapi.testclient import TestClient

from redstrike.api import server
from redstrike.core.config import RuntimeConfig


def test_runtime_config_from_env_resolves_all_fields_and_is_frozen(tmp_path) -> None:
    env = {
        "REDSTRIKE_API_KEY": "api-secret",
        "REDSTRIKE_HOST": "0.0.0.0",
        "REDSTRIKE_PORT": "9911",
        "REDSTRIKE_RATE_LIMIT_DB": str(tmp_path / "rl.db"),
        "REDSTRIKE_HOME": str(tmp_path / "home"),
        "REDSTRIKE_AUDIT_LOG": str(tmp_path / "audit.jsonl"),
        "C2STACK_PORTAL_URL": "https://portal.example",
        "C2STACK_API_KEY": "portal-secret",
        "REDSTRIKE_UNGATED": "1",
        "REDSTRIKE_REQUIRE_HITL": "true",
    }
    cfg = RuntimeConfig.from_env(env)
    assert cfg.api_key == "api-secret"
    assert cfg.host == "0.0.0.0"
    assert cfg.port == 9911
    assert cfg.rate_limit_db == str(tmp_path / "rl.db")
    assert cfg.redstrike_home == str(tmp_path / "home")
    assert cfg.audit_log == str(tmp_path / "audit.jsonl")
    assert cfg.c2stack_portal_url == "https://portal.example"
    assert cfg.c2stack_api_key == "portal-secret"
    assert cfg.ungated is True
    assert cfg.require_hitl is True
    with pytest.raises(FrozenInstanceError):
        cfg.host = "127.0.0.1"  # type: ignore[misc]


def test_runtime_config_explicit_overrides_beat_env(monkeypatch) -> None:
    monkeypatch.setenv("REDSTRIKE_API_KEY", "env-key")
    monkeypatch.setenv("REDSTRIKE_HOST", "env-host")
    monkeypatch.setenv("REDSTRIKE_PORT", "9000")
    cfg = RuntimeConfig.from_env(
        api_key="cli-key",
        host="127.0.0.1",
        port=8890,
        ungated=False,
    )
    assert cfg.api_key == "cli-key"
    assert cfg.host == "127.0.0.1"
    assert cfg.port == 8890
    assert cfg.ungated is False


def test_create_app_uses_runtime_config_and_preserves_env_key(monkeypatch) -> None:
    monkeypatch.setenv("REDSTRIKE_API_KEY", "env-key")
    app = server.create_app()
    assert isinstance(app.state.config, RuntimeConfig)
    assert app.state.config.api_key == "env-key"
    client = TestClient(app)
    assert client.get("/campaign/graphs").status_code == 401
    assert client.get(
        "/campaign/graphs", headers={"X-API-Key": "env-key"}
    ).status_code == 200

    explicit = server.create_app(api_key="explicit-key")
    assert explicit.state.config.api_key == "explicit-key"
    client_explicit = TestClient(explicit)
    assert client_explicit.get(
        "/campaign/graphs", headers={"X-API-Key": "explicit-key"}
    ).status_code == 200
