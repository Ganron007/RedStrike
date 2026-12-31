from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _isolate_redstrike_process_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    """Keep test environment isolated and clean across runs."""
    monkeypatch.delenv("REDSTRIKE_REQUIRE_HITL", raising=False)
    monkeypatch.delenv("CADRE_ROOT", raising=False)
    monkeypatch.setenv("REDSTRIKE_UNGATED", "")
    monkeypatch.delenv("REDSTRIKE_UNGATED", raising=False)
    monkeypatch.delenv("REDSTRIKE_SCOPE", raising=False)
    monkeypatch.delenv("REDSTRIKE_PREFER_SCRIPT", raising=False)
    monkeypatch.delenv("REDSTRIKE_ACTIVITY_LOG", raising=False)
    monkeypatch.delenv("REDSTRIKE_AUDIT_LOG", raising=False)
    monkeypatch.delenv("REDSTRIKE_GRAPH", raising=False)
    monkeypatch.delenv("REDSTRIKE_SEED", raising=False)
    monkeypatch.delenv("REDSTRIKE_AUTOMATION_ROOT", raising=False)
    monkeypatch.delenv("REDSTRIKE_RATE_LIMIT_DB", raising=False)
    monkeypatch.delenv("REDSTRIKE_API_KEY", raising=False)
    monkeypatch.delenv("REDSTRIKE_HOST", raising=False)
    monkeypatch.delenv("REDSTRIKE_PORT", raising=False)
    monkeypatch.delenv("REDSTRIKE_WINDOWS_HOST", raising=False)
    monkeypatch.delenv("REDSTRIKE_WINDOWS_USER", raising=False)
    monkeypatch.delenv("REDSTRIKE_WINDOWS_SSH_KEY", raising=False)
    monkeypatch.delenv("REDSTRIKE_WINDOWS_TOOLS_DIR", raising=False)
    monkeypatch.delenv("REDSTRIKE_WINDOWS_KNOWN_HOSTS", raising=False)
    monkeypatch.delenv("REDSTRIKE_WINDOWS_SSH", raising=False)
    monkeypatch.setenv("REDSTRIKE_HOME", str(tmp_path / "redstrike-home"))
