"""Immutable runtime configuration resolved once from environment overrides."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

_TRUTHY = {"1", "true", "yes", "on"}


def _clean(value: str | None) -> str | None:
    if value is None:
        return None
    text = value.strip()
    return text or None


def _truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in _TRUTHY


@dataclass(frozen=True)
class RuntimeConfig:
    """Resolved, immutable runtime settings for the API and cockpit launcher."""

    api_key: str | None = None
    host: str = "127.0.0.1"
    port: int = 8890
    rate_limit_db: str | None = None
    redstrike_home: str = ""
    audit_log: str | None = None
    c2stack_portal_url: str = "http://127.0.0.1:8000"
    c2stack_api_key: str | None = None
    ungated: bool = False
    require_hitl: bool = False

    @classmethod
    def from_env(
        cls,
        env: Mapping[str, str] | None = None,
        *,
        api_key: str | None = None,
        host: str | None = None,
        port: int | None = None,
        rate_limit_db: str | None = None,
        redstrike_home: str | None = None,
        audit_log: str | None = None,
        c2stack_portal_url: str | None = None,
        c2stack_api_key: str | None = None,
        ungated: bool | None = None,
        require_hitl: bool | None = None,
    ) -> RuntimeConfig:
        """Resolve runtime settings from ``env`` plus explicit CLI overrides."""
        source = os.environ if env is None else env
        resolved_home = (
            _clean(redstrike_home)
            or _clean(source.get("REDSTRIKE_HOME"))
            or str(Path.home() / ".redstrike")
        )
        if port is not None:
            resolved_port = int(port)
        else:
            raw_port = _clean(source.get("REDSTRIKE_PORT"))
            try:
                resolved_port = int(raw_port) if raw_port else 8890
            except ValueError:
                resolved_port = 8890
        return cls(
            api_key=(
                _clean(api_key)
                if api_key is not None
                else _clean(source.get("REDSTRIKE_API_KEY"))
            ),
            host=(
                _clean(host)
                or _clean(source.get("REDSTRIKE_HOST"))
                or "127.0.0.1"
            ),
            port=resolved_port,
            rate_limit_db=(
                _clean(rate_limit_db)
                if rate_limit_db is not None
                else _clean(source.get("REDSTRIKE_RATE_LIMIT_DB"))
            ),
            redstrike_home=resolved_home,
            audit_log=(
                _clean(audit_log)
                if audit_log is not None
                else _clean(source.get("REDSTRIKE_AUDIT_LOG"))
            ),
            c2stack_portal_url=(
                _clean(c2stack_portal_url)
                or _clean(source.get("C2STACK_PORTAL_URL"))
                or "http://127.0.0.1:8000"
            ),
            c2stack_api_key=(
                _clean(c2stack_api_key)
                if c2stack_api_key is not None
                else _clean(source.get("C2STACK_API_KEY"))
            ),
            ungated=(
                bool(ungated)
                if ungated is not None
                else _truthy(source.get("REDSTRIKE_UNGATED"))
            ),
            require_hitl=(
                bool(require_hitl)
                if require_hitl is not None
                else _truthy(source.get("REDSTRIKE_REQUIRE_HITL"))
            ),
        )

    def effective_rate_limit_db(self) -> str:
        """Return configured DB path or the default under ``redstrike_home``."""
        return self.rate_limit_db or str(Path(self.redstrike_home) / "rate-limit.db")


__all__ = ["RuntimeConfig"]
