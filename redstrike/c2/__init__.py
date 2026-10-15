from __future__ import annotations

import os

from redstrike.c2.base import BaseC2Client
from redstrike.c2.meridian import MeridianClient
from redstrike.c2.mythic import MythicClient
from redstrike.c2.portal import PortalClient
from redstrike.c2.sliver import SliverClient
from redstrike.core.models import C2Backend


def configured_c2_endpoint(backend: C2Backend | str) -> str:
    """Return the operator-configured endpoint used by the C2 adapters.

    HTTP API routes use this as their trust boundary: request JSON may repeat
    the configured value for compatibility, but cannot select a new host or
    executable for the server process.
    """
    backend_val = C2Backend(backend) if isinstance(backend, str) else backend
    if backend_val == C2Backend.SLIVER:
        return os.environ.get("REDSTRIKE_C2_SLIVER_ENDPOINT") or "127.0.0.1:31337"
    if backend_val == C2Backend.MERIDIAN:
        return os.environ.get("REDSTRIKE_C2_MERIDIAN_COMMAND") or "meridian"
    if backend_val == C2Backend.MYTHIC:
        return os.environ.get("REDSTRIKE_C2_MYTHIC_ENDPOINT") or "http://127.0.0.1:7443"
    if backend_val in (C2Backend.HAVOC, C2Backend.ADAPTIX):
        return os.environ.get("C2STACK_PORTAL_URL") or "http://127.0.0.1:8000"
    raise ValueError(f"Unsupported C2 backend: {backend_val}")


def get_c2_client(
    backend: C2Backend | str = C2Backend.SLIVER,
    endpoint: str | None = None,
    config_path: str | None = None,
    api_key: str | None = None,
    command: list[str] | str | None = None,
) -> BaseC2Client:
    """Factory helper to obtain a configured C2 client instance."""
    backend_val = C2Backend(backend) if isinstance(backend, str) else backend

    configured_endpoint = endpoint or configured_c2_endpoint(backend_val)

    if backend_val == C2Backend.SLIVER:
        return SliverClient(
            endpoint=configured_endpoint,
            config_path=config_path,
        )
    elif backend_val == C2Backend.MERIDIAN:
        return MeridianClient(
            endpoint=configured_endpoint,
            api_key=api_key,
            command=command,
        )
    elif backend_val == C2Backend.MYTHIC:
        return MythicClient(
            endpoint=configured_endpoint,
            api_key=api_key,
        )
    elif backend_val in (C2Backend.HAVOC, C2Backend.ADAPTIX):
        return PortalClient(
            backend=backend_val,
            endpoint=configured_endpoint,
        )
    raise ValueError(f"Unsupported C2 backend: {backend_val}")


__all__ = [
    "BaseC2Client",
    "MeridianClient",
    "MythicClient",
    "PortalClient",
    "SliverClient",
    "configured_c2_endpoint",
    "get_c2_client",
]
