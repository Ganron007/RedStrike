"""Opt-in HTTP contract test against a source checkout of C2Stack.

Set C2STACK_ROOT explicitly to exercise the cross-repository portal contract.
The test stubs every framework adapter and only reads the sessions endpoint.
"""

from __future__ import annotations

import importlib
import os
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
import uvicorn

from redstrike.c2.portal import PortalClient
from redstrike.core.models import C2Backend

_C2STACK_ROOT = Path(os.environ.get("C2STACK_ROOT", "")).expanduser()
_PORTAL_DIR = _C2STACK_ROOT / "Docker" / "portal"
if not (_PORTAL_DIR / "app.py").is_file():
    pytest.skip(
        "set C2STACK_ROOT to the C2Stack checkout to run the optional HTTP contract test",
        allow_module_level=True,
    )

sys.path.insert(0, str(_PORTAL_DIR))
_c2_app = importlib.import_module("app").app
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
