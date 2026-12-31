"""Guard against UI/MCP/API route drift using the generated OpenAPI schema."""

from __future__ import annotations

import re
from pathlib import Path

from redstrike.api.server import create_app

ROOT = Path(__file__).resolve().parents[1]

_UI_API_CALL = re.compile(
    r"""api\(\s*(?P<quote>["'`])(?P<path>/(?:ad|builders|bloodhound|campaign|c2|jobs|health|topology)[^"'`\s?]*)(?P=quote)"""
)
_UI_FETCH_PATH = re.compile(
    r"""["'`](?P<path>/(?:ad|builders|bloodhound|campaign|c2|jobs|health|topology)[^"'`\s?]*)["'`]"""
)
_MCP_CALL = re.compile(
    r"""_(?:post|get)\(\s*api_url,\s*(?:f)?(?P<quote>["'])(?P<path>/[^"']+)(?P=quote)""",
    re.DOTALL,
)


def _route_matches(called_path: str, openapi_path: str) -> bool:
    called_parts = called_path.strip("/").split("/")
    schema_parts = openapi_path.strip("/").split("/")
    if len(called_parts) != len(schema_parts):
        return False
    for called, schema in zip(called_parts, schema_parts):
        if schema.startswith("{") and schema.endswith("}"):
            continue
        if called.startswith("${") and called.endswith("}"):
            continue
        if called.startswith("{") and called.endswith("}"):
            continue
        if called != schema:
            return False
    return True


def _assert_routes_present(source: str, pattern: re.Pattern[str], openapi_paths: set[str], label: str) -> None:
    called = sorted({match.group("path") for match in pattern.finditer(source)})
    assert called, f"no {label} routes discovered"
    missing = [
        path
        for path in called
        if not any(_route_matches(path, schema_path) for schema_path in openapi_paths)
    ]
    assert not missing, f"{label} routes missing from OpenAPI: {missing}"


def test_openapi_covers_ui_and_mcp_route_calls() -> None:
    openapi = create_app().openapi()
    openapi_paths = set(openapi["paths"])

    ui_source = (ROOT / "redstrike" / "ui" / "dist" / "app.js").read_text(encoding="utf-8")
    mcp_source = (ROOT / "redstrike" / "mcp" / "server.py").read_text(encoding="utf-8")

    _assert_routes_present(ui_source, _UI_API_CALL, openapi_paths, "UI api()")
    _assert_routes_present(ui_source, _UI_FETCH_PATH, openapi_paths, "UI fetch")
    _assert_routes_present(mcp_source, _MCP_CALL, openapi_paths, "MCP")

    assert "/campaign/events/{engagement_id}" in openapi_paths
    assert "/jobs/{job_id}" in openapi_paths
