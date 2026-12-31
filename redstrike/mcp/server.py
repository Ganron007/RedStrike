from __future__ import annotations

import argparse
import ipaddress
import os
from typing import Any
from urllib.parse import quote, urlparse

import requests


def cadre_remote_paths() -> dict[str, str]:
    """Linux paths for the API host. CADRE_ROOT need not exist on the MCP client."""
    root = os.environ.get("CADRE_ROOT", "").strip().rstrip("/").rstrip("\\")
    if not root:
        return {}
    auto = f"{root}/attack-matrix"
    return {
        "graph": f"{auto}/Campaign/automation/campaign-graph.yaml",
        "seed": f"{auto}/Campaign/automation/lab-seed-creds.json",
        "automation_root": f"{auto}/04-automation/linux",
    }


def _is_local_host(host: str | None) -> bool:
    if not host:
        return False
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _validate_api_url(api_url: str) -> None:
    parsed = urlparse(api_url)
    if not parsed.scheme or not parsed.netloc:
        raise ValueError("API URL must be an absolute URL")

    if parsed.scheme == "http" and not _is_local_host(parsed.hostname):
        raise ValueError("Refusing non-local HTTP API URL; use HTTPS for remote API endpoints")


def _post(
    api_url: str,
    path: str,
    payload: dict[str, Any],
    *,
    timeout: int = 300,
    api_key: str | None = None,
) -> dict[str, Any]:
    _validate_api_url(api_url)
    headers: dict[str, str] = {}
    key = api_key or os.environ.get("REDSTRIKE_API_KEY")
    if key:
        headers["X-API-Key"] = key
    response = requests.post(
        f"{api_url.rstrip('/')}{path}",
        json=payload,
        headers=headers,
        timeout=timeout,
    )
    response.raise_for_status()
    return response.json()


def _get(
    api_url: str,
    path: str,
    *,
    timeout: int = 60,
    api_key: str | None = None,
) -> dict[str, Any]:
    _validate_api_url(api_url)
    headers: dict[str, str] = {}
    key = api_key or os.environ.get("REDSTRIKE_API_KEY")
    if key:
        headers["X-API-Key"] = key
    response = requests.get(
        f"{api_url.rstrip('/')}{path}",
        headers=headers,
        timeout=timeout,
    )
    response.raise_for_status()
    return response.json()


def build_payload(
    target: str,
    domain: str = "",
    username: str = "",
    password: str = "",
    nt_hash: str = "",
    mode: str = "observe",
    kdc_host: str = "",
    engagement_id: str = "",
    operator_id: str = "",
    run_id: str = "",
    source_system: str = "",
    evidence_tags: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "target": target,
        "domain": domain or None,
        "username": username or None,
        "password": password or None,
        "nt_hash": nt_hash or None,
        "mode": mode,
        "kdc_host": kdc_host or None,
        "engagement_id": engagement_id or None,
        "operator_id": operator_id or None,
        "run_id": run_id or None,
        "source_system": source_system or None,
        "evidence_tags": evidence_tags or [],
    }


def create_mcp(api_url: str, api_key: str | None = None):
    _validate_api_url(api_url)
    if api_key:
        os.environ["REDSTRIKE_API_KEY"] = api_key

    FastMCPFactory: Any
    try:
        from mcp.server.fastmcp import FastMCP as _mcp_fastmcp
        FastMCPFactory = _mcp_fastmcp
    except ImportError:
        from fastmcp import FastMCP as _fastmcp_fastmcp
        FastMCPFactory = _fastmcp_fastmcp

    mcp = FastMCPFactory("redstrike")

    @mcp.tool()
    def enumerate_domain_users(
        target: str,
        domain: str = "",
        username: str = "",
        password: str = "",
        nt_hash: str = "",
        mode: str = "observe",
        kdc_host: str = "",
        engagement_id: str = "",
        operator_id: str = "",
        run_id: str = "",
        source_system: str = "",
        evidence_tags: list[str] | None = None,
    ) -> dict[str, Any]:
        """Enumerate AD domain users through a scoped, read-only NetExec LDAP operation."""
        return _post(
            api_url,
            "/ad/users",
            build_payload(
                target,
                domain,
                username,
                password,
                nt_hash,
                mode,
                kdc_host,
                engagement_id,
                operator_id,
                run_id,
                source_system,
                evidence_tags,
            ),
        )

    @mcp.tool()
    def enumerate_domain_groups(
        target: str,
        domain: str = "",
        username: str = "",
        password: str = "",
        nt_hash: str = "",
        mode: str = "observe",
        kdc_host: str = "",
        engagement_id: str = "",
        operator_id: str = "",
        run_id: str = "",
        source_system: str = "",
        evidence_tags: list[str] | None = None,
    ) -> dict[str, Any]:
        """Enumerate AD domain groups through a scoped, read-only NetExec LDAP operation."""
        return _post(
            api_url,
            "/ad/groups",
            build_payload(
                target,
                domain,
                username,
                password,
                nt_hash,
                mode,
                kdc_host,
                engagement_id,
                operator_id,
                run_id,
                source_system,
                evidence_tags,
            ),
        )

    @mcp.tool()
    def enumerate_domain_computers(
        target: str,
        domain: str = "",
        username: str = "",
        password: str = "",
        nt_hash: str = "",
        mode: str = "observe",
        kdc_host: str = "",
        engagement_id: str = "",
        operator_id: str = "",
        run_id: str = "",
        source_system: str = "",
        evidence_tags: list[str] | None = None,
    ) -> dict[str, Any]:
        """Enumerate AD computer accounts."""
        return _post(
            api_url,
            "/ad/computers",
            build_payload(
                target,
                domain,
                username,
                password,
                nt_hash,
                mode,
                kdc_host,
                engagement_id,
                operator_id,
                run_id,
                source_system,
                evidence_tags,
            ),
        )

    @mcp.tool()
    def enumerate_password_policy(
        target: str,
        domain: str = "",
        username: str = "",
        password: str = "",
        nt_hash: str = "",
        mode: str = "observe",
        kdc_host: str = "",
        engagement_id: str = "",
        operator_id: str = "",
        run_id: str = "",
        source_system: str = "",
        evidence_tags: list[str] | None = None,
    ) -> dict[str, Any]:
        """Read the domain password and lockout policy."""
        return _post(
            api_url,
            "/ad/password-policy",
            build_payload(
                target,
                domain,
                username,
                password,
                nt_hash,
                mode,
                kdc_host,
                engagement_id,
                operator_id,
                run_id,
                source_system,
                evidence_tags,
            ),
        )

    @mcp.tool()
    def enumerate_shares(
        target: str,
        domain: str = "",
        username: str = "",
        password: str = "",
        nt_hash: str = "",
        mode: str = "observe",
        kdc_host: str = "",
        engagement_id: str = "",
        operator_id: str = "",
        run_id: str = "",
        source_system: str = "",
        evidence_tags: list[str] | None = None,
    ) -> dict[str, Any]:
        """Enumerate SMB shares and access levels."""
        return _post(
            api_url,
            "/ad/shares",
            build_payload(
                target,
                domain,
                username,
                password,
                nt_hash,
                mode,
                kdc_host,
                engagement_id,
                operator_id,
                run_id,
                source_system,
                evidence_tags,
            ),
        )

    @mcp.tool()
    def find_asrep_roastable_accounts(
        target: str,
        domain: str = "",
        username: str = "",
        password: str = "",
        nt_hash: str = "",
        mode: str = "assess",
        kdc_host: str = "",
        engagement_id: str = "",
        operator_id: str = "",
        run_id: str = "",
        source_system: str = "",
        evidence_tags: list[str] | None = None,
    ) -> dict[str, Any]:
        """Collect AS-REP roastable account evidence in authorized scope."""
        return _post(
            api_url,
            "/ad/asrep-roastable",
            build_payload(
                target,
                domain,
                username,
                password,
                nt_hash,
                mode,
                kdc_host,
                engagement_id,
                operator_id,
                run_id,
                source_system,
                evidence_tags,
            ),
        )

    @mcp.tool()
    def find_kerberoastable_accounts(
        target: str,
        domain: str = "",
        username: str = "",
        password: str = "",
        nt_hash: str = "",
        mode: str = "assess",
        kdc_host: str = "",
        engagement_id: str = "",
        operator_id: str = "",
        run_id: str = "",
        source_system: str = "",
        evidence_tags: list[str] | None = None,
    ) -> dict[str, Any]:
        """Collect Kerberoastable account evidence in authorized scope."""
        return _post(
            api_url,
            "/ad/kerberoastable",
            build_payload(
                target,
                domain,
                username,
                password,
                nt_hash,
                mode,
                kdc_host,
                engagement_id,
                operator_id,
                run_id,
                source_system,
                evidence_tags,
            ),
        )

    @mcp.tool()
    def find_delegation_paths(
        target: str,
        domain: str = "",
        username: str = "",
        password: str = "",
        nt_hash: str = "",
        mode: str = "assess",
        kdc_host: str = "",
        engagement_id: str = "",
        operator_id: str = "",
        run_id: str = "",
        source_system: str = "",
        evidence_tags: list[str] | None = None,
    ) -> dict[str, Any]:
        """Find AD Kerberos delegation relationships."""
        return _post(
            api_url,
            "/ad/delegation",
            build_payload(
                target,
                domain,
                username,
                password,
                nt_hash,
                mode,
                kdc_host,
                engagement_id,
                operator_id,
                run_id,
                source_system,
                evidence_tags,
            ),
        )

    @mcp.tool()
    def find_admin_count_accounts(
        target: str,
        domain: str = "",
        username: str = "",
        password: str = "",
        nt_hash: str = "",
        mode: str = "assess",
        kdc_host: str = "",
        engagement_id: str = "",
        operator_id: str = "",
        run_id: str = "",
        source_system: str = "",
        evidence_tags: list[str] | None = None,
    ) -> dict[str, Any]:
        """Find accounts marked with adminCount for privileged account review."""
        return _post(
            api_url,
            "/ad/admin-count",
            build_payload(
                target,
                domain,
                username,
                password,
                nt_hash,
                mode,
                kdc_host,
                engagement_id,
                operator_id,
                run_id,
                source_system,
                evidence_tags,
            ),
        )

    @mcp.tool()
    def enumerate_adcs(
        target: str,
        domain: str = "",
        username: str = "",
        password: str = "",
        nt_hash: str = "",
        mode: str = "assess",
        kdc_host: str = "",
        engagement_id: str = "",
        operator_id: str = "",
        run_id: str = "",
        source_system: str = "",
        evidence_tags: list[str] | None = None,
    ) -> dict[str, Any]:
        """Enumerate Active Directory Certificate Services objects in authorized scope."""
        return _post(
            api_url,
            "/ad/adcs",
            build_payload(
                target,
                domain,
                username,
                password,
                nt_hash,
                mode,
                kdc_host,
                engagement_id,
                operator_id,
                run_id,
                source_system,
                evidence_tags,
            ),
        )

    @mcp.tool()
    def campaign_start(
        engagement_id: str,
        beachhead: str = "windows",
        operator: str = "",
        allow_stage: bool = False,
        graph: str = "",
        automation_root: str = "",
        seed: str = "",
        branches: str = "all",
        profile: str = "",
    ) -> dict[str, Any]:
        """Start a campaign engagement (seed ledger, set beachhead/operator/branches/profile)."""
        paths = cadre_remote_paths()
        return _post(
            api_url,
            "/campaign/start",
            {
                "engagement_id": engagement_id,
                "beachhead": beachhead,
                "operator": operator or ("linux" if paths else None),
                "allow_stage": allow_stage,
                "graph": graph or paths.get("graph"),
                "automation_root": automation_root or paths.get("automation_root"),
                "seed": seed or paths.get("seed"),
                "branches": branches,
                "profile": profile or ("autonomous" if paths else None),
            },
        )

    @mcp.tool()
    def campaign_approve(
        engagement_id: str,
        gate: str,
        note: str = "",
        beachhead: str = "windows",
        allow_stage: bool = False,
    ) -> dict[str, Any]:
        """Approve a HITL gate (dcsync|ticket|forest|persistence|acl_write|site_takeover|cloud_takeover)."""
        return _post(
            api_url,
            "/campaign/approve",
            {
                "engagement_id": engagement_id,
                "gate": gate,
                "note": note or None,
                "beachhead": beachhead,
                "allow_stage": allow_stage,
            },
        )

    @mcp.tool()
    def campaign_run_phase(
        engagement_id: str,
        beachhead: str = "windows",
        operator: str = "",
        phase: str = "0-10",
        dry_run: bool | None = None,
        stop_on_hitl: bool | None = None,
        allow_stage: bool = False,
        graph: str = "",
        automation_root: str = "",
        seed: str = "",
        branches: str = "all",
        profile: str = "",
        nodes: str = "",
        prefer_script: bool = False,
        c2_enabled: bool = False,
        c2_backend: str = "",
        c2_session_id: str = "",
        c2_endpoint: str = "",
    ) -> dict[str, Any]:
        """Run phases/branches. Omit dry_run on an ungated API to execute. CADRE fills Linux graph/seed paths."""
        paths = cadre_remote_paths()
        payload: dict[str, Any] = {
            "engagement_id": engagement_id,
            "beachhead": beachhead,
            "operator": operator or ("linux" if paths else None),
            "phase": phase,
            "dry_run": dry_run,
            "stop_on_hitl": stop_on_hitl,
            "allow_stage": allow_stage,
            "graph": graph or paths.get("graph"),
            "automation_root": automation_root or paths.get("automation_root"),
            "seed": seed or paths.get("seed"),
            "branches": branches,
            "profile": profile or ("autonomous" if paths else None),
            "nodes": nodes or None,
            "prefer_script": prefer_script or bool(paths),
        }
        if c2_enabled:
            payload["c2_enabled"] = True
        if c2_backend:
            payload["c2_backend"] = c2_backend
        if c2_session_id:
            payload["c2_session"] = c2_session_id
        if c2_endpoint:
            payload["c2_endpoint"] = c2_endpoint
        return _post(api_url, "/campaign/run_phase", payload, timeout=7200)

    @mcp.tool()
    def campaign_status(
        engagement_id: str,
        beachhead: str = "windows",
    ) -> dict[str, Any]:
        """Return engagement HITL state, ledger creds, and graph identity."""
        return _post(
            api_url,
            "/campaign/status",
            {
                "engagement_id": engagement_id,
                "beachhead": beachhead,
            },
        )

    @mcp.tool()
    def campaign_stream(
        engagement_id: str,
        stream: str,
        beachhead: str = "linux",
        dry_run: bool | None = None,
        graph: str = "",
        automation_root: str = "",
        seed: str = "",
        profile: str = "",
    ) -> dict[str, Any]:
        """Run Campaign E (phase 9) or F (phase 10) thin stream — no windows-host routing."""
        paths = cadre_remote_paths()
        return _post(
            api_url,
            "/campaign/stream",
            {
                "engagement_id": engagement_id,
                "stream": stream,
                "beachhead": beachhead,
                "dry_run": dry_run,
                "graph": graph or paths.get("graph"),
                "automation_root": automation_root or paths.get("automation_root"),
                "seed": seed or paths.get("seed"),
                "profile": profile or ("autonomous" if paths else None),
            },
            timeout=7200,
        )

    @mcp.tool()
    def campaign_teardown(
        engagement_id: str,
        execute: bool = False,
        scope: str = "",
    ) -> dict[str, Any]:
        """Inspect or execute the engagement's registered reversible teardown actions."""
        return _post(
            api_url,
            "/campaign/teardown",
            {
                "engagement_id": engagement_id,
                "execute": execute,
                "scope": scope or None,
            },
        )

    @mcp.tool()
    def campaign_graph(
        engagement_id: str = "",
        graph: str = "",
    ) -> dict[str, Any]:
        """Return the campaign graph node/edge dump with live engagement node state."""
        return _post(
            api_url,
            "/campaign/graph",
            {
                "engagement_id": engagement_id or None,
                "graph": graph or None,
            },
        )

    @mcp.tool()
    def campaign_graphs() -> dict[str, Any]:
        """List bundled campaign graph templates with metadata for cockpit selection."""
        return _get(api_url, "/campaign/graphs")

    @mcp.tool()
    def campaign_credential_reveal(
        engagement_id: str,
        name: str,
    ) -> dict[str, Any]:
        """Reveal ONE credential's raw material; every reveal is audited in state."""
        return _post(
            api_url,
            "/campaign/credential/reveal",
            {"engagement_id": engagement_id, "name": name},
        )

    @mcp.tool()
    def build_intent(
        intent: str,
        args: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Preview typed builder argv for an intent (secrets redacted). LLM must not invent argv."""
        return _post(
            api_url,
            "/builders/preview",
            {"intent": intent, "args": args or {}},
        )

    @mcp.tool()
    def execute_intent(
        intent: str,
        args: dict[str, Any] | None = None,
        mode: str = "validate",
    ) -> dict[str, Any]:
        """Execute a typed builder intent. Requires ungated/high-risk API plus in-scope host and domain."""
        return _post(
            api_url,
            "/builders/execute",
            {"intent": intent, "args": args or {}, "mode": mode},
        )

    @mcp.tool()
    def bloodhound_query(
        cypher_query: str,
        limit: int = 50,
    ) -> dict[str, Any]:
        """UNAVAILABLE (returns 501): RedStrike ships no BloodHound/Neo4j connector.

        Kept for API-shape compatibility; use sharphound collection intents and
        the /ad/* routes instead, or query BloodHound's own Neo4j directly."""
        return _post(
            api_url,
            "/bloodhound/query",
            {"query": cypher_query, "limit": limit},
        )

    @mcp.tool()
    def recommend_next_steps(
        engagement_id: str,
        objective: str = "Domain Admins",
        limit: int = 3,
        graph: str = "",
    ) -> dict[str, Any]:
        """Rank the engagement's next best actions from its real state.

        Every entry is derived from the campaign graph, the credential ledger,
        and `state.completed_nodes` (nodes already verified are excluded;
        missing-credential nodes are flagged non-actionable)."""
        payload: dict[str, Any] = {
            "engagement_id": engagement_id,
            "objective": objective,
            "limit": limit,
        }
        if graph:
            payload["graph"] = graph
        return _post(api_url, "/campaign/recommend", payload)

    @mcp.tool()
    def c2_list_sessions(
        backend: str = "sliver",
        endpoint: str = "",
    ) -> dict[str, Any]:
        """List active C2 sessions/beacons (sliver, meridian, mythic, havoc, adaptix)."""
        return _post(
            api_url,
            "/c2/sessions",
            {"backend": backend, "endpoint": endpoint or None},
        )

    @mcp.tool()
    def c2_execute_assembly(
        session_id: str,
        assembly: str,
        args: list[str] | None = None,
        backend: str = "sliver",
        endpoint: str = "",
        timeout_seconds: int = 120,
    ) -> dict[str, Any]:
        """Execute a .NET assembly in-memory inside the remote C2 implant session."""
        return _post(
            api_url,
            "/c2/execute-assembly",
            {
                "session_id": session_id,
                "assembly": assembly,
                "args": args or [],
                "backend": backend,
                "endpoint": endpoint or None,
                "timeout_seconds": timeout_seconds,
            },
            timeout=timeout_seconds + 30,
        )

    @mcp.tool()
    def c2_shell(
        session_id: str,
        command: str,
        backend: str = "sliver",
        endpoint: str = "",
        timeout_seconds: int = 60,
    ) -> dict[str, Any]:
        """Execute a remote shell command inside the C2 implant session context."""
        return _post(
            api_url,
            "/c2/shell",
            {
                "session_id": session_id,
                "command": command,
                "backend": backend,
                "endpoint": endpoint or None,
                "timeout_seconds": timeout_seconds,
            },
            timeout=timeout_seconds + 30,
        )

    @mcp.tool()
    def c2_psexec(
        session_id: str,
        target: str,
        service_name: str = "RedStrikeSvc",
        bin_path: str = "",
        backend: str = "sliver",
        endpoint: str = "",
        timeout_seconds: int = 120,
    ) -> dict[str, Any]:
        """PsExec lateral movement from an active C2 implant session."""
        return _post(
            api_url,
            "/c2/psexec",
            {
                "session_id": session_id,
                "target": target,
                "service_name": service_name,
                "bin_path": bin_path,
                "backend": backend,
                "endpoint": endpoint or None,
                "timeout_seconds": timeout_seconds,
            },
            timeout=timeout_seconds + 30,
        )

    # --- C2Stack Flight Control surface (fleet, probe, builds, staging) ---
    @mcp.tool()
    def c2_stack_status(endpoint: str = "") -> dict[str, Any]:
        """C2Stack service health: containers, published ports, redirector prefixes."""
        return _post(api_url, "/c2/stack/status", {"endpoint": endpoint or None})

    @mcp.tool()
    def c2_stack_sessions(backend: str = "", endpoint: str = "") -> dict[str, Any]:
        """Unified live fleet across all C2Stack frameworks (meridian/mythic/havoc/adaptix/sliver).

        Use this to discover session ids before tasking; per-backend errors are
        reported in `backends` rather than dropped."""
        return _post(
            api_url,
            "/c2/stack/sessions",
            {"backend": backend or None, "endpoint": endpoint or None},
            timeout=120,
        )

    @mcp.tool()
    def c2_stack_task(
        backend: str,
        session_id: str,
        command: str,
        wait: int = 25,
        callback_id: int | None = None,
        endpoint: str = "",
        task_command: str = "",
        params: Any = None,
    ) -> dict[str, Any]:
        """Task ANY framework session through the C2Stack portal (framework-native syntax).

        havoc/meridian/adaptix/sliver take their own command vocabularies (see
        the stack catalogues); mythic `shell` takes a raw command line."""
        payload: dict[str, Any] = {
            "backend": backend,
            "session_id": session_id,
            "command": command,
            "wait": wait,
            "endpoint": endpoint or None,
        }
        if callback_id is not None:
            payload["callback_id"] = callback_id
        if task_command:
            payload["task_command"] = task_command
        if params is not None:
            payload["params"] = params
        return _post(api_url, "/c2/stack/task", payload, timeout=wait + 90)

    @mcp.tool()
    def c2_stack_capabilities(endpoint: str = "") -> dict[str, Any]:
        """Live C2Stack capability probe per framework."""
        return _post(
            api_url,
            "/c2/stack/capabilities",
            {"endpoint": endpoint or None},
            timeout=120,
        )

    @mcp.tool()
    def c2_stack_catalogues(backend: str = "", endpoint: str = "") -> dict[str, Any]:
        """Per-framework C2Stack tasking vocabulary (optional backend filter)."""
        return _post(
            api_url,
            "/c2/stack/catalogues",
            {"backend": backend or None, "endpoint": endpoint or None},
        )

    @mcp.tool()
    def job_create(
        action: str,
        target: str,
        domain: str = "",
        username: str = "",
        password: str = "",
        nt_hash: str = "",
        mode: str = "observe",
        engagement_id: str = "",
    ) -> dict[str, Any]:
        """Create an asynchronous AD assessment job."""
        return _post(
            api_url,
            "/jobs",
            {
                "action": action,
                "request": {
                    "target": target,
                    "domain": domain or None,
                    "username": username or None,
                    "password": password or None,
                    "nt_hash": nt_hash or None,
                    "mode": mode,
                    "engagement_id": engagement_id or None,
                },
            },
        )

    @mcp.tool()
    def job_status(job_id: str) -> dict[str, Any]:
        """Fetch the status/result of an asynchronous AD assessment job."""
        quoted_job_id = quote(str(job_id), safe="")
        return _get(api_url, f"/jobs/{quoted_job_id}")

    @mcp.tool()
    def c2_build_payload(
        backend: str,
        out: str = "",
        kind: str = "session",
        c2_url: str = "",
        arch: str = "amd64",
        listener: str = "",
        output_type: str = "WinExe",
        filename: str = "",
        endpoint: str = "",
    ) -> dict[str, Any]:
        """Build a payload/implant server-side via C2Stack (sliver|havoc|adaptix|mythic).

        sliver returns a container path (+ docker cp retrieve line); havoc and
        adaptix return the built bytes (written to `out` on the API host, plus
        base64 in `payload_b64`); mythic queues an async build and returns its
        uuid for polling via c2_stack_status-style build status."""
        return _post(
            api_url,
            "/c2/stack/build",
            {
                "backend": backend,
                "out": out or None,
                "kind": kind,
                "c2_url": c2_url or None,
                "arch": arch,
                "listener": listener or None,
                "output_type": output_type,
                "filename": filename or None,
                "endpoint": endpoint or None,
            },
            timeout=660,
        )

    @mcp.tool()
    def c2_stage_file(
        path: str = "",
        content_b64: str = "",
        filename: str = "",
        endpoint: str = "",
    ) -> dict[str, Any]:
        """Stage a file in Mythic (agent_file_id) for assembly/COFF/PE tasking."""
        return _post(
            api_url,
            "/c2/stack/stage",
            {
                "path": path or None,
                "content_b64": content_b64 or None,
                "filename": filename or None,
                "endpoint": endpoint or None,
            },
            timeout=180,
        )

    @mcp.tool()
    def c2_probe_redirector(
        url_path: str = "/",
        headers_json: str = "",
        method: str = "GET",
        endpoint: str = "",
    ) -> dict[str, Any]:
        """Probe the C2Stack redirector: verdict decoy | backend | backend_down | unreachable."""
        import json as _json

        headers: dict[str, Any] = {}
        if headers_json:
            try:
                headers = _json.loads(headers_json)
            except ValueError:
                return {"ok": False, "error": "headers_json must be a JSON object"}
        return _post(
            api_url,
            "/c2/stack/probe",
            {"url_path": url_path, "headers": headers, "method": method, "endpoint": endpoint or None},
            timeout=60,
        )

    return mcp


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the RedStrike MCP server")
    parser.add_argument("--api", default="http://127.0.0.1:8890", help="RedStrike API URL")
    parser.add_argument(
        "--api-key",
        default=os.environ.get("REDSTRIKE_API_KEY"),
        help="Optional API key for authenticated API endpoints (env: REDSTRIKE_API_KEY)",
    )
    args = parser.parse_args()
    create_mcp(args.api, api_key=args.api_key).run()


if __name__ == "__main__":
    main()
