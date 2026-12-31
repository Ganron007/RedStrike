from __future__ import annotations

import argparse
import hmac
import ipaddress
import os
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from redstrike import __version__
from redstrike.ad.service import ActiveDirectoryAssessmentService
from redstrike.api.campaign import (
    C2ExecuteAssemblyRequest,
    C2ListSessionsRequest,
    C2PsExecRequest,
    C2ShellRequest,
    C2StackBuildRequest,
    C2StackProbeRequest,
    C2StackRequest,
    C2StackSessionsRequest,
    C2StackStageRequest,
    C2StackTaskRequest,
    CampaignApproveRequest,
    CampaignGraphRequest,
    CampaignRunRequest,
    CampaignStartRequest,
    CampaignStatusRequest,
    CampaignStreamRequest,
    CampaignTeardownRequest,
    CredentialRevealRequest,
    IntentExecuteRequest,
    IntentPreviewRequest,
    c2_execute_assembly,
    c2_list_sessions,
    c2_psexec,
    c2_shell,
    c2_stack_build,
    c2_stack_capabilities,
    c2_stack_catalogues,
    c2_stack_probe,
    c2_stack_sessions,
    c2_stack_stage,
    c2_stack_status,
    c2_stack_task,
    campaign_approve,
    campaign_credential_reveal,
    campaign_graph,
    campaign_list_graphs,
    campaign_recommend,
    campaign_run_phase,
    campaign_start,
    campaign_status,
    campaign_stream,
    campaign_teardown,
    intent_execute,
    intent_preview,
)
from redstrike.api.jobs import ALLOWED_JOB_ACTIONS, Job, JobRequest, JobStore
from redstrike.core.audit import audit_event
from redstrike.core.config import RuntimeConfig
from redstrike.core.errors import GuardrailViolationError, RateLimitExceededError
from redstrike.core.models import ADRequest, OperationResponse
from redstrike.core.policy import (
    DEFAULT_API_PROFILE,
    POLICY_PROFILES,
    PROFILE_ALIASES,
    apply_ungated_overrides,
    load_scope_policy,
    resolve_profile_name,
)
from redstrike.core.runner import CommandRunner
from redstrike.runtime.hitl import hitl_required


class BloodhoundQueryRequest(BaseModel):
    query: str
    limit: int = 50


class CampaignRecommendRequest(BaseModel):
    engagement_id: str = "demo"
    objective: str = "Domain Admins"
    graph: str | None = None
    limit: int = 3


def _is_loopback_host(host: str | None) -> bool:
    if not host:
        return False
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _trusted_c2_endpoint(backend: str, requested: str | None) -> str:
    """Bind served API adapters to operator configuration, never request input."""
    from redstrike.c2 import configured_c2_endpoint

    # Auto-selection queries C2Stack's fleet endpoint before the backend is
    # known, so its only trusted endpoint is the configured portal URL.
    if backend == "auto":
        backend = "havoc"
    try:
        configured = configured_c2_endpoint(backend)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if requested:
        if backend == "meridian":
            matches = requested == configured
        else:
            matches = requested.rstrip("/") == configured.rstrip("/")
        if not matches:
            raise HTTPException(
                status_code=403,
                detail=(
                    "C2 endpoints are server-configured; set the backend endpoint "
                    "in the RedStrike API environment"
                ),
            )
    return configured


def _trusted_stack_endpoint(requested: str | None) -> str:
    return _trusted_c2_endpoint("havoc", requested)


def _api_c2_file_path(requested: str, *, must_exist: bool) -> str:
    """Constrain API-side C2 file reads/writes to an operator-approved root."""
    configured_root = os.environ.get("REDSTRIKE_API_C2_FILE_ROOT", "").strip()
    if not configured_root:
        raise HTTPException(
            status_code=403,
            detail=(
                "Server-side C2 file paths are disabled; configure "
                "REDSTRIKE_API_C2_FILE_ROOT or send file content directly"
            ),
        )
    try:
        root = Path(configured_root).resolve(strict=True)
    except OSError as exc:
        raise HTTPException(
            status_code=503, detail="Configured C2 file root is unavailable"
        ) from exc
    if not root.is_dir():
        raise HTTPException(status_code=503, detail="Configured C2 file root is not a directory")

    candidate = Path(requested)
    if not candidate.is_absolute():
        candidate = root / candidate
    try:
        resolved = candidate.resolve(strict=must_exist)
    except OSError as exc:
        raise HTTPException(status_code=404, detail="Requested C2 file path is unavailable") from exc
    if resolved == root or not resolved.is_relative_to(root):
        raise HTTPException(
            status_code=403, detail="C2 file path must remain inside REDSTRIKE_API_C2_FILE_ROOT"
        )
    if must_exist and not resolved.is_file():
        raise HTTPException(status_code=404, detail="Requested C2 staging path is not a file")
    if not must_exist and not resolved.parent.is_dir():
        raise HTTPException(status_code=404, detail="C2 output directory is unavailable")
    return str(resolved)


class _BodyTooLarge(Exception):
    """Internal marker: the streaming body guard tripped."""


_DEFAULT_MAX_BODY_BYTES = 5 * 1024 * 1024


def max_body_bytes() -> int:
    """Request-body cap in bytes (REDSTRIKE_MAX_BODY_BYTES, 0 disables)."""
    raw = os.environ.get("REDSTRIKE_MAX_BODY_BYTES", "").strip()
    if not raw:
        return _DEFAULT_MAX_BODY_BYTES
    try:
        return max(0, int(raw))
    except ValueError:
        return _DEFAULT_MAX_BODY_BYTES


def _caller_is_remote(http_request: Request) -> bool:
    """True when the caller must authenticate / be rate-limited.

    A loopback peer is trusted ONLY when it presents no proxy headers: a
    reverse proxy on 127.0.0.1 would otherwise make every remote caller look
    local, bypassing both the API key and the rate limiter. Operators behind a
    trusted local proxy can opt in with ``REDSTRIKE_TRUST_PROXY=1``.
    """
    client_host = http_request.client.host if http_request.client else None
    if not _is_loopback_host(client_host):
        return True
    if os.environ.get("REDSTRIKE_TRUST_PROXY", "").strip().lower() in {"1", "true", "yes"}:
        return False
    return any(
        http_request.headers.get(header)
        for header in ("x-forwarded-for", "forwarded", "x-real-ip")
    )


class RateLimiter:
    """In-memory sliding-window rate limiter keyed by caller + path.

    Intended for non-local API usage. Loopback callers are exempt in the
    route handler, so local testing is never throttled by default.

    State is per-process only (see B3) and bounded: empty keys are pruned and
    the number of distinct keys is capped by `max_keys` to avoid unbounded
    memory growth.
    """

    def __init__(
        self,
        max_requests: int,
        window_seconds: float,
        max_keys: int = 10000,
        shared_path: str | None = None,
    ) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.max_keys = max(1, max_keys)
        self._lock = threading.Lock()
        self._hits: dict[str, list[float]] = {}
        # Shared SQLite window (set with REDSTRIKE_RATE_LIMIT_DB / create_app):
        # one budget across uvicorn workers and restarts.
        self._shared = None
        if shared_path:
            from redstrike.api.ratelimit import SqliteRateWindow

            self._shared = SqliteRateWindow(shared_path)

    def check(self, key: str) -> None:
        if self.max_requests <= 0 or self.window_seconds <= 0:
            return
        if self._shared is not None:
            self._shared.check(key, self.max_requests, self.window_seconds)
            return
        now = time.monotonic()
        with self._lock:
            timestamps = self._hits.get(key, [])
            cutoff = now - self.window_seconds
            timestamps = [stamp for stamp in timestamps if stamp > cutoff]
            if len(timestamps) >= self.max_requests:
                retry_after = max(0.0, self.window_seconds - (now - timestamps[0]))
                raise RateLimitExceededError(
                    f"Rate limit exceeded for '{key}': {self.max_requests} requests per "
                    f"{self.window_seconds:g}s. Retry after {retry_after:.1f}s"
                )
            timestamps.append(now)
            self._hits[key] = timestamps
            if len(self._hits) > self.max_keys:
                # Drop the oldest key to stay within the cap.
                self._hits.pop(next(iter(self._hits)), None)


def create_app(
    scope_path: str | None = None,
    api_key: str | None = None,
    profile: str | None = DEFAULT_API_PROFILE,
    ungated: bool = False,
    rate_limit_db: str | None = None,
) -> FastAPI:
    config = RuntimeConfig.from_env(
        api_key=api_key,
        rate_limit_db=rate_limit_db,
        ungated=True if ungated else None,
    )
    effective_api_key = config.api_key
    resolved = resolve_profile_name(profile) or DEFAULT_API_PROFILE
    if config.ungated:
        resolved = "lab-ungated"
    policy = load_scope_policy(scope_path, profile=resolved)
    if config.ungated or policy.ungated:
        apply_ungated_overrides(policy)
        if not scope_path:
            raise ValueError(
                "--ungated / lab-ungated requires --scope with non-empty "
                "allowed_targets and allowed_domains"
            )
        policy.require_scope_ready()
    service = ActiveDirectoryAssessmentService(policy)
    shared_window = config.rate_limit_db
    if shared_window:
        limiter = RateLimiter(
            policy.rate_limit_requests,
            policy.rate_limit_window_seconds,
            shared_path=shared_window,
        )
    else:
        limiter = RateLimiter(policy.rate_limit_requests, policy.rate_limit_window_seconds)
    job_store = JobStore()
    runner = CommandRunner()
    app = FastAPI(
        title="RedStrike",
        version=__version__,
        description="Policy-aware AD assessment service for authorized testing",
    )
    app.state.policy = policy
    app.state.ungated = bool(policy.ungated)
    app.state.config = config

    @app.exception_handler(HTTPException)
    async def http_exception_handler(
        http_request: Request, exc: HTTPException
    ) -> JSONResponse:
        event_name = {401: "auth_denied", 403: "scope_denied", 429: "rate_limited"}.get(
            exc.status_code
        )
        if event_name:
            client_host = http_request.client.host if http_request.client else None
            audit_event(
                event_name,
                status_code=exc.status_code,
                method=http_request.method,
                route=http_request.url.path,
                caller=client_host or "unknown",
                detail=str(exc.detail),
            )
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail},
            headers=getattr(exc, "headers", None),
        )

    @app.exception_handler(RateLimitExceededError)
    async def rate_limit_handler(
        http_request: Request, exc: RateLimitExceededError
    ) -> JSONResponse:
        client_host = http_request.client.host if http_request.client else None
        audit_event(
            "rate_limited",
            status_code=429,
            kind="rate_limit",
            method=http_request.method,
            route=http_request.url.path,
            caller=client_host or "unknown",
            detail=str(exc),
        )
        return JSONResponse(status_code=429, content={"detail": str(exc)})

    @app.exception_handler(GuardrailViolationError)
    async def guardrail_handler(
        http_request: Request, exc: GuardrailViolationError
    ) -> JSONResponse:
        client_host = http_request.client.host if http_request.client else None
        audit_event(
            "rate_limited",
            status_code=429,
            kind="guardrail",
            method=http_request.method,
            route=http_request.url.path,
            caller=client_host or "unknown",
            detail=str(exc),
        )
        return JSONResponse(status_code=429, content={"detail": str(exc)})

    @app.middleware("http")
    async def limit_request_body(request: Request, call_next):
        """Reject oversized request bodies (413).

        Content-Length is checked up front; chunked bodies are counted while
        streaming. Cap: REDSTRIKE_MAX_BODY_BYTES (bytes, 0 disables; default
        5 MiB — staging large payloads belongs in the CLI/C2Stack, not here).
        """
        limit = max_body_bytes()
        if limit > 0:
            declared = request.headers.get("content-length")
            if declared and declared.isdigit() and int(declared) > limit:
                return JSONResponse(
                    status_code=413,
                    content={"detail": f"request body exceeds {limit} bytes"},
                )
            received = 0
            original_receive = request._receive    # starlette exposes no public hook for this

            async def guarded_receive():
                nonlocal received
                message = await original_receive()
                if message.get("type") == "http.request":
                    received += len(message.get("body", b""))
                    if received > limit:
                        raise _BodyTooLarge()
                return message

            request._receive = guarded_receive
        try:
            return await call_next(request)
        except _BodyTooLarge:
            return JSONResponse(
                status_code=413,
                content={"detail": f"request body exceeds {limit} bytes"},
            )

    @app.middleware("http")
    async def set_browser_security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=(), payment=()",
        )
        if request.url.path == "/ui" or request.url.path.startswith("/ui/"):
            response.headers.setdefault(
                "Content-Security-Policy",
                "default-src 'self'; base-uri 'self'; object-src 'none'; "
                "frame-ancestors 'none'; form-action 'self'; script-src 'self'; "
                "style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
                "font-src 'self' data:; connect-src 'self' http: https: ws: wss:",
            )
        return response

    @app.get("/health")
    def health() -> dict[str, object]:
        return {
            "status": "ok",
            "version": __version__,
            "allowed_modes": [mode.value for mode in policy.allowed_modes],
            "allowed_targets": policy.allowed_targets,
            "allowed_domains": policy.allowed_domains,
            "policy_profile": resolved,
            "ungated": policy.ungated,
            "require_scope": policy.require_scope,
            "allow_high_risk": policy.allow_high_risk,
            "hitl_required": hitl_required(resolved, policy=policy),
            "guardrails": {
                "max_concurrent_per_target": policy.max_concurrent_per_target,
                "max_concurrent_per_domain": policy.max_concurrent_per_domain,
                "cooldown_seconds_per_target": policy.cooldown_seconds_per_target,
                "cooldown_seconds_per_domain": policy.cooldown_seconds_per_domain,
            },
            "rate_limit": {
                "requests": policy.rate_limit_requests,
                "window_seconds": policy.rate_limit_window_seconds,
            },
        }

    def _require_auth(http_request: Request, x_api_key: str | None) -> None:
        """Remote callers must authenticate and are rate-limited on every protected route.

        Direct-loopback callers (without proxy headers) are trusted and exempt
        from the remote rate limit. Applied to EVERY protected route (AD, jobs,
        campaign, builders, C2) so a remote caller cannot bypass auth or
        throttle limits by selecting an unprotected route.
        """
        if not _caller_is_remote(http_request):
            return
        if effective_api_key and (
            not x_api_key or not hmac.compare_digest(x_api_key, effective_api_key)
        ):
            raise HTTPException(status_code=401, detail="Invalid or missing API key")
        client_host = http_request.client.host if http_request.client else None
        caller = x_api_key or client_host or "anonymous"
        limiter.check(f"{caller}|{http_request.url.path}")

    def bind(path: str, handler: Callable[[ADRequest], OperationResponse]) -> None:
        @app.post(path)
        def route(
            request: ADRequest,
            http_request: Request,
            x_api_key: str | None = Header(default=None, alias="X-API-Key"),
        ) -> OperationResponse:
            _require_auth(http_request, x_api_key)

            try:
                return handler(request)
            except PermissionError as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc
            except (GuardrailViolationError, RateLimitExceededError):
                raise
            except FileNotFoundError as exc:
                raise HTTPException(status_code=503, detail=str(exc)) from exc
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
            except Exception as exc:
                raise HTTPException(status_code=500, detail="Unhandled service error") from exc

    bind("/ad/users", service.domain_users)
    bind("/ad/groups", service.domain_groups)
    bind("/ad/computers", service.domain_computers)
    bind("/ad/password-policy", service.password_policy)
    bind("/ad/shares", service.shares)
    bind("/ad/asrep-roastable", service.asrep_roastable)
    bind("/ad/kerberoastable", service.kerberoastable)
    bind("/ad/delegation", service.delegation)
    bind("/ad/admin-count", service.admin_count)
    bind("/ad/adcs", service.adcs_enum)

    @app.post("/jobs", response_model=Job)
    def create_job(
        payload: JobRequest,
        http_request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> Job:
        _require_auth(http_request, x_api_key)
        action = payload.action
        if action not in ALLOWED_JOB_ACTIONS or not hasattr(service, action):
            raise HTTPException(status_code=422, detail=f"Unknown or disallowed action '{action}'")

        def worker(request: ADRequest) -> OperationResponse:
            return getattr(service, action)(request)

        return job_store.create(action, payload.request, worker)

    @app.get("/jobs/{job_id}", response_model=Job)
    def get_job(
        job_id: str,
        http_request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> Job:
        _require_auth(http_request, x_api_key)
        job = job_store.get(job_id)
        if job is None:
            raise HTTPException(status_code=404, detail="Job not found")
        return job

    @app.post("/campaign/start")
    def campaign_start_route(
        payload: CampaignStartRequest,
        http_request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> dict[str, object]:
        _require_auth(http_request, x_api_key)
        try:
            return campaign_start(payload, policy=policy)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/campaign/approve")
    def campaign_approve_route(
        payload: CampaignApproveRequest,
        http_request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> dict[str, object]:
        _require_auth(http_request, x_api_key)
        try:
            return campaign_approve(payload)
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/campaign/run_phase")
    def campaign_run_phase_route(
        payload: CampaignRunRequest,
        http_request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> dict[str, object]:
        _require_auth(http_request, x_api_key)
        try:
            endpoint = _trusted_c2_endpoint(payload.c2_backend, payload.c2_endpoint)
            run_payload = payload.model_copy(update={"c2_endpoint": endpoint})
            return campaign_run_phase(run_payload, ungated=bool(policy.ungated), policy=policy)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    @app.post("/campaign/status")
    def campaign_status_route(
        payload: CampaignStatusRequest,
        http_request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> dict[str, object]:
        _require_auth(http_request, x_api_key)
        try:
            return campaign_status(payload)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/campaign/graph")
    def campaign_graph_route(
        payload: CampaignGraphRequest,
        http_request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> dict[str, object]:
        _require_auth(http_request, x_api_key)
        try:
            return campaign_graph(payload)
        except (ValueError, KeyError, TypeError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/campaign/graphs")
    def campaign_graphs_route(
        http_request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> dict[str, object]:
        _require_auth(http_request, x_api_key)
        return campaign_list_graphs()

    @app.post("/campaign/teardown")
    def campaign_teardown_route(
        payload: CampaignTeardownRequest,
        http_request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> dict[str, object]:
        _require_auth(http_request, x_api_key)
        try:
            return campaign_teardown(payload, policy=policy)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.get("/topology")
    def api_topology_route(
        http_request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> dict[str, object]:
        _require_auth(http_request, x_api_key)
        from redstrike.cli.check import topology

        return topology()

    @app.post("/campaign/credential/reveal")
    def campaign_credential_reveal_route(
        payload: CredentialRevealRequest,
        http_request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> dict[str, object]:
        _require_auth(http_request, x_api_key)
        try:
            return campaign_credential_reveal(payload)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/campaign/events/{engagement_id}")
    def campaign_events_route(
        engagement_id: str,
        http_request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
        follow_seconds: int = 300,
    ) -> Any:
        _require_auth(http_request, x_api_key)
        from redstrike.api.campaign import campaign_events

        try:
            generator = campaign_events(
                engagement_id, follow_seconds=min(max(follow_seconds, 1), 3600)
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        from fastapi.responses import StreamingResponse

        return StreamingResponse(generator, media_type="text/event-stream")

    @app.post("/campaign/stream")
    def campaign_stream_route(
        payload: CampaignStreamRequest,
        http_request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> dict[str, object]:
        _require_auth(http_request, x_api_key)
        try:
            return campaign_stream(payload, ungated=bool(policy.ungated), policy=policy)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    @app.post("/builders/preview")
    def builders_preview_route(
        payload: IntentPreviewRequest,
        http_request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> dict[str, object]:
        _require_auth(http_request, x_api_key)
        try:
            return intent_preview(payload)
        except (ValueError, KeyError, TypeError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/builders/execute")
    def builders_execute_route(
        payload: IntentExecuteRequest,
        http_request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> dict[str, object]:
        _require_auth(http_request, x_api_key)
        try:
            return intent_execute(payload, policy=policy, runner=runner)
        except PermissionError as extra:
            raise HTTPException(status_code=403, detail=str(extra)) from extra
        except (ValueError, KeyError, TypeError) as extra:
            raise HTTPException(status_code=422, detail=str(extra)) from extra
        except FileNotFoundError as extra:
            raise HTTPException(status_code=503, detail=str(extra)) from extra

    @app.post("/bloodhound/query")
    def bloodhound_query_route(
        payload: BloodhoundQueryRequest,
        http_request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> dict[str, object]:
        _require_auth(http_request, x_api_key)
        # Honest 501: no BloodHound/Neo4j connector ships with RedStrike. The
        # previous response was a hardcoded mock — an LLM agent could act on
        # fabricated edges. Use /ad/* collection or import collector output.
        raise HTTPException(
            status_code=501,
            detail=(
                "bloodhound/query is not implemented: RedStrike has no BloodHound/Neo4j "
                "connector. Collect with the sharphound intents and query /ad/*, or run "
                "BloodHound itself against Neo4j."
            ),
        )

    @app.post("/campaign/recommend")
    def campaign_recommend_route(
        payload: CampaignRecommendRequest,
        http_request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> dict[str, object]:
        _require_auth(http_request, x_api_key)
        try:
            return campaign_recommend(payload)
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except (ValueError, KeyError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/c2/sessions")
    def api_c2_sessions(
        payload: C2ListSessionsRequest,
        http_request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> dict[str, object]:
        _require_auth(http_request, x_api_key)
        endpoint = _trusted_c2_endpoint(payload.backend, payload.endpoint)
        return c2_list_sessions(payload.model_copy(update={"endpoint": endpoint}))

    def _assert_c2_allowed(target: str | None = None, *, is_high_risk: bool = False) -> None:
        if not (policy.allowed_targets or policy.allowed_domains or policy.require_scope):
            raise HTTPException(
                status_code=403,
                detail="Direct C2 tasking requires an explicit target scope policy",
            )
        if target:
            try:
                policy.assert_target_in_scope(target)
            except PermissionError as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc
        if is_high_risk and not policy.allow_high_risk:
            raise HTTPException(
                status_code=403,
                detail="High-risk C2 operation forbidden by current scope policy (allow_high_risk=false)",
            )
        if hitl_required("autonomous" if policy.ungated else "gated", policy=policy):
            audit_event(
                "hitl_blocked",
                route="/c2/direct",
                gate="direct_c2",
                reason="explicitly ungated server profile required",
            )
            raise HTTPException(
                status_code=403,
                detail=(
                    "Direct C2 tasking requires an explicitly ungated server profile; "
                    "the standalone gated API cannot collect per-command HITL approval"
                ),
            )

    def _assert_c2_session_in_scope(
        hostname: str, *, remote_address: str | None = None
    ) -> None:
        """Authorize the host selected by session_id, not a caller-supplied label."""
        candidates = [hostname, remote_address]
        session_host = next(
            (
                str(candidate).strip()
                for candidate in candidates
                if candidate
                and str(candidate).strip()
                and str(candidate).strip().casefold() not in {"?", "unknown", "n/a"}
            ),
            "",
        )
        if not session_host:
            raise HTTPException(
                status_code=403,
                detail="C2 session has no verifiable host identity; refusing tasking",
            )
        try:
            policy.assert_target_in_scope(session_host)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    def _resolve_direct_c2_session(backend: str, session_id: str, endpoint: str | None):
        """Return one live, backend-bound session and its verified host identity."""
        from redstrike.c2 import get_c2_client

        try:
            client = get_c2_client(backend, endpoint=endpoint)
            sessions = client.list_sessions()
        except Exception as exc:
            raise HTTPException(
                status_code=503, detail="Unable to verify the requested C2 session"
            ) from exc
        if getattr(client, "last_error", None):
            raise HTTPException(
                status_code=503, detail="Unable to verify the requested C2 session"
            )
        matches = [
            session
            for session in sessions
            if str(getattr(session, "id", "")) == session_id
            and str(getattr(getattr(session, "backend", ""), "value", getattr(session, "backend", "")))
            == backend
            and getattr(session, "is_alive", False) is True
        ]
        if len(matches) != 1:
            raise HTTPException(
                status_code=403,
                detail="Requested C2 session is missing, inactive, ambiguous, or belongs to another backend",
            )
        session = matches[0]
        return client, str(getattr(session, "hostname", "") or ""), getattr(
            session, "remote_address", None
        )

    def _resolve_stack_c2_session(backend: str, session_id: str, endpoint: str | None):
        """Resolve a task session from C2Stack's unified fleet endpoint."""
        from redstrike.c2.stack import C2StackClient

        client = C2StackClient(endpoint=endpoint)
        try:
            fleet = client.sessions(backend=backend)
        except Exception as exc:
            raise HTTPException(
                status_code=503, detail="Unable to verify the requested C2Stack session"
            ) from exc
        health = (fleet.get("backends") or {}).get(backend, {}) if isinstance(fleet, dict) else {}
        if not isinstance(fleet, dict) or health.get("ok") is not True:
            raise HTTPException(
                status_code=503, detail="Unable to verify the requested C2Stack session"
            )
        sessions = fleet.get("sessions")
        if not isinstance(sessions, list):
            raise HTTPException(
                status_code=503, detail="Unable to verify the requested C2Stack session"
            )
        matches = [
            session
            for session in sessions
            if isinstance(session, dict)
            and str(session.get("id", "")) == session_id
            and session.get("backend") == backend
            and session.get("is_alive") is True
        ]
        if len(matches) != 1:
            raise HTTPException(
                status_code=403,
                detail="Requested C2Stack session is missing, inactive, or ambiguous",
            )
        session = matches[0]
        return client, str(session.get("hostname") or ""), session.get("remote_address")

    @app.post("/c2/execute-assembly")
    def api_c2_execute_assembly(
        payload: C2ExecuteAssemblyRequest,
        http_request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> dict[str, object]:
        _require_auth(http_request, x_api_key)
        _assert_c2_allowed(payload.target, is_high_risk=True)
        endpoint = _trusted_c2_endpoint(payload.backend, payload.endpoint)
        client, hostname, remote_address = _resolve_direct_c2_session(
            payload.backend, payload.session_id, endpoint
        )
        _assert_c2_session_in_scope(hostname, remote_address=remote_address)
        if payload.backend in {"sliver", "mythic"}:
            payload = payload.model_copy(
                update={"assembly": _api_c2_file_path(payload.assembly, must_exist=True)}
            )
        return c2_execute_assembly(payload, client=client)

    @app.post("/c2/shell")
    def api_c2_shell(
        payload: C2ShellRequest,
        http_request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> dict[str, object]:
        _require_auth(http_request, x_api_key)
        _assert_c2_allowed(payload.target, is_high_risk=True)
        endpoint = _trusted_c2_endpoint(payload.backend, payload.endpoint)
        client, hostname, remote_address = _resolve_direct_c2_session(
            payload.backend, payload.session_id, endpoint
        )
        _assert_c2_session_in_scope(hostname, remote_address=remote_address)
        return c2_shell(payload, client=client)

    @app.post("/c2/psexec")
    def api_c2_psexec(
        payload: C2PsExecRequest,
        http_request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> dict[str, object]:
        _require_auth(http_request, x_api_key)
        _assert_c2_allowed(payload.target, is_high_risk=True)
        endpoint = _trusted_c2_endpoint(payload.backend, payload.endpoint)
        client, hostname, remote_address = _resolve_direct_c2_session(
            payload.backend, payload.session_id, endpoint
        )
        _assert_c2_session_in_scope(hostname, remote_address=remote_address)
        return c2_psexec(payload, client=client)

    # --- C2Stack Flight Control surface (fleet, probe, builds, staging) ---
    @app.post("/c2/stack/status")
    def api_c2_stack_status(
        payload: C2StackRequest,
        http_request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> dict[str, object]:
        _require_auth(http_request, x_api_key)
        endpoint = _trusted_stack_endpoint(payload.endpoint)
        return c2_stack_status(payload.model_copy(update={"endpoint": endpoint}))

    @app.post("/c2/stack/sessions")
    def api_c2_stack_sessions(
        payload: C2StackSessionsRequest,
        http_request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> dict[str, object]:
        _require_auth(http_request, x_api_key)
        endpoint = _trusted_stack_endpoint(payload.endpoint)
        return c2_stack_sessions(payload.model_copy(update={"endpoint": endpoint}))

    @app.post("/c2/stack/capabilities")
    def api_c2_stack_capabilities(
        payload: C2StackRequest,
        http_request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> dict[str, object]:
        _require_auth(http_request, x_api_key)
        endpoint = _trusted_stack_endpoint(payload.endpoint)
        return c2_stack_capabilities(payload.model_copy(update={"endpoint": endpoint}))

    @app.post("/c2/stack/catalogues")
    def api_c2_stack_catalogues(
        payload: C2StackSessionsRequest,
        http_request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> dict[str, object]:
        _require_auth(http_request, x_api_key)
        endpoint = _trusted_stack_endpoint(payload.endpoint)
        return c2_stack_catalogues(payload.model_copy(update={"endpoint": endpoint}))

    @app.post("/c2/stack/build")
    def api_c2_stack_build(
        payload: C2StackBuildRequest,
        http_request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> dict[str, object]:
        _require_auth(http_request, x_api_key)
        endpoint = _trusted_stack_endpoint(payload.endpoint)
        build_payload = payload.model_copy(update={"endpoint": endpoint})
        writes_output = (
            payload.backend in {"havoc", "adaptix"} and bool(payload.out)
        ) or (payload.backend == "sliver" and payload.retrieve)
        if writes_output:
            requested_out = payload.out or f"sliver-{payload.kind}-{payload.arch}.exe"
            safe_out = _api_c2_file_path(requested_out, must_exist=False)
            build_payload = build_payload.model_copy(update={"out": safe_out})
        return c2_stack_build(build_payload)

    @app.post("/c2/stack/stage")
    def api_c2_stack_stage(
        payload: C2StackStageRequest,
        http_request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> dict[str, object]:
        _require_auth(http_request, x_api_key)
        endpoint = _trusted_stack_endpoint(payload.endpoint)
        stage_payload = payload.model_copy(update={"endpoint": endpoint})
        if payload.path:
            stage_payload = stage_payload.model_copy(
                update={"path": _api_c2_file_path(payload.path, must_exist=True)}
            )
        return c2_stack_stage(stage_payload)

    @app.post("/c2/stack/probe")
    def api_c2_stack_probe(
        payload: C2StackProbeRequest,
        http_request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> dict[str, object]:
        _require_auth(http_request, x_api_key)
        endpoint = _trusted_stack_endpoint(payload.endpoint)
        return c2_stack_probe(payload.model_copy(update={"endpoint": endpoint}))

    @app.post("/c2/stack/task")
    def api_c2_stack_task(
        payload: C2StackTaskRequest,
        http_request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> dict[str, object]:
        _require_auth(http_request, x_api_key)
        _assert_c2_allowed(payload.target, is_high_risk=True)
        endpoint = _trusted_stack_endpoint(payload.endpoint)
        client, hostname, remote_address = _resolve_stack_c2_session(
            payload.backend, payload.session_id, endpoint
        )
        _assert_c2_session_in_scope(hostname, remote_address=remote_address)
        return c2_stack_task(payload, client=client)

    # --- Phase 11 cockpit (11.1): serve the pre-built SPA when present ---
    from fastapi.staticfiles import StaticFiles

    ui_dist = Path(__file__).resolve().parents[1] / "ui" / "dist"
    if (ui_dist / "index.html").is_file():
        from fastapi.responses import RedirectResponse

        @app.get("/", include_in_schema=False)
        def _root_redirect() -> RedirectResponse:
            return RedirectResponse(url="/ui/")

        app.mount("/ui", StaticFiles(directory=ui_dist, html=True), name="ui")

    return app



def main(argv: list[str] | None = None) -> None:
    profile_choices = sorted(set(POLICY_PROFILES) | set(PROFILE_ALIASES))
    env_config = RuntimeConfig.from_env()
    parser = argparse.ArgumentParser(description="Run the RedStrike API")
    parser.add_argument("--scope", default=None, help="Path to scope policy YAML")
    parser.add_argument(
        "--profile",
        default=DEFAULT_API_PROFILE,
        choices=profile_choices,
        help="Built-in scope profile (overlay your YAML with --scope)",
    )
    parser.add_argument(
        "--ungated",
        action="store_true",
        help="Lab scope profile: all actions, VALIDATE allowed. Standalone HITL remains active; requires --scope with targets and domains.",
    )
    parser.add_argument("--api-key", default=None, help="Optional API key for non-local callers")
    parser.add_argument("--host", default=env_config.host)
    parser.add_argument(
        "--port", default=env_config.port, type=int
    )
    parser.add_argument(
        "--rate-limit-db",
        default=None,
        help="SQLite path for SHARED rate limiting across workers/restarts "
        "(default: <redstrike home>/.redstrike/rate-limit.db; env REDSTRIKE_RATE_LIMIT_DB)",
    )
    args = parser.parse_args(argv)
    config = RuntimeConfig.from_env(
        api_key=args.api_key if args.api_key is not None else env_config.api_key,
        host=args.host,
        port=args.port,
        rate_limit_db=(
            args.rate_limit_db if args.rate_limit_db is not None else env_config.rate_limit_db
        ),
        redstrike_home=env_config.redstrike_home,
        audit_log=env_config.audit_log,
        c2stack_portal_url=env_config.c2stack_portal_url,
        c2stack_api_key=env_config.c2stack_api_key,
        ungated=True if args.ungated else env_config.ungated,
        require_hitl=env_config.require_hitl,
    )
    if config.host not in ("127.0.0.1", "localhost", "::1") and not config.api_key:
        parser.error("Non-loopback bind (--host) requires --api-key or REDSTRIKE_API_KEY environment variable")
    if config.ungated and not args.scope:
        parser.error("--ungated requires --scope with non-empty allowed_targets and allowed_domains")

    import uvicorn

    rate_limit_db = config.effective_rate_limit_db()
    try:
        app = create_app(
            args.scope,
            config.api_key,
            args.profile,
            ungated=config.ungated,
            rate_limit_db=rate_limit_db,
        )
    except (ValueError, PermissionError) as extra:
        parser.error(str(extra))
    uvicorn.run(app, host=config.host, port=config.port)


if __name__ == "__main__":
    main()
