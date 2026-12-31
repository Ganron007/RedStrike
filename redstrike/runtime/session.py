from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from redstrike.core.policy import ScopePolicy, load_scope_policy
from redstrike.runtime.beachhead import Beachhead, OperatorMode, detect_default_operator
from redstrike.runtime.hitl import (
    KNOWN_GATES,
    EngagementState,
    EngagementStore,
    hitl_required,
)
from redstrike.runtime.orchestrator import CampaignOrchestrator, StepResult


def default_automation_root() -> Path:
    env_raw = os.environ.get("REDSTRIKE_AUTOMATION_ROOT", "").strip()
    if env_raw:
        env = Path(env_raw)
        if env.is_dir():
            return env
    local_auto = Path.cwd() / "automation"
    if local_auto.is_dir():
        return local_auto
    return Path.cwd()


def default_seed_path() -> Path | None:
    """REDSTRIKE_SEED, repo example, then bundled data resource."""
    env = os.environ.get("REDSTRIKE_SEED", "").strip()
    if env and Path(env).is_file():
        return Path(env)
    example = Path(__file__).resolve().parents[2] / "examples" / "seed.example.json"
    if example.is_file():
        return example
    try:
        import importlib.resources as pkg_resources

        data_p = pkg_resources.files("redstrike.data").joinpath("seed.example.json")
        p = Path(str(data_p))
        if p.is_file():
            return p
    except (AttributeError, ModuleNotFoundError, OSError, TypeError, ValueError):
        pass
    return None


def default_prefer_script() -> bool:
    val = os.environ.get("REDSTRIKE_PREFER_SCRIPT", "").strip().lower()
    return val in {"1", "true", "yes"}


class CampaignSession:
    """Facade for MCP/CLI: start → run_phase → approve → status."""

    def __init__(
        self,
        engagement_id: str,
        *,
        beachhead: str = "windows",
        operator: str | OperatorMode | None = None,
        automation_root: Path | str | None = None,
        graph_path: Path | str | None = None,
        ledger_root: Path | None = None,
        allow_stage: bool = False,
        seed_path: Path | str | None = None,
        branches: str | None = None,
        prefer_script: bool = False,
        node_ids: str | tuple[str, ...] | None = None,
        profile: str | None = None,
        c2_enabled: bool = False,
        c2_backend: str = "sliver",
        c2_session_id: str | None = None,
        c2_endpoint: str | None = None,
        scope_path: str | None = None,
        scope_policy: ScopePolicy | None = None,
        resume: bool = False,
        stop_on_failure: bool = False,
        record_replay: bool = False,
        allow_drift: bool = False,
    ) -> None:
        self.engagement_id = engagement_id
        self.operator = OperatorMode(operator) if operator else detect_default_operator()
        self.automation_root = Path(automation_root) if automation_root else default_automation_root()
        self.graph_path = graph_path
        self.ledger_root = ledger_root
        self.branches = branches
        self.prefer_script = prefer_script or default_prefer_script()
        self.node_ids = node_ids
        self.profile = profile
        self.c2_enabled = c2_enabled or (beachhead == "session")
        self.c2_backend = c2_backend
        self.c2_session_id = c2_session_id
        self.c2_endpoint = c2_endpoint
        self.scope_path = scope_path
        self.scope_policy = scope_policy or (load_scope_policy(scope_path) if scope_path else None)
        self.resume = resume
        self.stop_on_failure = stop_on_failure
        self.record_replay = record_replay
        self.allow_drift = allow_drift
        self.store = EngagementStore(engagement_id, root=ledger_root)
        self._requested_beachhead = beachhead
        self._requested_operator = self.operator.value
        self._requested_allow_stage = allow_stage
        self._requested_seed_path = seed_path
        self._initialized = False
        existing = self.store.load()
        self._has_state = existing is not None
        if existing is not None:
            self.state = existing
        else:
            self.state = EngagementState(
                engagement_id=engagement_id,
                beachhead=beachhead,
                operator=self.operator.value,
                allow_stage=allow_stage,
            )
        if not hitl_required(self.profile, policy=self.scope_policy):
            # Process-local auto-approval only: persisting wildcard approvals
            # would silently pre-approve a LATER gated run of this engagement.
            for gate in sorted(KNOWN_GATES):
                self.state.approve(
                    gate,
                    note="HITL auto-approved (autonomous profile or ungated)",
                    persist=False,
                )

    def _ensure_initialized(self) -> None:
        """Persist requested configuration + seed ledger on mutable start/run.

        Construction itself is read-only: it loads an existing state (or keeps
        an in-memory placeholder) so status/teardown-list/approve never create
        or overwrite files for an engagement that has not been started.
        """
        if self._initialized:
            return
        self.state.beachhead = self._requested_beachhead
        self.state.operator = self._requested_operator
        self.state.allow_stage = self._requested_allow_stage
        self.store.save(self.state)
        self._seed(self._requested_seed_path)
        self._has_state = True
        self._initialized = True

    def _seed(self, seed_path: Path | str | None) -> None:
        path = Path(seed_path) if seed_path else default_seed_path()
        if path and path.is_file():
            orch = self._orchestrator()
            orch.ledger.seed(json.loads(path.read_text(encoding="utf-8")))

    def _orchestrator(self) -> CampaignOrchestrator:
        return CampaignOrchestrator(
            engagement_id=self.engagement_id,
            beachhead=self.state.beachhead,
            operator=self.state.operator,
            automation_root=self.automation_root,
            graph_path=self.graph_path,
            ledger_root=self.ledger_root,
            allow_stage=self.state.allow_stage,
            engagement_state=self.state,
            branches=self.branches,
            prefer_script=self.prefer_script,
            node_ids=self.node_ids,
            profile=self.profile,
            c2_enabled=self.c2_enabled,
            c2_backend=self.c2_backend,
            c2_session_id=self.c2_session_id,
            c2_endpoint=self.c2_endpoint,
            scope_path=self.scope_path,
            scope_policy=self.scope_policy,
            resume=self.resume,
            stop_on_failure=self.stop_on_failure,
            record_replay=self.record_replay,
            allow_drift=self.allow_drift,
        )

    @property
    def policy(self) -> ScopePolicy | None:
        """Resolved scope policy for this session (alias for scope_policy)."""
        return self.scope_policy

    def start(self) -> dict[str, Any]:
        self._ensure_initialized()
        self.state.status = "running"
        self.store.save(self.state)
        return {
            "ok": True,
            "engagement_id": self.engagement_id,
            "beachhead": self.state.beachhead,
            "operator": self.state.operator,
            "allow_stage": self.state.allow_stage,
            "approved_gates": list(self.state.approved_gates),
            "known_gates": sorted(KNOWN_GATES),
            "hitl_required": hitl_required(self.profile, policy=self.scope_policy),
            "branches": self.branches or "spine",
        }

    def approve(self, gate: str, *, note: str | None = None) -> dict[str, Any]:
        if not self._has_state and not self._initialized:
            raise FileNotFoundError(
                f"engagement '{self.engagement_id}' does not exist; start it before approving gates"
            )
        self.state.approve(gate, note=note)
        self.store.save(self.state)
        return {
            "ok": True,
            "engagement_id": self.engagement_id,
            "approved_gates": list(self.state.approved_gates),
            "pending_gate": self.state.pending_gate,
            "status": self.state.status,
        }

    def run_phase(
        self,
        phase: str = "1-3",
        *,
        dry_run: bool = True,
        stop_on_hitl: bool = True,
        profile: str | None = None,
        include_preflight: bool = True,
        resume: bool | None = None,
        stop_on_failure: bool | None = None,
        rerun: bool = False,
        record_replay: bool = False,
    ) -> dict[str, Any]:
        self._ensure_initialized()
        effective_profile = profile or self.profile
        if not hitl_required(effective_profile, policy=self.scope_policy):
            stop_on_hitl = False
        orch = self._orchestrator()
        results = orch.run(
            phase,
            dry_run=dry_run,
            stop_on_hitl=stop_on_hitl,
            resume=resume,
            stop_on_failure=stop_on_failure,
            rerun=rerun,
            record_replay=record_replay,
        )
        self.state = orch.state
        summary = orch.summary(results)
        if include_preflight:
            summary["preflight"] = orch.preflight(profile=effective_profile).to_dict()
        return summary

    def status(self) -> dict[str, Any]:
        state = self.store.load() or self.state
        orch = self._orchestrator()
        return {
            "engagement_id": self.engagement_id,
            "state": state.to_dict(),
            "ledger_creds": orch.ledger.names(),
            "graph": str(orch.graph_path),
            "graph_name": orch.graph.name,
            "known_gates": sorted(KNOWN_GATES),
            "hitl_required": hitl_required(self.profile, policy=self.scope_policy),
            "beachhead": Beachhead(state.beachhead).value,
            "operator": state.operator,
            "branches": sorted(orch.branches),
            "preflight": orch.preflight().to_dict(),
        }


def results_have_failures(results: list[StepResult]) -> bool:
    return any(r.error and not r.skipped for r in results)
