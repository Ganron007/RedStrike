from __future__ import annotations

import hashlib
import hmac
import json
import os
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any

from redstrike.runtime.crypto import IntegrityError, load_key, seal
from redstrike.runtime.filelock import EngagementFileLock, atomic_write


class HitlGate(str, Enum):
    """Privilege jumps that require human approval before execute."""

    DCSYNC = "dcsync"
    TICKET = "ticket"
    FOREST = "forest"
    PERSISTENCE = "persistence"
    ACL_WRITE = "acl_write"
    SITE_TAKEOVER = "site_takeover"
    CLOUD_TAKEOVER = "cloud_takeover"  # Phase 9: Entra/cloud identity takeover


KNOWN_GATES = {g.value for g in HitlGate}


def ungated_requested() -> bool:
    """Return whether the caller selected a wider scope policy profile.

    This selection does not disable standalone HITL; ``CADRE_ROOT`` is the
    explicit integration opt-in for that behavior.
    """
    if os.environ.get("REDSTRIKE_UNGATED", "").strip().lower() in {"1", "true", "yes"}:
        return True
    profile = os.environ.get("REDSTRIKE_PROFILE", "").strip().lower()
    return profile in {"autonomous", "campaign", "lab-ungated"}


def hitl_required(profile: str | None = None, policy: Any = None) -> bool:
    """Require operator approval in standalone mode; CADRE integration opts out.

    ``REDSTRIKE_REQUIRE_HITL=1`` forces approvals even when ``CADRE_ROOT`` is
    set. Profile and scope-policy flags cannot disable HITL for the standalone
    public product.
    """
    if os.environ.get("REDSTRIKE_REQUIRE_HITL", "").strip() == "1":
        return True
    return not os.environ.get("CADRE_ROOT", "").strip()


@dataclass
class EngagementState:
    engagement_id: str
    beachhead: str = "windows"
    operator: str = "linux"
    allow_stage: bool = False
    approved_gates: list[str] = field(default_factory=list)
    status: str = "idle"  # idle | running | paused | complete
    pending_gate: str | None = None
    last_phase: str | None = None
    notes: str | None = None
    #: Append-only audit trail of explicit operator approvals: {gate, note, ts}.
    approvals: list[dict[str, str]] = field(default_factory=list)
    #: Node ids verified live in this engagement (node_id -> {verified_at, phase,
    #: intent}) — enables `--resume` to skip already-verified steps.
    completed_nodes: dict[str, dict[str, str]] = field(default_factory=dict)
    #: Every live execution attempt (node_id -> {at, verified}). Unverified
    #: attempts on non-idempotent nodes refuse automatic re-runs under --resume.
    attempted_nodes: dict[str, dict[str, Any]] = field(default_factory=dict)
    #: Audit trail of credential reveals ({name, ts}) — UI/API reveals are loud.
    reveals: list[dict[str, str]] = field(default_factory=list)
    revision: int = 0
    approval_journal_head: str | None = None
    #: Process-local approvals (autonomous/ungated profiles). NEVER persisted:
    #: a later run in a gated profile must not inherit phantom approvals.
    _auto_approved: set[str] = field(default_factory=set, repr=False, compare=False)
    #: Process-local tombstones for nodes invalidated by --rerun or fingerprint
    #: drift. NEVER persisted; EngagementStore.save() removes them from disk.
    _invalidated_nodes: set[str] = field(default_factory=set, repr=False, compare=False)

    def is_approved(self, gate: str | HitlGate | None) -> bool:
        if gate is None:
            return True
        value = gate.value if isinstance(gate, HitlGate) else str(gate)
        return value in self.approved_gates or value in self._auto_approved

    def approve(
        self,
        gate: str | HitlGate,
        *,
        note: str | None = None,
        persist: bool = True,
    ) -> None:
        """Record a gate approval.

        ``persist=False`` records an autonomous/ungated auto-approval for this
        process only (see ``_auto_approved``); it is deliberately excluded from
        ``to_dict()`` so engagement state on disk never carries it.
        """
        value = gate.value if isinstance(gate, HitlGate) else str(gate)
        if value not in KNOWN_GATES:
            raise ValueError(f"unknown HITL gate '{value}'; known={sorted(KNOWN_GATES)}")
        if persist:
            if value not in self.approved_gates:
                self.approved_gates.append(value)
            self.approvals.append(
                {
                    "gate": value,
                    "note": note or "",
                    "ts": datetime.now(timezone.utc).isoformat(),
                }
            )
            from redstrike.core.audit import audit_event

            audit_event(
                "hitl_approved",
                engagement_id=self.engagement_id,
                gate=value,
                note=note or "",
            )
        else:
            self._auto_approved.add(value)
        if self.pending_gate == value:
            self.pending_gate = None
            if self.status == "paused":
                self.status = "running"
        if note:
            self.notes = note

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in asdict(self).items() if not k.startswith("_")}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EngagementState:
        return cls(
            engagement_id=str(data["engagement_id"]),
            beachhead=str(data.get("beachhead") or "windows"),
            operator=str(data.get("operator") or "linux"),
            allow_stage=bool(data.get("allow_stage") or False),
            approved_gates=list(data.get("approved_gates") or []),
            status=str(data.get("status") or "idle"),
            pending_gate=data.get("pending_gate"),
            last_phase=data.get("last_phase"),
            notes=data.get("notes"),
            approvals=[dict(item) for item in (data.get("approvals") or []) if isinstance(item, dict)],
            completed_nodes={
                str(node_id): dict(entry)
                for node_id, entry in (data.get("completed_nodes") or {}).items()
                if isinstance(entry, dict)
            },
            attempted_nodes={
                str(node_id): dict(entry)
                for node_id, entry in (data.get("attempted_nodes") or {}).items()
                if isinstance(entry, dict)
            },
            reveals=[dict(item) for item in (data.get("reveals") or []) if isinstance(item, dict)],
            revision=int(data.get("revision") or 0),
            approval_journal_head=data.get("approval_journal_head"),
        )


class EngagementStore:
    """Persists engagement state next to the credential ledger."""

    def __init__(self, engagement_id: str, *, root: Path | None = None) -> None:
        if not engagement_id or "/" in engagement_id or "\\" in engagement_id:
            raise ValueError("engagement_id must be a simple identifier")
        if root is not None:
            base = Path(root)
        else:
            env_home = os.environ.get("REDSTRIKE_HOME")
            base = (
                Path(env_home) / "engagements"
                if env_home
                else Path.home() / ".redstrike" / "engagements"
            )
        self.engagement_id = engagement_id
        self.dir = Path(base) / engagement_id
        self.path = self.dir / "state.json"
        self.approvals_path = self.dir / "approvals.jsonl"

    def load(self) -> EngagementState | None:
        if not self.path.is_file() and not self.approvals_path.is_file():
            return None
        with EngagementFileLock(self.dir):
            return self._load_unlocked()

    def _load_unlocked(self) -> EngagementState | None:
        if not self.path.is_file():
            return None
        state = EngagementState.from_dict(json.loads(self.path.read_text(encoding="utf-8")))
        if self.approvals_path.is_file():
            key = load_key(self.dir, create=False)
            events = self._read_approval_events(key)
            journal_approvals = [event["approval"] for event in events]
            journal_keys = {self._approval_key(item) for item in journal_approvals}
            state_keys = {self._approval_key(item) for item in state.approvals}
            heads = {event["record_hash"] for event in events}
            if state.approval_journal_head and state.approval_journal_head not in heads:
                raise IntegrityError("approval audit journal is missing the committed state checkpoint")
            if state_keys - journal_keys:
                raise IntegrityError("engagement state contains approvals missing from its audit journal")
            # The append-only journal is authoritative. A crash after appending
            # an approval but before replacing state.json must not lose it.
            state.approvals = journal_approvals
            state.approved_gates = list(dict.fromkeys(item["gate"] for item in journal_approvals))
            state.approval_journal_head = events[-1]["record_hash"] if events else None
        return state

    @staticmethod
    def _approval_key(approval: dict[str, str]) -> tuple[str, str, str]:
        return (str(approval.get("gate", "")), str(approval.get("note", "")), str(approval.get("ts", "")))

    @staticmethod
    def _canonical(value: Any) -> bytes:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    def _read_approval_events(self, key: bytes) -> list[dict[str, Any]]:
        raw = self.approvals_path.read_bytes()
        if raw and not raw.endswith(b"\n"):
            raise IntegrityError("approval audit journal ends with an incomplete record")
        lines = raw.splitlines()
        events: list[dict[str, Any]] = []
        event_ids: set[str] = set()
        previous_hash = "0" * 64
        for sequence, line in enumerate(lines, start=1):
            try:
                event = json.loads(line)
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise IntegrityError("approval audit journal contains invalid JSON") from exc
            if not isinstance(event, dict):
                raise IntegrityError("approval audit journal record must be an object")
            body = {name: event.get(name) for name in ("event_id", "sequence", "previous_hash", "approval")}
            approval = body["approval"]
            if (
                body["sequence"] != sequence
                or body["previous_hash"] != previous_hash
                or not isinstance(body["event_id"], str)
                or not body["event_id"]
                or body["event_id"] in event_ids
                or not isinstance(approval, dict)
                or approval.get("gate") not in KNOWN_GATES
                or not isinstance(event.get("seal"), dict)
                or not hmac.compare_digest(
                    str(event["seal"].get("hmac", "")),
                    str(seal(body, key=key).get("hmac", "")),
                )
                or event["seal"].get("algo") != seal(body, key=key).get("algo")
            ):
                raise IntegrityError(f"approval audit journal verification failed at record {sequence}")
            previous_hash = hashlib.sha256(line).hexdigest()
            event_ids.add(body["event_id"])
            events.append({**body, "seal": event["seal"], "record_hash": previous_hash})
        return events

    def _append_approval_events(self, approvals: list[dict[str, str]], key: bytes) -> str | None:
        self.dir.mkdir(parents=True, exist_ok=True)
        existing = self._read_approval_events(key) if self.approvals_path.is_file() else []
        seen = {self._approval_key(event["approval"]) for event in existing}
        previous_hash = existing[-1]["record_hash"] if existing else "0" * 64
        with self.approvals_path.open("ab") as stream:
            for approval in approvals:
                approval_key = self._approval_key(approval)
                if approval_key in seen:
                    continue
                body = {
                    "event_id": uuid.uuid4().hex,
                    "sequence": len(existing) + 1,
                    "previous_hash": previous_hash,
                    "approval": dict(approval),
                }
                event = {**body, "seal": seal(body, key=key)}
                encoded = self._canonical(event)
                stream.write(encoded + b"\n")
                stream.flush()
                os.fsync(stream.fileno())
                previous_hash = hashlib.sha256(encoded).hexdigest()
                existing.append({**event, "record_hash": previous_hash})
                seen.add(approval_key)
        try:
            os.chmod(self.approvals_path, 0o600)
        except OSError:
            pass
        return existing[-1]["record_hash"] if existing else None

    def save(self, state: EngagementState) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        with EngagementFileLock(self.dir):
            existing = self._load_unlocked()
            invalidated = set(state._invalidated_nodes)
            if existing is not None:
                merged_gates = list(dict.fromkeys(existing.approved_gates + state.approved_gates))
                state.approved_gates = merged_gates

                seen_approvals = set()
                merged_approvals = []
                for a in existing.approvals + state.approvals:
                    approval_key = (a.get("gate"), a.get("note"), a.get("ts"))
                    if approval_key not in seen_approvals:
                        seen_approvals.add(approval_key)
                        merged_approvals.append(a)
                state.approvals = merged_approvals

                if invalidated:
                    existing.completed_nodes = {
                        node_id: entry
                        for node_id, entry in existing.completed_nodes.items()
                        if node_id not in invalidated
                    }
                    existing.attempted_nodes = {
                        node_id: entry
                        for node_id, entry in existing.attempted_nodes.items()
                        if node_id not in invalidated
                    }
                merged_completed = dict(existing.completed_nodes)
                merged_completed.update(state.completed_nodes)
                state.completed_nodes = merged_completed

                merged_attempted = dict(existing.attempted_nodes)
                merged_attempted.update(state.attempted_nodes)
                state.attempted_nodes = merged_attempted

                seen_reveals = set()
                merged_reveals = []
                for r in existing.reveals + state.reveals:
                    reveal_key = (r.get("name"), r.get("ts"))
                    if reveal_key not in seen_reveals:
                        seen_reveals.add(reveal_key)
                        merged_reveals.append(r)
                state.reveals = merged_reveals

                state.revision = max(state.revision, existing.revision) + 1
            else:
                state.revision = max(state.revision, 0) + 1
            state._invalidated_nodes.clear()

            # Legacy state may contain approved gates without a corresponding
            # event. Give those existing approvals a clearly labeled migration
            # record before making the journal authoritative.
            approval_gates = {item.get("gate") for item in state.approvals}
            for gate in state.approved_gates:
                if gate not in approval_gates:
                    state.approvals.append(
                        {
                            "gate": gate,
                            "note": "migrated approval from legacy engagement state",
                            "ts": datetime.now(timezone.utc).isoformat(),
                        }
                    )
            if state.approvals or self.approvals_path.exists():
                journal_key = load_key(self.dir, create=True)
                state.approval_journal_head = self._append_approval_events(
                    state.approvals, journal_key
                )

            atomic_write(self.path, json.dumps(state.to_dict(), indent=2) + "\n")

    def get_or_create(
        self,
        *,
        beachhead: str = "windows",
        allow_stage: bool = False,
        operator: str = "linux",
    ) -> EngagementState:
        existing = self.load()
        if existing is not None:
            return existing
        state = EngagementState(
            engagement_id=self.engagement_id,
            beachhead=beachhead,
            operator=operator,
            allow_stage=allow_stage,
            status="idle",
        )
        self.save(state)
        return state
