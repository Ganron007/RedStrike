"""Tests for the core-hardening workstream: ledger integrity, approvals audit,
scope enforcement, resume/stop controls, dependency gates, secret parsing,
output scrubbing, teardown persistence, reporting, and the smaller fixes."""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path

import pytest

from redstrike.core.models import (
    ADRequest,
    C2Backend,
    C2Session,
    CallKind,
    CallSpec,
    CommandResult,
    OperationResponse,
)
from redstrike.core.policy import ScopePolicy, load_scope_policy
from redstrike.core.runner import CommandRunner, redact_argv
from redstrike.core.secrets import extract_secrets, raw_output_requested, scrub_output
from redstrike.runtime import crypto
from redstrike.runtime.beachhead import Beachhead, ExecutionPath, OperatorMode, StepPlan
from redstrike.runtime.graph import load_campaign_graph, parse_branches
from redstrike.runtime.hitl import EngagementStore
from redstrike.runtime.ledger import Credential, CredentialLedger
from redstrike.runtime.orchestrator import CampaignOrchestrator
from redstrike.runtime.session import CampaignSession
from redstrike.runtime.teardown import TeardownQueue, load_queue, save_queue
from redstrike.runtime.verify import verify_step_output
from redstrike.runtime.windows_transport import argv_for_plan

KERBEROAST_OUTPUT = (
    "[*] Action: Kerberoasting\n"
    "[*] ServicePrincipalName   : MSSQLSvc/sql01.corp.local:1433\n"
    "$krb5tgs$23$*svc_sql$CORP.LOCAL$MSSQLSvc/sql01.corp.local:1433*$"
    "1a2b3c4d5e6f7081920a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6"
    "0718293a4b5c6d7e8f90a1b2c3d4e5f607182930a\n"
    "BASE_OK\n"
)


class ScriptedRunner:
    """Minimal test double: match a key in the joined argv, return its result."""

    def __init__(self, outputs: dict[str, CommandResult]) -> None:
        self.outputs = outputs
        self.calls: list[list[str]] = []

    def run(self, argv, **kwargs) -> CommandResult:
        self.calls.append(list(argv))
        blob = " ".join(argv)
        for key, result in self.outputs.items():
            if key in blob:
                return result
        return CommandResult(
            command=list(argv), return_code=1, stdout="", stderr="no fixture", duration_seconds=0.0
        )


def _ok(argv: list[str], stdout: str) -> CommandResult:
    return CommandResult(
        command=list(argv), return_code=0, stdout=stdout, stderr="", duration_seconds=0.0
    )


GRAPH_YAML = """
version: 1
name: hardening-fixture
nodes:
  - id: BASE
    phase: 1
    path: linux
    beachheads: [linux]
    title: base step
    script: s/base.sh
    produces_cred: krb_hash
  - id: DEP
    phase: 2
    path: linux
    beachheads: [linux]
    title: depends on base
    script: s/dep.sh
    depends_on: [BASE]
  - id: COND
    phase: 3
    path: linux
    beachheads: [linux]
    title: conditional on base
    script: s/cond.sh
    when:
      verified: [BASE]
  - id: SCOPED
    phase: 4
    path: linux
    beachheads: [linux]
    title: scope-checked intent node
    intent: certipy.find
    intent_args:
      target: "10.0.0.5"
      domain: "corp.local"
    targets: ["10.0.0.5"]
  - id: TD
    phase: 5
    path: linux
    beachheads: [linux]
    title: node with declared teardown
    script: s/td.sh
    timeout_seconds: 30
    teardown:
      description: "remove test artifact"
      command: ["rm", "-f", "/tmp/rs-test-artifact"]
  - id: NONIDEM
    phase: 6
    path: linux
    beachheads: [linux]
    title: non-idempotent node
    script: s/nonidem.sh
    idempotent: false
"""


@pytest.fixture
def fixture_graph(tmp_path: Path) -> Path:
    graph = tmp_path / "hardening.yaml"
    graph.write_text(GRAPH_YAML, encoding="utf-8")
    return graph


@pytest.fixture
def automation_root(tmp_path: Path) -> Path:
    root = tmp_path / "linux"
    for rel in ("s/base.sh", "s/dep.sh", "s/cond.sh", "s/td.sh", "s/nonidem.sh"):
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    return root


def _orchestrator(
    tmp_path: Path,
    automation_root: Path,
    fixture_graph: Path,
    outputs: dict[str, CommandResult],
    **kwargs,
) -> tuple[CampaignOrchestrator, ScriptedRunner]:
    runner = ScriptedRunner(outputs)
    orch = CampaignOrchestrator(
        engagement_id=kwargs.pop("engagement_id", "hardening"),
        beachhead=Beachhead.LINUX,
        operator=OperatorMode.LINUX,
        automation_root=automation_root,
        graph_path=fixture_graph,
        ledger_root=tmp_path / "ledgers",
        runner=runner,
        **kwargs,
    )
    return orch, runner


# ---------------------------------------------------------------------------
# Ledger integrity (C4)
# ---------------------------------------------------------------------------

def test_ledger_integrity_roundtrip_and_tamper(tmp_path: Path, monkeypatch) -> None:
    ledger = CredentialLedger("crypto-eng", root=tmp_path)
    ledger.put(Credential(name="seed", username="u", password="p"))
    assert (tmp_path / "crypto-eng" / "key.bin").is_file()

    reloaded = CredentialLedger("crypto-eng", root=tmp_path)
    assert reloaded.get("seed").password == "p"

    path = tmp_path / "crypto-eng" / "creds.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["credentials"]["seed"]["password"] = "evil"
    path.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(crypto.IntegrityError):
        CredentialLedger("crypto-eng", root=tmp_path)

    monkeypatch.setenv("REDSTRIKE_LEDGER_UNVERIFIED", "1")
    overridden = CredentialLedger("crypto-eng", root=tmp_path)
    assert overridden.get("seed").password == "evil"


def test_ledger_legacy_file_upgrades_with_seal(tmp_path: Path) -> None:
    engagement = tmp_path / "legacy-eng"
    engagement.mkdir(parents=True)
    (engagement / "creds.json").write_text(
        json.dumps({"engagement_id": "legacy-eng", "credentials": {"old": {"username": "u"}}}),
        encoding="utf-8",
    )
    with pytest.raises(crypto.IntegrityError, match="import_legacy"):
        CredentialLedger("legacy-eng", root=tmp_path)
    ledger = CredentialLedger.import_legacy(
        engagement / "creds.json", "legacy-eng", root=tmp_path
    )
    assert ledger.get("old").username == "u"
    ledger.put(Credential(name="new", username="u2"))
    sealed = json.loads((engagement / "creds.json").read_text(encoding="utf-8"))
    assert sealed["integrity"]["algo"] == "hmac-sha256"


def test_ledger_rejects_removed_seal_and_key(tmp_path: Path) -> None:
    ledger = CredentialLedger("downgrade-eng", root=tmp_path)
    ledger.put(Credential(name="seed", username="u", password="p"))
    path = tmp_path / "downgrade-eng" / "creds.json"
    envelope = json.loads(path.read_text(encoding="utf-8"))
    envelope.pop("integrity")
    path.write_text(json.dumps(envelope), encoding="utf-8")
    (tmp_path / "downgrade-eng" / "key.bin").unlink()

    with pytest.raises(crypto.IntegrityError, match="no integrity seal"):
        CredentialLedger("downgrade-eng", root=tmp_path)


def test_empty_unsealed_ledger_still_requires_explicit_recovery(tmp_path: Path) -> None:
    engagement = tmp_path / "empty-legacy"
    engagement.mkdir(parents=True)
    (engagement / "creds.json").write_text("{}\n", encoding="utf-8")
    with pytest.raises(crypto.IntegrityError, match="import_legacy"):
        CredentialLedger("empty-legacy", root=tmp_path)


def test_credential_ledger_replace_failure_keeps_previous_file(tmp_path: Path, monkeypatch) -> None:
    import redstrike.runtime.ledger as ledger_module

    ledger = CredentialLedger("ledger-atomic", root=tmp_path)
    ledger.put(Credential(name="old", username="old-user"))
    previous = ledger.path.read_bytes()
    ledger._creds["new"] = Credential(name="new", username="new-user")
    real_replace = ledger_module.os.replace

    def fail_ledger_replace(source, destination):
        if Path(destination) == ledger.path:
            raise OSError("injected ledger replace failure")
        return real_replace(source, destination)

    monkeypatch.setattr(ledger_module.os, "replace", fail_ledger_replace)
    with pytest.raises(OSError, match="injected ledger replace failure"):
        ledger.save()
    assert ledger.path.read_bytes() == previous
    assert list(ledger.dir.glob("creds.*.tmp")) == []


def test_stale_credential_writers_merge_disjoint_updates_and_reject_conflicts(tmp_path: Path) -> None:
    first = CredentialLedger("concurrent-ledger", root=tmp_path)
    second = CredentialLedger("concurrent-ledger", root=tmp_path)
    first.put(Credential(name="first", username="one"))
    second.put(Credential(name="second", username="two"))
    assert CredentialLedger("concurrent-ledger", root=tmp_path).names() == ["first", "second"]

    conflicting_a = CredentialLedger("same-name-ledger", root=tmp_path)
    conflicting_b = CredentialLedger("same-name-ledger", root=tmp_path)
    conflicting_a.put(Credential(name="admin", username="one"))
    with pytest.raises(RuntimeError, match="concurrent credential update conflict"):
        conflicting_b.put(Credential(name="admin", username="two"))


@pytest.mark.skipif(not crypto.encryption_available(), reason="cryptography not installed")
def test_ledger_encrypted_at_rest(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("REDSTRIKE_LEDGER_ENCRYPT", "1")
    ledger = CredentialLedger("enc-eng", root=tmp_path)
    ledger.put(Credential(name="seed", username="u", password="super-secret"))
    raw = (tmp_path / "enc-eng" / "creds.json").read_text(encoding="utf-8")
    assert "encrypted" in raw and "super-secret" not in raw
    reloaded = CredentialLedger("enc-eng", root=tmp_path)
    assert reloaded.get("seed").password == "super-secret"


def test_explicit_approvals_are_audited(tmp_path: Path) -> None:
    session = CampaignSession("audit-eng", beachhead="windows", profile="gated", ledger_root=tmp_path)
    session.state.approve("dcsync", note="approved by operator")
    session.store.save(session.state)
    reloaded = EngagementStore("audit-eng", root=tmp_path).load()
    assert reloaded is not None
    assert reloaded.approvals and reloaded.approvals[-1]["gate"] == "dcsync"
    assert "approved by operator" in reloaded.approvals[-1]["note"]
    assert reloaded.approvals[-1]["ts"]
    journal = tmp_path / "audit-eng" / "approvals.jsonl"
    event = json.loads(journal.read_text(encoding="utf-8").splitlines()[0])
    assert event["sequence"] == 1
    assert event["event_id"]
    assert event["seal"]["algo"] == "hmac-sha256"


def test_approval_journal_recovers_when_state_replace_fails(tmp_path: Path, monkeypatch) -> None:
    from redstrike.runtime import hitl

    store = EngagementStore("approval-recovery", root=tmp_path)
    state = store.get_or_create()
    state.approve("dcsync", note="first approval")
    store.save(state)
    state = store.load()
    state.approve("ticket", note="second approval")
    real_replace = hitl.os.replace

    def fail_state_replace(source, destination):
        if Path(destination) == store.path:
            raise OSError("injected state replace failure")
        return real_replace(source, destination)

    monkeypatch.setattr(hitl.os, "replace", fail_state_replace)
    with pytest.raises(OSError, match="injected"):
        store.save(state)
    monkeypatch.setattr(hitl.os, "replace", real_replace)

    recovered = store.load()
    assert recovered is not None
    assert set(recovered.approved_gates) == {"dcsync", "ticket"}
    assert {item["note"] for item in recovered.approvals} == {"first approval", "second approval"}


def test_approval_journal_tampering_fails_closed(tmp_path: Path) -> None:
    from redstrike.runtime.crypto import IntegrityError

    store = EngagementStore("approval-tamper", root=tmp_path)
    state = store.get_or_create()
    state.approve("dcsync", note="signed approval")
    store.save(state)
    journal = store.approvals_path.read_text(encoding="utf-8")
    store.approvals_path.write_text(journal.replace("signed approval", "forged approval"), encoding="utf-8")

    with pytest.raises(IntegrityError, match="verification failed"):
        store.load()


def test_approval_journal_detects_removed_committed_tail(tmp_path: Path) -> None:
    from redstrike.runtime.crypto import IntegrityError

    store = EngagementStore("approval-truncate", root=tmp_path)
    state = store.get_or_create()
    state.approve("dcsync", note="first approval")
    store.save(state)
    state = store.load()
    state.approve("ticket", note="second approval")
    store.save(state)
    journal_lines = store.approvals_path.read_text(encoding="utf-8").splitlines()
    store.approvals_path.write_text(journal_lines[0] + "\n", encoding="utf-8")

    with pytest.raises(IntegrityError, match="committed state checkpoint"):
        store.load()


def test_engagement_store_replace_failure_keeps_previous_state(tmp_path: Path, monkeypatch) -> None:
    from redstrike.runtime import hitl

    store = EngagementStore("atomic-eng", root=tmp_path)
    original = store.get_or_create()
    original.notes = "committed"
    store.save(original)
    expected = json.loads(store.path.read_text(encoding="utf-8"))

    updated = store.load()
    updated.notes = "partial update"
    real_replace = hitl.os.replace

    def fail_state_replace(source, destination):
        if Path(destination) == store.path:
            raise OSError("injected state replace failure")
        return real_replace(source, destination)

    monkeypatch.setattr(hitl.os, "replace", fail_state_replace)
    with pytest.raises(OSError, match="injected"):
        store.save(updated)
    assert json.loads(store.path.read_text(encoding="utf-8")) == expected


def test_stale_engagement_writers_preserve_both_approval_events(tmp_path: Path) -> None:
    first_store = EngagementStore("concurrent-state", root=tmp_path)
    first_store.get_or_create()
    second_store = EngagementStore("concurrent-state", root=tmp_path)
    first = first_store.load()
    second = second_store.load()
    first.approve("dcsync", note="first operator")
    second.approve("ticket", note="second operator")
    first_store.save(first)
    second_store.save(second)

    merged = EngagementStore("concurrent-state", root=tmp_path).load()
    assert set(merged.approved_gates) == {"dcsync", "ticket"}
    assert {approval["note"] for approval in merged.approvals} >= {
        "first operator", "second operator"
    }
    events = [
        json.loads(line)
        for line in (tmp_path / "concurrent-state" / "approvals.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert {event["approval"]["note"] for event in events} == {"first operator", "second operator"}


# ---------------------------------------------------------------------------
# Secrets: extraction, scrubbing, redaction
# ---------------------------------------------------------------------------

def test_extract_kerberoast_secrets() -> None:
    found = extract_secrets(KERBEROAST_OUTPUT)
    kerb = [item for item in found if item.kind == "kerberoast"]
    assert kerb and kerb[0].username == "svc_sql"
    assert kerb[0].value.startswith("$krb5tgs$23$")


def test_extract_secretsdump_and_keys() -> None:
    text = (
        "CORP\\Administrator:500:aad3b435b51404eeaad3b435b51404ee:"
        "31d6cfe0d16ae931b73c59d7e0c089c0:::\n"
        "Rubeus finished: /rc4:5f4dcc3b5aa765d61d8327deb882cf99\n"
    )
    found = extract_secrets(text)
    ntlm = [item for item in found if item.kind == "ntlm" and item.username == "Administrator"]
    assert ntlm and ntlm[0].value == "31d6cfe0d16ae931b73c59d7e0c089c0"
    rc4 = [item for item in found if item.kind == "rc4"]
    assert rc4 and rc4[0].value == "5f4dcc3b5aa765d61d8327deb882cf99"


def test_scrub_output_masks_secrets(monkeypatch) -> None:
    monkeypatch.delenv("REDSTRIKE_RAW_OUTPUT", raising=False)
    scrubbed = scrub_output(KERBEROAST_OUTPUT)
    assert "$krb5tgs$" not in scrubbed
    assert "[REDACTED:kerberoast]" in scrubbed
    monkeypatch.setenv("REDSTRIKE_RAW_OUTPUT", "1")
    assert raw_output_requested() is True
    assert scrub_output(KERBEROAST_OUTPUT) == KERBEROAST_OUTPUT


def test_scrub_output_masks_both_secretsdump_hashes(monkeypatch) -> None:
    monkeypatch.delenv("REDSTRIKE_RAW_OUTPUT", raising=False)
    lm_hash = "0123456789abcdef0123456789abcdef"
    nt_hash = "fedcba9876543210fedcba9876543210"
    text = f"CORP\\operator:1105:{lm_hash}:{nt_hash}:::\n"

    scrubbed = scrub_output(text)

    assert lm_hash not in scrubbed
    assert nt_hash not in scrubbed
    assert scrubbed == "CORP\\operator:1105:[REDACTED:ntlm]:[REDACTED:ntlm]:::\n"


def test_redact_argv_covers_more_secret_flags() -> None:
    redacted = redact_argv(
        ["certipy", "req", "-pfx-password", "s3cret", "--aesKey", "aa11", "-K", "bb22"]
    )
    assert redacted[3] == "***REDACTED***"
    assert redacted[5] == "***REDACTED***"
    assert redacted[7] == "***REDACTED***"
    inline = redact_argv(["Rubeus.exe", "asktgt", "/aes256:deadbeef", "/des:cafe"])
    assert inline[2] == "/aes256:***REDACTED***"
    assert inline[3] == "/des:***REDACTED***"
    # non-secret flags are untouched
    assert redact_argv(["nxc", "smb", "--shares", "host"]) == ["nxc", "smb", "--shares", "host"]


# ---------------------------------------------------------------------------
# Runner: timeout kills the process tree
# ---------------------------------------------------------------------------

def test_runner_timeout_kills_child_tree() -> None:
    runner = CommandRunner()
    started = time.monotonic()
    result = runner.run(
        ["python", "-c", "import time; time.sleep(30)"], timeout_seconds=1
    )
    elapsed = time.monotonic() - started
    assert result.return_code == 124
    assert result.timed_out is True
    assert elapsed < 15  # killed promptly, not waited out


# ---------------------------------------------------------------------------
# Graph schema: depends_on / when / timeout / teardown / targets
# ---------------------------------------------------------------------------

def test_graph_dependency_validation(tmp_path: Path) -> None:
    bad_ref = tmp_path / "bad-ref.yaml"
    bad_ref.write_text(
        "version: 1\nname: x\nnodes:\n"
        "  - id: A\n    phase: 1\n    title: a\n    path: direct\n    stub: true\n    depends_on: [GHOST]\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="unknown node 'GHOST'"):
        load_campaign_graph(bad_ref)

    cycle = tmp_path / "cycle.yaml"
    cycle.write_text(
        "version: 1\nname: x\nnodes:\n"
        "  - id: A\n    phase: 1\n    title: a\n    path: direct\n    stub: true\n    depends_on: [B]\n"
        "  - id: B\n    phase: 2\n    title: b\n    path: direct\n    stub: true\n    depends_on: [A]\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="cycle"):
        load_campaign_graph(cycle)


def test_graph_bad_when_key_rejected(tmp_path: Path) -> None:
    path = tmp_path / "bad-when.yaml"
    path.write_text(
        "version: 1\nname: x\nnodes:\n"
        "  - id: A\n    phase: 1\n    title: a\n    path: direct\n    stub: true\n"
        "    when:\n      sometimes: [B]\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="unsupported keys"):
        load_campaign_graph(path)


# ---------------------------------------------------------------------------
# Orchestrator: deps, resume, stop_on_failure, scope, secrets, teardown
# ---------------------------------------------------------------------------

def _base_outputs(base_stdout: str = KERBEROAST_OUTPUT) -> dict[str, CommandResult]:
    return {
        "base.sh": _ok(["s/base.sh"], base_stdout),
        "dep.sh": _ok(["s/dep.sh"], "DEP_OK\n"),
        "cond.sh": _ok(["s/cond.sh"], "COND_OK\n"),
        "td.sh": _ok(["s/td.sh"], "TD_OK\n"),
        "certipy": _ok(["certipy"], "SCOPED_OK\n"),
    }


def test_dependency_gate_skips_when_dep_unverified(tmp_path: Path, automation_root: Path, fixture_graph: Path) -> None:
    outputs = _base_outputs(base_stdout="no marker here\n")  # BASE fails verification
    orch, _ = _orchestrator(tmp_path, automation_root, fixture_graph, outputs, node_ids="BASE,DEP,COND")
    results = orch.run("1-5", dry_run=False, stop_on_hitl=False)
    by_id = {r.plan.node_id: r for r in results}
    assert by_id["BASE"].verified is False
    assert by_id["DEP"].skipped is True
    assert "did not verify" in (by_id["DEP"].skip_reason or "")
    assert by_id["COND"].skipped is True
    assert "when.verified not met" in (by_id["COND"].skip_reason or "")


def test_secrets_parsed_into_ledger(tmp_path: Path, automation_root: Path, fixture_graph: Path) -> None:
    orch, _ = _orchestrator(tmp_path, automation_root, fixture_graph, _base_outputs(), node_ids="BASE")
    results = orch.run("1", dry_run=False, stop_on_hitl=False)
    assert results[0].verified is True
    cred = orch.ledger.get("krb_hash")
    assert cred is not None
    assert cred.username == "svc_sql"
    assert cred.nt_hash and cred.nt_hash.startswith("$krb5tgs$")
    assert "kerberoast" in (cred.notes or "")


def test_resume_skips_previously_verified(tmp_path: Path, automation_root: Path, fixture_graph: Path) -> None:
    orch, _runner = _orchestrator(tmp_path, automation_root, fixture_graph, _base_outputs(), node_ids="BASE,DEP")
    first = orch.run("1-5", dry_run=False, stop_on_hitl=False)
    assert all(r.verified or r.skipped for r in first)
    assert "BASE" in orch.state.completed_nodes

    orch2, runner2 = _orchestrator(
        tmp_path, automation_root, fixture_graph, _base_outputs(), node_ids="BASE,DEP",
        engagement_id="hardening",
    )
    resumed = orch2.run("1-5", dry_run=False, stop_on_hitl=False, resume=True)
    by_id = {r.plan.node_id: r for r in resumed}
    assert by_id["BASE"].skipped is True and "already verified" in (by_id["BASE"].skip_reason or "")
    assert runner2.calls == []  # nothing executed on resume


def test_stop_on_failure_skips_remaining(tmp_path: Path, automation_root: Path, fixture_graph: Path) -> None:
    outputs = _base_outputs(base_stdout="no marker\n")
    orch, _ = _orchestrator(tmp_path, automation_root, fixture_graph, outputs, node_ids="BASE,DEP,COND")
    results = orch.run("1-5", dry_run=False, stop_on_hitl=False, stop_on_failure=True)
    by_id = {r.plan.node_id: r for r in results}
    assert by_id["BASE"].verified is False
    assert by_id["DEP"].skipped is True
    assert "stop_on_failure" in (by_id["DEP"].skip_reason or "")
    assert by_id["COND"].skipped is True


def test_scope_blocks_live_target_without_policy(tmp_path: Path, automation_root: Path, fixture_graph: Path) -> None:
    orch, runner = _orchestrator(tmp_path, automation_root, fixture_graph, _base_outputs(), node_ids="SCOPED")
    results = orch.run("4", dry_run=False, stop_on_hitl=False)
    assert results[0].skipped is True
    assert "requires a scope policy" in (results[0].skip_reason or "")
    assert runner.calls == []

    dry = orch.run("4", dry_run=True, stop_on_hitl=False)
    assert dry[0].dry_run is True  # previews are not blocked


def test_scope_allows_in_policy_target(tmp_path: Path, automation_root: Path, fixture_graph: Path) -> None:
    policy = ScopePolicy(
        allowed_targets=["10.0.0.0/24"], allowed_domains=["corp.local"], allow_high_risk=True
    )
    orch, _ = _orchestrator(
        tmp_path, automation_root, fixture_graph, _base_outputs(), node_ids="SCOPED",
        scope_policy=policy,
    )
    results = orch.run("4", dry_run=False, stop_on_hitl=False)
    assert results[0].verified is True


def test_scope_blocks_out_of_policy_target(tmp_path: Path, automation_root: Path, fixture_graph: Path) -> None:
    policy = ScopePolicy(allowed_targets=["10.9.9.0/24"], allowed_domains=["corp.local"], allow_high_risk=True)
    orch, runner = _orchestrator(
        tmp_path, automation_root, fixture_graph, _base_outputs(), node_ids="SCOPED",
        scope_policy=policy,
    )
    results = orch.run("4", dry_run=False, stop_on_hitl=False)
    assert results[0].skipped is True
    assert "outside allowed scope" in (results[0].skip_reason or "")
    assert runner.calls == []


def test_teardown_registered_and_persisted(tmp_path: Path, automation_root: Path, fixture_graph: Path) -> None:
    orch, _ = _orchestrator(tmp_path, automation_root, fixture_graph, _base_outputs(), node_ids="TD")
    results = orch.run("5", dry_run=False, stop_on_hitl=False)
    assert results[0].verified is True
    queue_file = orch.store.dir / "teardown.json"
    assert queue_file.is_file()
    queue = load_queue(queue_file)
    assert len(queue.all_actions) == 1
    assert queue.all_actions[0].command == ["rm", "-f", "/tmp/rs-test-artifact"]


def test_per_node_timeout_passed_to_runner(tmp_path: Path, automation_root: Path, fixture_graph: Path) -> None:
    class TimeoutWatcher(ScriptedRunner):
        def __init__(self, outputs):
            super().__init__(outputs)
            self.kwargs_seen: list[dict] = []

        def run(self, argv, **kwargs):
            self.kwargs_seen.append(kwargs)
            return super().run(argv, **kwargs)

    runner = TimeoutWatcher(_base_outputs())
    orch = CampaignOrchestrator(
        engagement_id="timeout-eng",
        beachhead=Beachhead.LINUX,
        operator=OperatorMode.LINUX,
        automation_root=automation_root,
        graph_path=fixture_graph,
        ledger_root=tmp_path / "ledgers",
        runner=runner,
        node_ids="TD",
    )
    orch.run("5", dry_run=False, stop_on_hitl=False)
    assert runner.kwargs_seen == [{"timeout_seconds": 30}]


# ---------------------------------------------------------------------------
# Teardown persistence + report + small fixes
# ---------------------------------------------------------------------------

def test_teardown_queue_persistence_roundtrip(tmp_path: Path) -> None:
    queue = TeardownQueue()
    queue.register("node-a", "host1", ["rm", "x"], "cleanup a")
    action = queue.register("node-b", "host2", ["rm", "y"], "cleanup b")
    action.executed = True
    action.success = True
    path = tmp_path / "teardown.json"
    save_queue(path, queue)
    loaded = load_queue(path)
    assert [a.name for a in loaded.all_actions] == ["node-a", "node-b"]
    assert loaded.all_actions[1].executed is True
    assert len(loaded.pending) == 1


def test_engagement_report_bundle_and_masking(tmp_path: Path) -> None:
    from redstrike.reporting.engagement import (
        load_engagement_bundle,
        render_engagement_json,
        render_engagement_markdown,
    )

    root = tmp_path / "engagements"
    session = CampaignSession("report-eng", beachhead="windows", profile="gated", ledger_root=root)
    session.state.approve("dcsync", note="ok")
    session.store.save(session.state)
    ledger = CredentialLedger("report-eng", root=root)
    ledger.put(Credential(name="seed", username="analyst", password="hunter2", nt_hash="a" * 32))

    bundle = load_engagement_bundle("report-eng", root=root)
    md = render_engagement_markdown(bundle)
    assert "RedStrike Engagement Report" in md
    assert "hunter2" not in md and "***" in md or "…" in md
    assert "- [x]" not in md  # no fabricated teardown entries

    json_bundle = render_engagement_json(bundle)
    masked = next(entry for entry in json_bundle["credentials"] if entry["name"] == "seed")
    assert masked["has_password"] is True
    assert "password" not in masked

    raw = load_engagement_bundle("report-eng", root=root, include_secrets=True)
    raw_cred = next(entry for entry in raw["credentials"] if entry["name"] == "seed")
    assert raw_cred["password"] == "hunter2"


def test_jobs_completed_dedupe_ttl() -> None:
    from redstrike.api.jobs import JobStatus, JobStore

    release = threading.Event()
    started = threading.Event()

    def worker(_request: ADRequest) -> OperationResponse:
        started.set()
        release.wait(timeout=5)
        return OperationResponse(success=True)

    request = ADRequest(target="host01", domain="corp.local")
    store = JobStore(completed_ttl_seconds=0.0)
    job1 = store.create("domain_users", request, worker)
    assert started.wait(timeout=5)
    duplicate_running = store.create("domain_users", request, worker)
    assert duplicate_running.id == job1.id  # RUNNING still dedupes

    release.set()
    deadline = time.time() + 5
    while store.get(job1.id).status is not JobStatus.COMPLETED and time.time() < deadline:
        time.sleep(0.02)
    assert store.get(job1.id).status is JobStatus.COMPLETED

    job2 = store.create("domain_users", request, worker)
    assert job2.id != job1.id  # TTL=0 disables completed dedupe (fresh run)


def test_verify_expected_error_token_must_be_bounded() -> None:
    vague = verify_step_output(
        node_id="T999", return_code=1, stdout="NT_STATUS_ACCESS_DENIED", expected_errors=["denied"]
    )
    assert vague.verified is False  # short token no longer waives a different failure
    exact = verify_step_output(
        node_id="T028",
        return_code=0,
        stdout="NT_STATUS_ACCESS_DENIED\nT028_OK",
        expected_errors=["NT_STATUS_ACCESS_DENIED"],
    )
    assert exact.verified is True


def test_http_call_spec_never_ssh_wrapped() -> None:
    spec = CallSpec(kind=CallKind.HTTP, url="http://example/api", method="GET")
    plan = StepPlan(
        node_id="H1",
        title="http node",
        phase=1,
        path=ExecutionPath.WINDOWS,
        beachhead=Beachhead.WINDOWS,
        argv=spec.to_display_command(),
        uses_windows_exec=False,
        mechanism="intent:http.test",
        script="",
        requires_cred=None,
        produces_cred=None,
        call_spec=spec,
    )
    assert argv_for_plan(plan) is spec


def test_parse_branches_semantics_preserved() -> None:
    assert parse_branches(None) == {"spine"}
    assert parse_branches("a,b") == {"A", "B"}
    assert parse_branches("SQL-AI") == {"sql-ai"}
    assert parse_branches("all") == {"spine", "A", "B", "C", "D", "E", "F", "G", "H", "sql-ai"}


def test_cli_profile_choices_cover_policy_profiles() -> None:
    from redstrike.cli.campaign import profile_choices

    choices = profile_choices()
    assert {"validate-gated", "adcs-deep", "forest-trust-review"} <= set(choices)
    assert "ungated" in choices  # alias exposed


def test_scope_policy_methods() -> None:
    policy = load_scope_policy(None, profile="gated")
    policy.assert_target_in_scope("anything")  # empty lists: nothing to check
    strict = ScopePolicy(allowed_targets=["10.0.0.0/24"], allowed_domains=["corp.local"])
    strict.assert_target_in_scope("10.0.0.7", "corp.local")
    with pytest.raises(PermissionError):
        strict.assert_target_in_scope("203.0.113.5")
    with pytest.raises(PermissionError):
        strict.assert_target_in_scope("10.0.0.7", "evil.example")


# ---------------------------------------------------------------------------
# Leftover 1: evidence/findings persistence + report join
# ---------------------------------------------------------------------------

def test_service_persists_evidence_and_findings(tmp_path: Path, monkeypatch) -> None:
    from redstrike.ad.service import ActiveDirectoryAssessmentService
    from redstrike.reporting.engagement import (
        load_engagement_bundle,
        render_engagement_markdown,
    )
    from redstrike.runtime.evidence_store import EvidenceStore

    monkeypatch.setenv("REDSTRIKE_HOME", str(tmp_path))

    class StubRunner:
        def run(self, argv, **kwargs) -> CommandResult:
            return CommandResult(
                command=list(argv),
                return_code=0,
                stdout=(
                    "* Lockout threshold: None\n"
                    "$krb5tgs$23$*svc$CORP.LOCAL$spn*$aa11bb22cc33dd44ee55ff6677889900\n"
                ),
                stderr="",
                duration_seconds=0.0,
            )

    service = ActiveDirectoryAssessmentService(
        load_scope_policy(None, profile="gated"), runner=StubRunner()
    )
    request = ADRequest(target="dc01.corp.local", domain="corp.local", engagement_id="ev-eng")
    response = service.password_policy(request)
    assert response.findings and response.findings[0].risk.value == "high"

    store = EvidenceStore("ev-eng")
    assert store.persisted()
    assert len(store.evidence()) == 1
    assert len(store.findings()) == 1

    CampaignSession("ev-eng", ledger_root=tmp_path / "engagements").start()
    bundle = load_engagement_bundle("ev-eng", root=tmp_path / "engagements")
    assert bundle["summary"]["findings"] == 1
    assert bundle["summary"]["evidence"] == 1

    markdown = render_engagement_markdown(bundle)
    assert "lockout threshold" in markdown.lower()
    assert "$krb5tgs$" not in markdown  # raw output scrubbed in the report

    raw = load_engagement_bundle("ev-eng", root=tmp_path / "engagements", include_secrets=True)
    # The service scrubs EvidenceRecord.raw_output at capture time (DES-03);
    # include_secrets cannot recover material that was never persisted.
    assert "$krb5tgs$" not in raw["evidence"][0]["raw_output"]
    assert "[REDACTED:kerberoast]" in raw["evidence"][0]["raw_output"]


def test_stale_evidence_stores_merge_findings_and_failed_replace_preserves_file(
    tmp_path: Path, monkeypatch
) -> None:
    from redstrike.core.models import Finding
    from redstrike.runtime import evidence_store as evidence_module
    from redstrike.runtime.evidence_store import EvidenceStore

    first = EvidenceStore("concurrent-evidence", root=tmp_path)
    second = EvidenceStore("concurrent-evidence", root=tmp_path)
    first.record(findings=[Finding(id="finding-a", title="A", risk="high", target="host-a", summary="one")])
    second.record(findings=[Finding(id="finding-b", title="B", risk="medium", target="host-b", summary="two")])
    persisted = EvidenceStore("concurrent-evidence", root=tmp_path).findings()
    assert {finding.id for finding in persisted} == {"finding-a", "finding-b"}

    path = first.findings_path
    previous = path.read_bytes()
    real_replace = evidence_module.os.replace

    def fail_findings_replace(source, destination):
        if Path(destination) == path:
            raise OSError("injected findings replace failure")
        return real_replace(source, destination)

    monkeypatch.setattr(evidence_module.os, "replace", fail_findings_replace)
    with pytest.raises(OSError, match="injected findings replace failure"):
        first.record(findings=[Finding(id="finding-c", title="C", risk="low", target="host-c", summary="three")])
    assert path.read_bytes() == previous
    assert list(path.parent.glob("findings.*.tmp")) == []


def test_engagement_transaction_recovers_all_store_files_after_interrupted_commit(
    tmp_path: Path, monkeypatch
) -> None:
    from redstrike.core.models import EvidenceRecord, Finding
    from redstrike.runtime import filelock
    from redstrike.runtime.evidence_store import EvidenceStore
    from redstrike.runtime.filelock import EngagementFileLock, EngagementTransaction

    engagement = tmp_path / "transaction-eng"
    store = EngagementStore("transaction-eng", root=tmp_path)
    ledger = CredentialLedger("transaction-eng", root=tmp_path)
    evidence = EvidenceStore("transaction-eng", root=tmp_path)
    state = store.get_or_create()
    ledger.put(Credential(name="old", username="operator"))
    evidence.record(
        evidence=EvidenceRecord(
            technique="old",
            target="host",
            tool="test",
            command=[],
            raw_output="old evidence",
        ),
        findings=[Finding(id="old-finding", title="Old", risk="low", target="host", summary="old")],
    )
    queue = TeardownQueue()
    queue.register("old", "host", ["undo-old"], "old cleanup")
    save_queue(engagement / "teardown.json", queue)
    old_evidence = evidence.evidence_path.read_bytes()
    replace_file = filelock._replace_file

    def interrupted_replace(directory, name, payload):
        if name == "findings.json":
            raise OSError("simulated crash during multi-file commit")
        if name == "evidence.jsonl" and payload == old_evidence:
            raise OSError("simulated crash during rollback")
        return replace_file(directory, name, payload)

    state.completed_nodes["verified-node"] = {"verified_at": "now", "phase": "1"}
    queue.register("new", "host", ["undo-new"], "new cleanup")
    with monkeypatch.context() as patcher:
        patcher.setattr(filelock, "_replace_file", interrupted_replace)
        with pytest.raises(OSError, match="simulated crash"), EngagementTransaction(engagement):
            store.save(state)
            ledger.put(Credential(name="new", username="operator"))
            evidence.record(
                evidence=EvidenceRecord(
                    technique="new",
                    target="host",
                    tool="test",
                    command=[],
                    raw_output="new evidence",
                ),
                findings=[
                    Finding(
                        id="new-finding",
                        title="New",
                        risk="medium",
                        target="host",
                        summary="new",
                    )
                ],
            )
            save_queue(engagement / "teardown.json", queue)

    assert (engagement / ".transaction.json").is_file()
    # Every store reader takes this lock, which replays the durable intent before
    # exposing any of the per-file snapshots to the caller.
    with EngagementFileLock(engagement):
        pass
    assert not (engagement / ".transaction.json").exists()
    assert "verified-node" in store.load().completed_nodes
    assert CredentialLedger("transaction-eng", root=tmp_path).names() == ["new", "old"]
    recovered_evidence = EvidenceStore("transaction-eng", root=tmp_path)
    assert {item.technique for item in recovered_evidence.evidence()} == {"old", "new"}
    assert {item.id for item in recovered_evidence.findings()} == {
        "old-finding",
        "new-finding",
    }
    assert {item.name for item in load_queue(engagement / "teardown.json").all_actions} == {
        "old",
        "new",
    }


def test_engagement_transaction_discards_uncommitted_buffers(tmp_path: Path) -> None:
    from redstrike.runtime.filelock import EngagementTransaction, atomic_write

    directory = tmp_path / "aborted-eng"
    with pytest.raises(ValueError, match="abort before commit"), EngagementTransaction(directory):
        atomic_write(directory / "state.json", '{"status":"new"}\n')
        raise ValueError("abort before commit")
    assert not (directory / "state.json").exists()
    assert not (directory / ".transaction.json").exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits are not Windows ACLs")
def test_evidence_store_uses_private_posix_permissions(tmp_path: Path) -> None:
    import stat

    from redstrike.core.models import EvidenceRecord, Finding
    from redstrike.runtime.evidence_store import EvidenceStore

    store = EvidenceStore("private-evidence", root=tmp_path)
    store.record(
        evidence=EvidenceRecord(
            technique="password-policy",
            target="dc01.example.test",
            tool="test",
            command=["query"],
            raw_output="potentially-sensitive output",
        ),
        findings=[Finding(id="private-finding", title="Finding", risk="high", target="dc01", summary="detail")],
    )

    assert stat.S_IMODE(store.dir.stat().st_mode) == 0o700
    for path in (store.dir / ".lock", store.evidence_path, store.findings_path):
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_service_without_engagement_id_persists_nothing(tmp_path: Path, monkeypatch) -> None:
    from redstrike.ad.service import ActiveDirectoryAssessmentService

    monkeypatch.setenv("REDSTRIKE_HOME", str(tmp_path))

    class StubRunner:
        def run(self, argv, **kwargs) -> CommandResult:
            return CommandResult(command=list(argv), return_code=0, stdout="x", stderr="", duration_seconds=0.0)

    service = ActiveDirectoryAssessmentService(
        load_scope_policy(None, profile="gated"), runner=StubRunner()
    )
    service.domain_users(ADRequest(target="dc01.corp.local", domain="corp.local"))
    assert not (tmp_path / "engagements").exists()


# ---------------------------------------------------------------------------
# Leftover 2: non-idempotent nodes refuse automatic re-runs
# ---------------------------------------------------------------------------

def test_non_idempotent_unverified_attempt_guarded(
    tmp_path: Path, automation_root: Path, fixture_graph: Path
) -> None:
    outputs = _base_outputs()
    outputs["nonidem.sh"] = _ok(["s/nonidem.sh"], "no marker\n")
    orch, _runner = _orchestrator(tmp_path, automation_root, fixture_graph, outputs, node_ids="NONIDEM")
    first = orch.run("6", dry_run=False, stop_on_hitl=False)
    assert first[0].verified is False
    assert orch.state.attempted_nodes["NONIDEM"]["verified"] is False

    orch2, runner2 = _orchestrator(tmp_path, automation_root, fixture_graph, outputs, node_ids="NONIDEM")
    guarded = orch2.run("6", dry_run=False, stop_on_hitl=False, resume=True)
    assert guarded[0].skipped is True
    assert "non-idempotent" in (guarded[0].skip_reason or "")
    assert runner2.calls == []  # never re-executed automatically

    forced = orch2.run("6", dry_run=False, stop_on_hitl=False, resume=True, rerun=True)
    assert runner2.calls  # --rerun forces it
    assert forced[0].verified is False  # still fails, but it RAN


def test_idempotent_default_reruns_after_unverified(
    tmp_path: Path, automation_root: Path, fixture_graph: Path
) -> None:
    outputs = _base_outputs(base_stdout="no marker\n")
    orch, _runner = _orchestrator(tmp_path, automation_root, fixture_graph, outputs, node_ids="BASE")
    orch.run("1", dry_run=False, stop_on_hitl=False)  # unverified attempt recorded

    orch2, runner2 = _orchestrator(tmp_path, automation_root, fixture_graph, outputs, node_ids="BASE")
    again = orch2.run("1", dry_run=False, stop_on_hitl=False, resume=True)
    assert runner2.calls  # idempotent/unknown nodes still re-run on resume
    assert again[0].verified is False


# ---------------------------------------------------------------------------
# Leftover 3: shared SQLite rate window
# ---------------------------------------------------------------------------

def test_sqlite_rate_window_shared_across_instances(tmp_path: Path) -> None:
    from redstrike.api.ratelimit import SqliteRateWindow
    from redstrike.core.errors import RateLimitExceededError

    db = tmp_path / "rl.db"
    first = SqliteRateWindow(db)
    second = SqliteRateWindow(db)
    first.check("caller|/ad/users", 2, 60.0)
    second.check("caller|/ad/users", 2, 60.0)  # shared budget
    with pytest.raises(RateLimitExceededError):
        first.check("caller|/ad/users", 2, 60.0)
    second.check("other-caller|/ad/users", 2, 60.0)  # independent key


def test_api_rate_limit_uses_shared_db(tmp_path: Path, monkeypatch) -> None:
    from fastapi.testclient import TestClient
    from test_api import _OkService

    from redstrike.api import server

    monkeypatch.setattr(server, "ActiveDirectoryAssessmentService", _OkService)
    scope = tmp_path / "scope.yaml"
    scope.write_text(
        'allowed_targets: ["10.0.0.0/24"]\nallowed_domains: ["corp.local"]\n'
        "rate_limit_requests: 2\nrate_limit_window_seconds: 60\n",
        encoding="utf-8",
    )
    app = server.create_app(scope_path=str(scope), rate_limit_db=str(tmp_path / "rl.db"))
    client = TestClient(app)
    payload = {"target": "10.0.0.5", "domain": "corp.local", "mode": "observe"}
    assert client.post("/ad/users", json=payload).status_code == 200
    assert client.post("/ad/users", json=payload).status_code == 200
    assert client.post("/ad/users", json=payload).status_code == 429


# ---------------------------------------------------------------------------
# Leftover 4: request-body size cap
# ---------------------------------------------------------------------------

def test_api_rejects_oversized_body(monkeypatch) -> None:
    from fastapi.testclient import TestClient
    from test_api import _OkService

    from redstrike.api import server

    monkeypatch.setattr(server, "ActiveDirectoryAssessmentService", _OkService)
    monkeypatch.setenv("REDSTRIKE_MAX_BODY_BYTES", "256")
    client = TestClient(server.create_app())

    oversized = client.post("/campaign/status", json={"engagement_id": "x", "objective": "y" * 400})
    assert oversized.status_code == 413
    assert "exceeds" in oversized.json()["detail"]

    assert client.get("/health").status_code == 200  # normal traffic unaffected


def test_direct_c2_route_enforces_scope_and_risk(tmp_path: Path) -> None:
    from fastapi.testclient import TestClient

    from redstrike.api import server

    scope = tmp_path / "scope.yaml"
    scope.write_text(
        'allowed_targets: ["192.0.2.10"]\nallowed_domains: ["corp.local"]\n'
        "require_scope: true\nallow_high_risk: false\n",
        encoding="utf-8",
    )
    app = server.create_app(scope_path=str(scope), api_key="secret-key")
    client = TestClient(app)

    # 1. Out-of-scope target rejected with 403
    res_out = client.post(
        "/c2/psexec",
        json={"session_id": "sess-1", "target": "192.0.2.250"},
        headers={"X-API-Key": "secret-key"},
    )
    assert res_out.status_code == 403

    # 2. A targetless remote command still cannot pass this policy's
    #    high-risk denial. Live-session host scope is checked after this gate.
    res_targetless = client.post(
        "/c2/shell",
        json={"session_id": "sess-1", "command": "whoami"},
        headers={"X-API-Key": "secret-key"},
    )
    assert res_targetless.status_code == 403
    assert "High-risk C2 operation forbidden" in res_targetless.json()["detail"]

    # 3. High risk operation rejected when allow_high_risk is False even if target in scope
    res_high_risk = client.post(
        "/c2/psexec",
        json={"session_id": "sess-1", "target": "192.0.2.10"},
        headers={"X-API-Key": "secret-key"},
    )
    assert res_high_risk.status_code == 403
    assert "High-risk C2 operation forbidden" in res_high_risk.json()["detail"]


def test_gated_server_blocks_in_scope_c2_dispatch(tmp_path: Path, monkeypatch) -> None:
    from fastapi.testclient import TestClient

    from redstrike.api import server

    scope = tmp_path / "scope.yaml"
    scope.write_text(
        'allowed_targets: ["192.0.2.0/24"]\nallowed_domains: ["corp.local"]\n'
        "require_scope: true\nallow_high_risk: true\n",
        encoding="utf-8",
    )
    dispatched = []
    monkeypatch.setattr(server, "c2_shell", lambda req: dispatched.append(req) or {"ok": True})
    client = TestClient(server.create_app(scope_path=str(scope), api_key="secret-key"))
    response = client.post(
        "/c2/shell",
        json={"session_id": "sess-1", "command": "whoami", "target": "192.0.2.10"},
        headers={"X-API-Key": "secret-key"},
    )
    assert response.status_code == 403
    assert "explicitly ungated" in response.json()["detail"]
    assert dispatched == []


def test_c2_shell_requires_high_risk_policy_in_cadre_integration(
    tmp_path: Path, monkeypatch
) -> None:
    from fastapi.testclient import TestClient

    from redstrike.api import server

    monkeypatch.setenv("CADRE_ROOT", str(tmp_path / "CADRE"))
    scope = tmp_path / "scope.yaml"
    scope.write_text(
        'allowed_targets: ["192.0.2.0/24"]\nallowed_domains: ["corp.local"]\n'
        "require_scope: true\nallow_high_risk: false\n",
        encoding="utf-8",
    )
    dispatched = []
    monkeypatch.setattr(server, "c2_shell", lambda req: dispatched.append(req) or {"ok": True})
    client = TestClient(server.create_app(scope_path=str(scope)))
    response = client.post(
        "/c2/shell",
        json={"session_id": "sess-1", "command": "whoami", "target": "192.0.2.10"},
    )
    assert response.status_code == 403
    assert "High-risk C2 operation forbidden" in response.json()["detail"]
    assert dispatched == []


def test_ungated_server_requires_scope_before_c2_dispatch(tmp_path: Path, monkeypatch) -> None:
    from fastapi.testclient import TestClient

    from redstrike.api import server

    monkeypatch.setenv("CADRE_ROOT", str(tmp_path / "CADRE"))
    scope = tmp_path / "scope.yaml"
    scope.write_text(
        'allowed_targets: ["192.0.2.0/24"]\nallowed_domains: ["corp.local"]\n',
        encoding="utf-8",
    )
    dispatched = []
    c2_client = _FakeScopedC2Client(
        [C2Session(
            id="sess-1", backend=C2Backend.SLIVER,
            hostname="dc01.corp.local", username="operator",
        )],
        dispatched,
    )
    monkeypatch.setattr("redstrike.c2.get_c2_client", lambda *_args, **_kwargs: c2_client)
    client = TestClient(server.create_app(scope_path=str(scope), ungated=True))
    response = client.post(
        "/c2/shell",
        json={"session_id": "sess-1", "command": "whoami", "target": "192.0.2.10"},
    )
    assert response.status_code == 200
    assert len(dispatched) == 1
    out_of_scope = client.post(
        "/c2/shell",
        json={"session_id": "sess-1", "command": "whoami", "target": "192.0.3.10"},
    )
    assert out_of_scope.status_code == 403
    assert len(dispatched) == 1


class _FakeScopedC2Client:
    def __init__(self, sessions, dispatched):
        self.sessions = sessions
        self.dispatched = dispatched
        self.last_error = None

    def list_sessions(self):
        return self.sessions

    def shell(self, session_id, command, timeout_seconds=60):
        self.dispatched.append((session_id, command))
        return CommandResult(
            command=["c2:fake", session_id, command],
            return_code=0,
            stdout="ok",
            stderr="",
            duration_seconds=0.01,
        )


def test_direct_c2_binds_authorization_to_live_session_host(
    tmp_path: Path, monkeypatch
) -> None:
    from fastapi.testclient import TestClient

    from redstrike.api import server

    monkeypatch.setenv("CADRE_ROOT", str(tmp_path / "CADRE"))
    scope = tmp_path / "scope.yaml"
    scope.write_text(
        'allowed_targets: ["192.0.2.0/24"]\nallowed_domains: ["corp.local"]\n',
        encoding="utf-8",
    )
    dispatched = []
    fake = _FakeScopedC2Client(
        [C2Session(
            id="sess-1", backend=C2Backend.SLIVER,
            hostname="host.outside.example", username="operator",
        )],
        dispatched,
    )
    monkeypatch.setattr("redstrike.c2.get_c2_client", lambda *_args, **_kwargs: fake)
    client = TestClient(server.create_app(scope_path=str(scope), ungated=True))

    denied = client.post(
        "/c2/shell",
        json={
            "session_id": "sess-1",
            "command": "whoami",
            "target": "192.0.2.10",
        },
    )
    assert denied.status_code == 403
    assert "outside allowed scope" in denied.json()["detail"]
    assert dispatched == []

    # A session hostname covered by allowed_domains remains taskable without
    # duplicating a caller-controlled target field (the MCP client contract).
    fake.sessions = [C2Session(
        id="sess-1", backend=C2Backend.SLIVER,
        hostname="dc01.corp.local", username="operator",
    )]
    allowed = client.post(
        "/c2/shell", json={"session_id": "sess-1", "command": "whoami"}
    )
    assert allowed.status_code == 200
    assert allowed.json()["ok"] is True
    assert dispatched == [("sess-1", "whoami")]


def test_campaign_c2_scope_uses_selected_session_host(
    tmp_path: Path, automation_root: Path
) -> None:
    graph = tmp_path / "c2-session.yaml"
    graph.write_text(
        "version: 1\nname: session-scope\nnodes:\n"
        "  - id: C2SCOPE\n"
        "    phase: 1\n"
        "    path: c2_implant\n"
        "    beachheads: [session]\n"
        "    title: scoped C2 command\n"
        "    intent: c2.sliver.shell\n"
        "    intent_args: {session_id: selected-session, command: whoami}\n"
        "    targets: [192.0.2.10]\n",
        encoding="utf-8",
    )
    policy = ScopePolicy(
        allowed_targets=["192.0.2.0/24"],
        allowed_domains=["corp.local"],
        allow_high_risk=True,
    )
    dispatched = []
    fake = _FakeScopedC2Client(
        [C2Session(
            id="selected-session", backend=C2Backend.SLIVER,
            hostname="host.outside.example", username="operator",
        )],
        dispatched,
    )
    orch = CampaignOrchestrator(
        engagement_id="session-scope-outside",
        beachhead=Beachhead.SESSION,
        automation_root=automation_root,
        graph_path=graph,
        ledger_root=tmp_path / "ledgers",
        scope_policy=policy,
        runner=CommandRunner(c2_client=fake),
        c2_enabled=True,
        c2_backend=C2Backend.SLIVER,
    )

    blocked = orch.run("1", dry_run=False, stop_on_hitl=False)
    assert blocked[0].skipped is True
    assert "outside allowed scope" in (blocked[0].skip_reason or "")
    assert dispatched == []

    in_scope_client = _FakeScopedC2Client(
        [C2Session(
            id="selected-session", backend=C2Backend.SLIVER,
            hostname="dc01.corp.local", username="operator",
        )],
        dispatched,
    )
    in_scope = CampaignOrchestrator(
        engagement_id="session-scope-inside",
        beachhead=Beachhead.SESSION,
        automation_root=automation_root,
        graph_path=graph,
        ledger_root=tmp_path / "ledgers",
        scope_policy=policy,
        runner=CommandRunner(c2_client=in_scope_client),
        c2_enabled=True,
        c2_backend=C2Backend.SLIVER,
    )
    allowed = in_scope.run("1", dry_run=False, stop_on_hitl=False)
    assert allowed[0].skipped is False
    assert dispatched == [("selected-session", "whoami")]


def test_direct_c2_stack_binds_scope_to_session_host(tmp_path: Path, monkeypatch) -> None:
    from fastapi.testclient import TestClient

    from redstrike.api import server

    monkeypatch.setenv("CADRE_ROOT", str(tmp_path / "CADRE"))
    scope = tmp_path / "scope.yaml"
    scope.write_text(
        'allowed_targets: ["192.0.2.0/24"]\nallowed_domains: ["corp.local"]\n',
        encoding="utf-8",
    )

    class FakeStackClient:
        def __init__(self, endpoint=None):
            self.dispatched = []

        def sessions(self, backend=None):
            return {
                "sessions": [{
                    "id": "agent-1", "backend": backend,
                    "hostname": "host.outside.example", "is_alive": True,
                }],
                "backends": {backend: {"ok": True}},
            }

        def task(self, **kwargs):
            self.dispatched.append(kwargs)
            return {"ok": True, "task_id": "task-1"}

    instances = []

    def create_stack_client(endpoint=None):
        instance = FakeStackClient(endpoint)
        instances.append(instance)
        return instance

    monkeypatch.setattr("redstrike.c2.stack.C2StackClient", create_stack_client)
    client = TestClient(server.create_app(scope_path=str(scope), ungated=True))
    denied = client.post(
        "/c2/stack/task",
        json={
            "backend": "havoc",
            "session_id": "agent-1",
            "command": "whoami",
            "target": "192.0.2.10",
        },
    )
    assert denied.status_code == 403
    assert "outside allowed scope" in denied.json()["detail"]
    assert instances[0].dispatched == []


def test_c2_api_routes_only_use_operator_configured_endpoints(
    tmp_path: Path, monkeypatch
) -> None:
    from fastapi.testclient import TestClient

    from redstrike.api import server

    monkeypatch.setenv(
        "REDSTRIKE_C2_MERIDIAN_COMMAND",
        "docker exec -i c2stack-meridian-1 meridian",
    )
    monkeypatch.setenv("C2STACK_PORTAL_URL", "https://portal.operator.test/")
    direct_calls = []
    stack_calls = []

    class FakeDirectClient:
        last_error = None

        def list_sessions(self):
            return []

    monkeypatch.setattr(
        "redstrike.c2.get_c2_client",
        lambda backend, endpoint=None: direct_calls.append((backend, endpoint)) or FakeDirectClient(),
    )
    monkeypatch.setattr(
        server,
        "c2_stack_status",
        lambda payload: stack_calls.append(payload.endpoint) or {"ok": True},
    )
    client = TestClient(server.create_app())

    # A Meridian endpoint is an argv string; request input cannot pick a local
    # executable, even on the read-only session-discovery route.
    rejected_command = client.post(
        "/c2/sessions",
        json={"backend": "meridian", "endpoint": "python -c print(owned)"},
    )
    assert rejected_command.status_code == 403
    assert direct_calls == []

    # A portal override also cannot redirect server requests or credentials.
    rejected_portal = client.post(
        "/c2/stack/status", json={"endpoint": "https://attacker.example"}
    )
    assert rejected_portal.status_code == 403
    assert stack_calls == []

    # The documented whitespace-containing Meridian command remains valid
    # when it exactly matches operator startup configuration.
    configured_meridian = "docker exec -i c2stack-meridian-1 meridian"
    allowed_sessions = client.post(
        "/c2/sessions",
        json={"backend": "meridian", "endpoint": configured_meridian},
    )
    assert allowed_sessions.status_code == 200
    assert direct_calls == [("meridian", configured_meridian)]

    # A trailing slash is normalized, but the configured URL remains the only
    # portal the route can contact.
    allowed_status = client.post(
        "/c2/stack/status", json={"endpoint": "https://portal.operator.test"}
    )
    assert allowed_status.status_code == 200
    assert stack_calls == ["https://portal.operator.test/"]


def test_campaign_api_rejects_endpoint_override_before_campaign_start(
    monkeypatch,
) -> None:
    from fastapi.testclient import TestClient

    from redstrike.api import server

    calls = []
    monkeypatch.setattr(
        server,
        "campaign_run_phase",
        lambda payload, **kwargs: calls.append(payload) or {"ok": True},
    )
    client = TestClient(server.create_app())
    response = client.post(
        "/campaign/run_phase",
        json={
            "engagement_id": "endpoint-guard",
            "dry_run": True,
            "c2_enabled": True,
            "c2_backend": "meridian",
            "c2_endpoint": "python -c print(owned)",
        },
    )
    assert response.status_code == 403
    assert calls == []

    # The same trust boundary applies when C2 was not pre-enabled on the
    # campaign request: a graph can still contain an explicit C2 intent.
    response = client.post(
        "/campaign/run_phase",
        json={
            "engagement_id": "endpoint-guard-graph-c2",
            "dry_run": True,
            "c2_enabled": False,
            "beachhead": "windows",
            "c2_backend": "mythic",
            "c2_endpoint": "https://attacker.example",
        },
    )
    assert response.status_code == 403
    assert calls == []


def test_direct_mythic_assembly_path_is_confined_to_api_file_root(
    tmp_path: Path, monkeypatch
) -> None:
    from fastapi.testclient import TestClient

    from redstrike.api import server
    from redstrike.core.models import C2Backend, C2Session, CommandResult

    monkeypatch.setenv("CADRE_ROOT", str(tmp_path / "CADRE"))
    scope = tmp_path / "scope.yaml"
    scope.write_text(
        'allowed_targets: ["host.scope.test"]\n'
        'allowed_domains: ["scope.test"]\n'
        'allow_high_risk: true\n'
        'ungated: true\n',
        encoding="utf-8",
    )
    assembly_root = tmp_path / "assemblies"
    assembly_root.mkdir()
    allowed_assembly = assembly_root / "Rubeus.exe"
    allowed_assembly.write_bytes(b"assembly")
    outside_assembly = tmp_path / "outside.exe"
    outside_assembly.write_bytes(b"outside")

    class FakeMythicClient:
        backend = C2Backend.MYTHIC
        last_error = None

        def __init__(self):
            self.assemblies = []

        def list_sessions(self):
            return [
                C2Session(
                    id="callback-7",
                    backend=C2Backend.MYTHIC,
                    hostname="host.scope.test",
                    username="operator",
                )
            ]

        def execute_assembly(self, session_id, assembly, args, timeout_seconds=120):
            self.assemblies.append(assembly)
            return CommandResult(
                command=["mythic", session_id, assembly],
                return_code=0,
                stdout="queued",
                stderr="",
                duration_seconds=0.01,
            )

    fake = FakeMythicClient()
    monkeypatch.setattr("redstrike.c2.get_c2_client", lambda *_args, **_kwargs: fake)
    monkeypatch.delenv("REDSTRIKE_API_C2_FILE_ROOT", raising=False)
    client = TestClient(server.create_app(scope_path=str(scope), ungated=True))

    denied = client.post(
        "/c2/execute-assembly",
        json={
            "backend": "mythic",
            "session_id": "callback-7",
            "assembly": str(outside_assembly),
            "target": "host.scope.test",
        },
    )
    assert denied.status_code == 403
    assert fake.assemblies == []

    monkeypatch.setenv("REDSTRIKE_API_C2_FILE_ROOT", str(assembly_root))
    allowed = client.post(
        "/c2/execute-assembly",
        json={
            "backend": "mythic",
            "session_id": "callback-7",
            "assembly": "Rubeus.exe",
            "target": "host.scope.test",
        },
    )
    assert allowed.status_code == 200
    assert fake.assemblies == [str(allowed_assembly.resolve())]


def test_cloud_only_policy_does_not_authorize_graph_host_targets(tmp_path: Path) -> None:
    from redstrike.runtime.beachhead import Beachhead

    graph = tmp_path / "cloud-only-scope.yaml"
    graph.write_text(
        "version: 1\nname: cloud-only-scope\nnodes:\n"
        "  - id: TARGET-AS-HOST\n"
        "    phase: 1\n"
        "    path: linux\n"
        "    beachheads: [linux]\n"
        "    title: unclassified target\n"
        "    script: echo should-not-run\n"
        "    targets: [attacker.onmicrosoft.com]\n",
        encoding="utf-8",
    )
    orch = CampaignOrchestrator(
        engagement_id="cloud-only-targets",
        beachhead=Beachhead.LINUX,
        automation_root=tmp_path,
        graph_path=graph,
        ledger_root=tmp_path / "ledgers",
        scope_policy=ScopePolicy(allowed_tenants=["contoso.onmicrosoft.com"]),
    )

    reason = orch._scope_block_reason(orch.graph.nodes[0])
    assert reason is not None
    assert "allowed_targets" in reason


def test_campaign_dry_run_does_not_resolve_c2_sessions(
    tmp_path: Path,
) -> None:
    from redstrike.runtime.beachhead import Beachhead

    graph = tmp_path / "c2-preview.yaml"
    graph.write_text(
        "version: 1\nname: c2-preview\nnodes:\n"
        "  - id: PREVIEW-C2\n"
        "    phase: 1\n"
        "    path: c2_implant\n"
        "    beachheads: [session]\n"
        "    title: C2 preview\n"
        "    intent: c2.meridian.shell\n"
        "    intent_args: {command: whoami}\n",
        encoding="utf-8",
    )

    class SessionLookupSpy:
        calls = 0

        def list_sessions(self):
            self.calls += 1
            raise AssertionError("dry-run must not query a C2 adapter")

    lookup = SessionLookupSpy()
    orch = CampaignOrchestrator(
        engagement_id="c2-preview-no-lookup",
        beachhead=Beachhead.SESSION,
        automation_root=tmp_path,
        graph_path=graph,
        ledger_root=tmp_path / "ledgers",
        runner=CommandRunner(c2_client=lookup),
        c2_enabled=True,
        c2_backend=C2Backend.MERIDIAN,
    )
    results = orch.run("1", dry_run=True, stop_on_hitl=True)
    assert results
    assert lookup.calls == 0


def test_api_c2_file_paths_are_confined_to_configured_root(
    tmp_path: Path, monkeypatch
) -> None:
    from fastapi.testclient import TestClient

    from redstrike.api import server

    monkeypatch.setenv("C2STACK_PORTAL_URL", "http://127.0.0.1:8000")
    monkeypatch.delenv("REDSTRIKE_API_C2_FILE_ROOT", raising=False)
    stage_calls = []
    build_calls = []
    monkeypatch.setattr(
        server,
        "c2_stack_stage",
        lambda payload: stage_calls.append((payload.path, payload.content_b64)) or {"ok": True},
    )
    monkeypatch.setattr(
        server,
        "c2_stack_build",
        lambda payload: build_calls.append(payload.out) or {"ok": True},
    )
    client = TestClient(server.create_app())

    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"sensitive")
    denied_stage = client.post("/c2/stack/stage", json={"path": str(outside)})
    assert denied_stage.status_code == 403
    assert stage_calls == []

    # Inline content does not ask the API server to read a local file.
    inline_stage = client.post(
        "/c2/stack/stage", json={"content_b64": "cGF5bG9hZA==", "filename": "payload.bin"}
    )
    assert inline_stage.status_code == 200
    assert stage_calls == [(None, "cGF5bG9hZA==")]

    root = tmp_path / "allowed-files"
    root.mkdir()
    staged_file = root / "payload.bin"
    staged_file.write_bytes(b"payload")
    monkeypatch.setenv("REDSTRIKE_API_C2_FILE_ROOT", str(root))
    allowed_stage = client.post("/c2/stack/stage", json={"path": "payload.bin"})
    assert allowed_stage.status_code == 200
    assert stage_calls[-1][0] == str(staged_file.resolve())

    denied_build = client.post(
        "/c2/stack/build", json={"backend": "havoc", "out": str(outside)}
    )
    assert denied_build.status_code == 403
    assert build_calls == []

    allowed_build = client.post(
        "/c2/stack/build", json={"backend": "havoc", "out": "beacon.exe"}
    )
    assert allowed_build.status_code == 200
    assert build_calls == [str((root / "beacon.exe").resolve())]


def test_server_profile_isolation(tmp_path: Path) -> None:
    from redstrike.api import server
    from redstrike.runtime.hitl import hitl_required

    scope = tmp_path / "scope.yaml"
    scope.write_text(
        'allowed_targets: ["192.0.2.10"]\nallowed_domains: ["corp.local"]\n',
        encoding="utf-8",
    )

    # Create ungated app
    app_ungated = server.create_app(scope_path=str(scope), ungated=True)
    assert app_ungated.state.ungated is True

    # Immediately create a normal gated app
    app_gated = server.create_app(scope_path=str(scope), profile="gated")
    assert app_gated.state.ungated is False
    assert hitl_required("gated", policy=app_gated.state.policy) is True


def test_node_definition_drift_invalidates_cache(tmp_path: Path) -> None:
    from redstrike.runtime.graph import CampaignGraph, CampaignNode
    from redstrike.runtime.orchestrator import CampaignOrchestrator

    node_v1 = CampaignNode(
        id="WT001",
        phase=1.0,
        title="Original Script",
        path="local",
        beachheads=("windows",),
        script="original.sh",
        requires_cred=None,
        produces_cred=None,
        targets=("10.0.0.1",),
    )
    graph = CampaignGraph(name="test", version="1.0", nodes=[node_v1])
    orch = CampaignOrchestrator(
        engagement_id="drift-test",
        beachhead=Beachhead.LINUX,
        automation_root=tmp_path,
        ledger_root=tmp_path,
        resume=True,
    )
    orch.graph = graph

    # Record v1 completion with its fingerprint
    orch._record_completed(node_v1, finished_at="2026-10-08T00:00:00Z")
    assert "WT001" in orch.state.completed_nodes
    v1_fp = orch.state.completed_nodes["WT001"]["fingerprint"]

    # Now simulate node definition drift (changed script)
    node_v2 = CampaignNode(
        id="WT001",
        phase=1.0,
        title="Changed Script",
        path="local",
        beachheads=("windows",),
        script="changed.sh",
        requires_cred=None,
        produces_cred=None,
        targets=("10.0.0.1",),
    )
    orch.graph = CampaignGraph(name="test", version="1.0", nodes=[node_v2])

    v2_fp = orch._node_fingerprint(node_v2)
    assert v1_fp != v2_fp

    # Every material execution/verification field participates in the resume
    # fingerprint, including the path and HITL gate that used to be omitted.
    from dataclasses import replace

    baseline = orch._node_fingerprint(node_v1)
    for changes in (
        {"path": "remote"},
        {"hitl_gate": "dcsync"},
        {"timeout_seconds": 17},
        {"teardown": {"command": ["cleanup", "--target", "x"]}},
    ):
        assert orch._node_fingerprint(replace(node_v1, **changes)) != baseline


def test_mcp_forwards_api_key(monkeypatch) -> None:
    from redstrike.mcp import server as mcp_server

    captured_headers = {}

    def mock_post(url, json=None, headers=None, timeout=None):
        captured_headers.update(headers or {})
        class MockResp:
            def raise_for_status(self): pass
            def json(self): return {"ok": True}
        return MockResp()

    monkeypatch.setattr("requests.post", mock_post)
    mcp_server._post(
        "http://127.0.0.1:8890",
        "/health",
        {},
        api_key="forwarded-key-123",
    )
    assert captured_headers.get("X-API-Key") == "forwarded-key-123"


def test_clean_host_ipv6_and_ports() -> None:
    from redstrike.runtime.orchestrator import CampaignOrchestrator

    clean = CampaignOrchestrator._clean_host
    assert clean("192.168.1.50:443") == "192.168.1.50"
    assert clean("dc01.cadre.local:8080") == "dc01.cadre.local"
    assert clean("192.168.1.50") == "192.168.1.50"
    assert clean("[2001:db8::1]:8443") == "2001:db8::1"
    assert clean("[2001:db8::1]") == "2001:db8::1"
    assert clean("2001:db8::1") == "2001:db8::1"
    assert clean("") == ""
    assert clean(None) == ""


def test_resolve_graph_path_and_list_bundled() -> None:
    from redstrike.api.campaign import campaign_list_graphs
    from redstrike.runtime.graph import resolve_graph_path

    # Resolving bundled filename should find the graph in examples or redstrike/data
    resolved = resolve_graph_path(explicit="generic-ad-recon.yaml")
    assert resolved.is_file()
    assert resolved.name == "generic-ad-recon.yaml"

    # campaign_list_graphs must return bundled graphs without duplicate names
    res = campaign_list_graphs()
    graphs = res.get("graphs") or []
    assert len(graphs) >= 1
    filenames = [g["filename"] for g in graphs]
    assert len(filenames) == len(set(filenames))
    assert "generic-ad-recon.yaml" in filenames

