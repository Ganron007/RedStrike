"""Tests for report HTML/diff extensions and curated detection exports."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from redstrike.cli import report as report_cli
from redstrike.core.models import EvidenceRecord, Finding, RiskLevel
from redstrike.core.opsec import (
    INTENT_TECHNIQUES,
    OPSEC_CATALOG,
    opsec_for_intent,
    opsec_for_technique,
    technique_for_intent,
)
from redstrike.core.secrets import mask_secret
from redstrike.reporting.detections import render_detection_exports
from redstrike.reporting.engagement import (
    diff_engagement_bundles,
    normalize_engagement_bundle,
    render_engagement_diff_markdown,
)
from redstrike.reporting.html_report import (
    render_engagement_diff_html,
    render_engagement_html,
)
from redstrike.runtime.evidence_store import EvidenceStore
from redstrike.runtime.hitl import EngagementStore
from redstrike.runtime.intents import DEFAULT_REGISTRY
from redstrike.runtime.ledger import Credential, CredentialLedger


def _bundle(**overrides: Any) -> dict[str, Any]:
    bundle: dict[str, Any] = {
        "engagement_id": "eng-demo",
        "generated_at": "2027-01-01T00:00:00+00:00",
        "state": {
            "status": "complete",
            "beachhead": "windows",
            "operator": "linux",
            "pending_gate": None,
            "approved_gates": ["dcsync"],
            "completed_nodes": {
                "N1": {"verified_at": "t", "phase": "1", "intent": "rubeus.kerberoast"},
            },
        },
        "summary": {
            "steps": 1,
            "verified": 1,
            "unverified": 0,
            "credentials": 1,
            "findings": 1,
            "evidence": 1,
            "status": "complete",
            "pending_gate": None,
        },
        "approvals": [{"gate": "dcsync", "note": "operator approved", "ts": "t"}],
        "steps": [
            {
                "node_id": "N1",
                "title": "Kerberoast",
                "phase": 1,
                "mechanism": "direct",
                "verified": True,
                "verify_status": "verified",
                "skipped": False,
                "dry_run": False,
                "return_code": 0,
                "tool": "rubeus",
                "tool_version": "2.3.0",
                "started_at": "volatile",
            }
        ],
        "credentials": [
            {
                "name": "seed",
                "username": "analyst",
                "domain": "example.lab",
                "source": "seed",
                "cred_type": "password",
                "has_password": True,
                "has_nt_hash": False,
                "has_token": False,
                "password_mask": "***REDACTED***",
            }
        ],
        "teardown": [
            {
                "name": "N1",
                "target": "dc01.example.lab",
                "description": "remove test",
                "executed": False,
                "success": False,
            }
        ],
        "findings": [
            {
                "id": "f1",
                "title": "Kerberoastable account",
                "risk": "high",
                "target": "dc01.example.lab",
                "summary": "SPN findings",
                "evidence_ids": ["e1"],
                "mitre_attack": ["T1558.003"],
                "remediation": ["Rotate password"],
            }
        ],
        "evidence": [
            {
                "id": "e1",
                "observed_at": "volatile",
                "technique": "T1558.003",
                "target": "dc01.example.lab",
                "tool": "rubeus",
                "confidence": 0.8,
                "findings": ["f1"],
                "raw_output": "raw-output-sentinel",
            }
        ],
    }
    bundle.update(overrides)
    return bundle


def test_opsec_catalog_is_consistent_with_registry_and_profiles() -> None:
    known = set(DEFAULT_REGISTRY.known())
    assert set(INTENT_TECHNIQUES) <= known
    assert set(INTENT_TECHNIQUES.values()) <= set(OPSEC_CATALOG)
    for technique, profile in OPSEC_CATALOG.items():
        assert technique in profile.mitre_attack
        assert profile.expected_event_ids
        assert opsec_for_technique(technique) == profile
    assert opsec_for_intent("rubeus.kerberoast") == OPSEC_CATALOG["T1558.003"]
    assert technique_for_intent("kerbrute.spray") == "T1110.003"
    assert opsec_for_intent("unknown.intent") is None


def test_detection_exports_cover_catalog_and_are_deterministic() -> None:
    findings = [
        {
            "id": f"f-{technique}",
            "title": f"finding {technique}",
            "risk": "high",
            "target": "dc01.example.lab",
            "summary": "test",
            "evidence_ids": [],
            "mitre_attack": [technique],
            "remediation": [],
        }
        for technique in sorted(OPSEC_CATALOG)
    ]
    bundle = _bundle(findings=findings, evidence=[], state={**(_bundle()["state"]), "completed_nodes": {}})
    first = render_detection_exports(bundle)
    second = render_detection_exports(bundle)
    assert first == second
    assert first["count"] == len(OPSEC_CATALOG)
    assert len(first["sigma"]) == len(OPSEC_CATALOG)
    assert len(first["kql"]) == len(OPSEC_CATALOG)
    assert len(first["spl"]) == len(OPSEC_CATALOG)
    assert first["unmapped"] == []
    for rule in first["sigma"]:
        parsed = yaml.safe_load(yaml.safe_dump(rule))
        assert parsed["id"] == rule["id"]
        assert parsed["logsource"] == {"product": "windows", "service": "security"}
        assert parsed["detection"]["condition"] == "selection"
        assert parsed["tags"][0].startswith("attack.t")
        assert parsed["id"].count("-") == 4  # UUID string
        technique = parsed["tags"][0].replace("attack.", "").upper()
        entry = next(item for item in first["sigma"] if item["id"] == parsed["id"])
        assert technique.lower() in entry["tags"][0]
    # event IDs come from the OpsecProfile catalog, not invented per renderer
    sigma_by_tag = {rule["tags"][0]: rule for rule in first["sigma"]}
    assert sigma_by_tag["attack.t1558.003"]["detection"]["selection"]["EventID"] == 4769
    assert sigma_by_tag["attack.t1110.003"]["detection"]["selection"]["EventID"] == [4625, 4771]


def test_detection_exports_report_unmapped_techniques_and_intents() -> None:
    bundle = _bundle(
        findings=[
            {
                "id": "f1",
                "title": "Unknown issue",
                "risk": "medium",
                "target": "host",
                "summary": "unmapped",
                "evidence_ids": [],
                "mitre_attack": ["T9999"],
                "remediation": [],
            }
        ],
        evidence=[],
        state={
            "status": "running",
            "completed_nodes": {
                "A": {"intent": "custom.intent"},
                "B": {"intent": "certipy.find"},
            },
        },
    )
    export = render_detection_exports(bundle)
    assert export["unmapped"] == [
        {"technique": "T9999", "occurrences": 1, "sources": {"findings": 1, "evidence": 0, "intents": 0}}
    ]
    assert export["unmapped_intents"] == ["custom.intent"]
    assert any(item["technique"] == "T1649" for item in export["kql"])


def test_html_report_escapes_untrusted_values_and_hides_raw_output() -> None:
    bundle = _bundle(
        findings=[
            {
                "id": "f1",
                "title": '<script>alert("x")</script>',
                "risk": "high",
                "target": 'dc01"><img src=x onerror=alert(1)>',
                "summary": "summary & <b>bold</b>",
                "evidence_ids": ["e1"],
                "mitre_attack": ["T1558.003"],
                "remediation": ["remove <evil>"],
            }
        ],
        approvals=[{"gate": "dcsync", "note": "<img src=x onerror=alert(1)>", "ts": "t"}],
    )
    html = render_engagement_html(bundle)
    assert html.startswith("<!doctype html>")
    assert "RedStrike Engagement Report" in html
    assert "&lt;script&gt;" in html
    assert "<script>" not in html
    assert "<img" not in html
    assert "summary &amp; &lt;b&gt;bold&lt;/b&gt;" in html
    assert "http://" not in html and "https://" not in html
    assert "Content-Security-Policy" in html
    assert "raw-output-sentinel" not in html  # HTML executive report omits raw output
    assert "***REDACTED***" in html
    assert "hunter2" not in html
    assert "remove &lt;evil&gt;" in html


def test_html_diff_and_markdown_diff_are_deterministic_and_secret_free() -> None:
    previous = _bundle(
        engagement_id="prev",
        credentials=[
            {
                "name": "seed",
                "username": "analyst",
                "domain": "example.lab",
                "source": "seed",
                "cred_type": "password",
                "has_password": True,
                "has_nt_hash": False,
                "has_token": False,
                "password": "previous-secret",
                "password_mask": "***REDACTED***",
            }
        ],
    )
    current = _bundle(
        engagement_id="curr",
        credentials=[
            {
                "name": "seed",
                "username": "analyst",
                "domain": "example.lab",
                "source": "seed",
                "cred_type": "password",
                "has_password": True,
                "has_nt_hash": False,
                "has_token": False,
                "password": "current-secret",
                "password_mask": "***REDACTED***",
            }
        ],
    )
    # Raw secret changes alone are normalized away.
    assert (
        normalize_engagement_bundle(previous)["credentials"]
        == normalize_engagement_bundle(current)["credentials"]
    )
    unchanged = diff_engagement_bundles(current, previous)
    assert unchanged["has_changes"] is False
    assert "previous-secret" not in json.dumps(unchanged)
    assert "current-secret" not in json.dumps(unchanged)

    current["findings"].append(
        {
            "id": "f2",
            "title": "New finding",
            "risk": "medium",
            "target": "dc02.example.lab",
            "summary": "new",
            "evidence_ids": [],
            "mitre_attack": ["T1087.002"],
            "remediation": [],
        }
    )
    current["state"]["pending_gate"] = "dcsync"
    current["credentials"][0]["has_token"] = True
    diff = diff_engagement_bundles(current, previous)
    assert diff["has_changes"] is True
    assert diff["state"]["changed"]["pending_gate"] == {
        "previous": None,
        "current": "dcsync",
    }
    assert [item["key"] for item in diff["categories"]["findings"]["added"]] == ["f2"]
    assert diff["categories"]["credentials"]["changed"][0]["fields"] == ["has_token"]
    assert diff["categories"]["steps"]["added"] == []
    md = render_engagement_diff_markdown(diff)
    html = render_engagement_diff_html(diff)
    assert "RedStrike Engagement Diff" in md
    assert "New finding" in md
    assert "RedStrike Engagement Diff" in html
    assert "f2" in html
    assert "previous-secret" not in md and "current-secret" not in md
    assert "previous-secret" not in html and "current-secret" not in html


def test_cli_report_formats_diff_and_guardrails(tmp_path: Path, capsys) -> None:
    root = tmp_path / "engagements"

    def make_engagement(
        engagement_id: str, finding_id: str, finding_technique: str, intent: str
    ) -> None:
        store = EngagementStore(engagement_id, root=root)
        state = store.get_or_create()
        state.status = "complete"
        state.approve("dcsync", note=f"run {engagement_id}")
        state.completed_nodes["N1"] = {
            "verified_at": "2027-01-01T00:00:00+00:00",
            "phase": "1",
            "intent": intent,
        }
        store.save(state)
        ledger = CredentialLedger(engagement_id, root=root)
        ledger.put(Credential(name="seed", username="analyst", password="super-secret"))
        EvidenceStore(engagement_id, root=root).record(
            evidence=EvidenceRecord(
                technique=finding_technique,
                target="dc01.example.lab",
                tool="test",
                command=["test"],
                raw_output="super-secret output",
                confidence=0.9,
            ),
            findings=[
                Finding(
                    id=finding_id,
                    title="Finding <unsafe>",
                    risk=RiskLevel.HIGH,
                    target="dc01.example.lab",
                    summary="Summary & details",
                    mitre_attack=[finding_technique],
                )
            ],
        )
        journal = store.dir / f"activity-{engagement_id}.jsonl"
        journal.write_text(
            json.dumps(
                {
                    "ts": "2027-01-01T00:00:00.000Z",
                    "event": "step_end",
                    "node_id": "N1",
                    "title": "Step",
                    "phase": 1,
                    "verified": True,
                    "verify_status": "verified",
                    "tool": "test",
                }
            )
            + "\n",
            encoding="utf-8",
        )

    make_engagement("base-eng", "f-base", "T1087.002", "certipy.find")
    make_engagement("rep-eng", "f-rep", "T1558.003", "certipy.find")

    html_out = tmp_path / "report.html"
    assert report_cli.main([
        "--engage", "rep-eng", "--ledger-root", str(root),
        "--format", "html", "--out", str(html_out),
    ]) == 0
    html = html_out.read_text(encoding="utf-8")
    assert "RedStrike Engagement Report" in html
    assert "Finding &lt;unsafe&gt;" in html
    assert "super-secret" not in html
    assert mask_secret("super-secret") in html

    detect_out = tmp_path / "detections.json"
    assert report_cli.main([
        "--engage", "rep-eng", "--ledger-root", str(root),
        "--format", "detections", "--out", str(detect_out),
    ]) == 0
    detected = json.loads(detect_out.read_text(encoding="utf-8"))
    assert detected["count"] >= 1
    assert any(item["technique"] == "T1558.003" for item in detected["kql"])
    assert any(item["technique"] == "T1649" for item in detected["kql"])
    assert "super-secret" not in detect_out.read_text(encoding="utf-8")

    # determinism across identical runs
    detect_again = tmp_path / "detections2.json"
    assert report_cli.main([
        "--engage", "rep-eng", "--ledger-root", str(root),
        "--format", "detections", "--out", str(detect_again),
    ]) == 0
    assert detect_out.read_text(encoding="utf-8") == detect_again.read_text(encoding="utf-8")

    diff_out = tmp_path / "diff.json"
    assert report_cli.main([
        "--engage", "rep-eng", "--ledger-root", str(root),
        "--diff", "base-eng", "--format", "json", "--out", str(diff_out),
    ]) == 0
    diff = json.loads(diff_out.read_text(encoding="utf-8"))
    assert diff["has_changes"] is True
    assert [item["key"] for item in diff["categories"]["findings"]["added"]] == ["f-rep"]
    assert [item["key"] for item in diff["categories"]["findings"]["removed"]] == ["f-base"]
    assert "super-secret" not in diff_out.read_text(encoding="utf-8")

    # baseline may also be a previously exported JSON report
    base_json = tmp_path / "base.json"
    assert report_cli.main([
        "--engage", "base-eng", "--ledger-root", str(root),
        "--format", "json", "--out", str(base_json),
    ]) == 0
    assert report_cli.main([
        "--engage", "rep-eng", "--ledger-root", str(root),
        "--diff", str(base_json), "--format", "md",
    ]) == 0
    assert "RedStrike Engagement Diff" in capsys.readouterr().out

    # guardrails
    assert report_cli.main([
        "--engage", "rep-eng", "--ledger-root", str(root),
        "--diff", "base-eng", "--include-secrets",
    ]) == 2
    assert "--include-secrets cannot be combined with --diff" in capsys.readouterr().err
    assert report_cli.main([
        "--engage", "rep-eng", "--ledger-root", str(root),
        "--diff", "base-eng", "--format", "detections",
    ]) == 2
    assert "--diff cannot be combined with --format detections" in capsys.readouterr().err
    assert report_cli.main([
        "--engage", "rep-eng", "--ledger-root", str(root),
        "--diff", "missing-eng",
    ]) == 2
