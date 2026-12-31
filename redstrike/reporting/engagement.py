"""Engagement report bundle: state + journal + ledger + teardown -> md/json.

Unlike the finding/evidence renderers (which stay for API-driven flows), this
module turns a live engagement directory into a deliverable: what ran, what
verified, what credentials were captured, what cleanup is pending, and which
gates are awaiting approval.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from redstrike.core.runner import redact_argv
from redstrike.core.secrets import mask_secret, scrub_output
from redstrike.runtime.activity import resolve_activity_log
from redstrike.runtime.evidence_store import EvidenceStore
from redstrike.runtime.hitl import EngagementStore
from redstrike.runtime.ledger import CredentialLedger
from redstrike.runtime.teardown import load_queue


def load_engagement_bundle(
    engagement_id: str,
    *,
    root: Path | None = None,
    include_secrets: bool = False,
) -> dict[str, Any]:
    """Everything a report needs for one engagement (secrets masked by default)."""
    store = EngagementStore(engagement_id, root=root)
    state = store.load()
    if state is None:
        raise FileNotFoundError(f"engagement '{engagement_id}' not found at {store.dir}")

    ledger = CredentialLedger(engagement_id, root=root)
    credentials: list[dict[str, Any]] = []
    for name in ledger.names():
        cred = ledger.get(name)
        if cred is None:
            continue
        entry: dict[str, Any] = {
            "name": cred.name,
            "username": cred.username,
            "domain": cred.domain,
            "source": cred.source,
            "notes": cred.notes,
            "cred_type": cred.cred_type or ("token" if cred.token else ("nt_hash" if cred.nt_hash else "password")),
            "has_password": bool(cred.password),
            "has_nt_hash": bool(cred.nt_hash),
            "has_token": bool(cred.token),
            "expires_at": cred.expires_at,
        }
        if include_secrets:
            entry["password"] = cred.password
            entry["nt_hash"] = cred.nt_hash
            entry["token"] = cred.token
        else:
            entry["password_mask"] = mask_secret(cred.password)
            entry["nt_hash_mask"] = mask_secret(cred.nt_hash)
            entry["token_mask"] = mask_secret(cred.token)
        credentials.append(entry)

    journal_path = resolve_activity_log(engagement_id, ledger_dir=store.dir)
    steps: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []
    if journal_path and Path(journal_path).is_file():
        for line in Path(journal_path).read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except ValueError:
                continue
            events.append(record)
            if record.get("event") == "step_end":
                steps.append(
                    {
                        "node_id": record.get("node_id"),
                        "title": record.get("title"),
                        "phase": record.get("phase"),
                        "mechanism": record.get("mechanism"),
                        "dry_run": record.get("dry_run"),
                        "skipped": record.get("skipped"),
                        "skip_reason": record.get("skip_reason"),
                        "verified": record.get("verified"),
                        "verify_status": record.get("verify_status"),
                        "return_code": record.get("return_code"),
                        "started_at": record.get("started_at"),
                        "finished_at": record.get("finished_at"),
                        "tool": record.get("tool"),
                        "tool_version": record.get("tool_version"),
                    }
                )

    queue = load_queue(store.dir / "teardown.json")
    teardown = [
        {
            "name": action.name,
            "target": action.target,
            "description": action.description,
            "executed": action.executed,
            "success": action.success,
        }
        for action in queue.all_actions
    ]

    # Findings + evidence produced by AD-service flows for this engagement.
    evidence_store = EvidenceStore(engagement_id, root=root)
    findings: list[dict[str, Any]] = []
    try:
        from redstrike.ad.graph import ADKnowledgeGraph

        ranked = ADKnowledgeGraph().rank_findings(
            evidence_store.findings(), evidence_store.evidence()
        )
    except Exception:  # noqa: BLE001 - ranking is a nicety; raw order still renders
        ranked = evidence_store.findings()
    for finding in ranked:
        findings.append(
            {
                "id": finding.id,
                "title": finding.title,
                "risk": finding.risk.value,
                "target": finding.target,
                "summary": finding.summary,
                "evidence_ids": list(finding.evidence_ids),
                "mitre_attack": list(finding.mitre_attack),
                "remediation": list(finding.remediation),
            }
        )
    evidence: list[dict[str, Any]] = []
    for record in evidence_store.evidence():
        evidence_entry: dict[str, Any] = {
            "id": record.id,
            "observed_at": record.observed_at.isoformat(),
            "technique": record.technique,
            "target": record.target,
            "tool": record.tool,
            "command": redact_argv(list(record.command)),
            "confidence": record.confidence,
            "findings": [f["id"] for f in findings if record.id in f["evidence_ids"]],
        }
        if include_secrets:
            evidence_entry["raw_output"] = record.raw_output
        else:
            evidence_entry["raw_output"] = scrub_output(record.raw_output)
        evidence.append(evidence_entry)

    verified = [s for s in steps if s.get("verified")]
    unverified = [s for s in steps if not s.get("verified") and not s.get("skipped") and not s.get("dry_run")]
    return {
        "engagement_id": engagement_id,
        "generated_at": None,  # filled by the renderer (keeps this function pure)
        "state": state.to_dict(),
        "root": str(store.dir),
        "journal": str(journal_path) if journal_path else None,
        "summary": {
            "steps": len(steps),
            "verified": len(verified),
            "unverified": len(unverified),
            "credentials": len(credentials),
            "findings": len(findings),
            "evidence": len(evidence),
            "pending_gate": state.pending_gate,
            "status": state.status,
        },
        "steps": steps,
        "credentials": credentials,
        "approvals": state.approvals,
        "teardown": teardown,
        "findings": findings,
        "evidence": evidence,
    }


def render_engagement_markdown(bundle: dict[str, Any]) -> str:
    summary = bundle["summary"]
    state = bundle["state"]
    lines = [
        f"# RedStrike Engagement Report — `{bundle['engagement_id']}`",
        "",
        f"- Status: `{summary['status']}`",
        f"- Beachhead: `{state.get('beachhead')}` · Operator: `{state.get('operator')}`",
        f"- Steps: {summary['steps']} total · {summary['verified']} verified · {summary['unverified']} unverified",
        f"- Credentials in ledger: {summary['credentials']}",
    ]
    if summary.get("pending_gate"):
        lines.append(f"- **Pending HITL gate: `{summary['pending_gate']}`**")
    lines.append("")

    lines.append("## Approvals")
    lines.append("")
    approvals = bundle.get("approvals") or []
    if approvals:
        for entry in approvals:
            note = entry.get("note") or ""
            lines.append(f"- `{entry.get('gate')}` at {entry.get('ts')} — {note}")
    else:
        lines.append("No explicit operator approvals recorded.")
    lines.append("")

    lines.append("## Steps")
    lines.append("")
    steps = bundle.get("steps") or []
    if steps:
        lines.append("| Node | Phase | Verified | Status | Mechanism | Tool | Skip reason |")
        lines.append("|---|---|---|---|---|---|---|")
        for step in steps:
            tool = step.get("tool") or ""
            version = step.get("tool_version") or ""
            tool_cell = f"{tool} {version}".strip() if tool else ""
            lines.append(
                "| {node} | {phase} | {verified} | {status} | {mech} | {tool} | {skip} |".format(
                    node=step.get("node_id") or "",
                    phase=step.get("phase") or "",
                    verified="yes" if step.get("verified") else "no",
                    status=step.get("verify_status") or ("dry_run" if step.get("dry_run") else ""),
                    mech=step.get("mechanism") or "",
                    tool=tool_cell.replace("|", "/"),
                    skip=(step.get("skip_reason") or "").replace("|", "/"),
                )
            )
    else:
        lines.append("No journaled steps found for this engagement.")
    lines.append("")

    lines.append("## Credentials (ledger)")
    lines.append("")
    credentials = bundle.get("credentials") or []
    if credentials:
        lines.append("| Name | Username | Domain | Type | Source | Material |")
        lines.append("|---|---|---|---|---|---|")
        for cred in credentials:
            parts = []
            if cred.get("password") or cred.get("password_mask"):
                parts.append(f"pwd:{cred.get('password') or cred.get('password_mask')}")
            if cred.get("nt_hash") or cred.get("nt_hash_mask"):
                parts.append(f"nt:{cred.get('nt_hash') or cred.get('nt_hash_mask')}")
            if cred.get("token") or cred.get("token_mask"):
                parts.append(f"token:{cred.get('token') or cred.get('token_mask')}")
            mat_str = " ".join(parts) if parts else "—"
            lines.append(
                "| {name} | {user} | {domain} | {ctype} | {source} | {mat} |".format(
                    name=cred.get("name") or "",
                    user=cred.get("username") or "",
                    domain=cred.get("domain") or "",
                    ctype=cred.get("cred_type") or "password",
                    source=cred.get("source") or "",
                    mat=mat_str,
                )
            )
        lines.append("")
        lines.append(
            "> Secrets are masked unless the report is generated with `--include-secrets`."
        )
    else:
        lines.append("No credentials recorded.")
    lines.append("")

    lines.append("## Teardown queue")
    lines.append("")
    teardown = bundle.get("teardown") or []
    if teardown:
        for action in teardown:
            mark = "done" if action.get("executed") else "pending"
            lines.append(
                f"- [{mark}] `{action.get('name')}` on `{action.get('target')}` — {action.get('description')}"
            )
    else:
        lines.append("No teardown actions registered (nodes can declare `teardown:` in the graph).")
    lines.append("")

    lines.append("## Findings")
    lines.append("")
    findings = bundle.get("findings") or []
    if findings:
        for finding in findings:
            lines.append(f"### {finding.get('title')}  ·  risk `{finding.get('risk')}`")
            lines.append("")
            lines.append(f"- Target: `{finding.get('target')}`")
            if finding.get("mitre_attack"):
                lines.append(f"- MITRE ATT&CK: {', '.join(finding['mitre_attack'])}")
            lines.append(f"- {finding.get('summary')}")
            if finding.get("remediation"):
                lines.append("- Remediation:")
                for item in finding["remediation"]:
                    lines.append(f"  - {item}")
            lines.append("")
    else:
        lines.append(
            "No findings recorded for this engagement (findings are produced by `/ad/*` "
            "requests carrying an `engagement_id`)."
        )
    lines.append("")

    lines.append("## Evidence index")
    lines.append("")
    evidence = bundle.get("evidence") or []
    if evidence:
        lines.append("| Evidence | Technique | Target | Tool | Confidence |")
        lines.append("|---|---|---|---|---|")
        for record in evidence:
            lines.append(
                "| `{id}` | {tech} | {target} | {tool} | {conf} |".format(
                    id=record.get("id"),
                    tech=record.get("technique") or "",
                    target=record.get("target") or "",
                    tool=record.get("tool") or "",
                    conf=record.get("confidence"),
                )
            )
        lines.append("")
        lines.append(
            "> Raw tool output is stored with the engagement and scrubbed in this "
            "report; use `--include-secrets` for the raw form."
        )
    else:
        lines.append("No evidence records persisted for this engagement.")
    lines.append("")
    return "\n".join(lines)


def render_engagement_json(bundle: dict[str, Any]) -> dict[str, Any]:
    return {
        "engagement_id": bundle["engagement_id"],
        "state": bundle["state"],
        "summary": bundle["summary"],
        "approvals": bundle.get("approvals") or [],
        "steps": bundle.get("steps") or [],
        "credentials": bundle.get("credentials") or [],
        "teardown": bundle.get("teardown") or [],
        "findings": bundle.get("findings") or [],
        "evidence": bundle.get("evidence") or [],
        "journal": bundle.get("journal"),
    }


def normalize_engagement_bundle(bundle: dict[str, Any]) -> dict[str, Any]:
    """Return the stable, secret-free slice used for deterministic report diffs.

    Volatile values (timestamps, paths, raw output, same-value secret masks) are
    excluded. Credentials keep only shape/presence fields, never secret material.
    """
    state_raw = bundle.get("state")
    state: dict[str, Any] = state_raw if isinstance(state_raw, dict) else {}
    summary_raw = bundle.get("summary")
    summary: dict[str, Any] = summary_raw if isinstance(summary_raw, dict) else {}

    def as_dict(value: Any) -> dict[str, Any]:
        return value if isinstance(value, dict) else {}

    findings: dict[str, dict[str, Any]] = {}
    for finding in bundle.get("findings") or []:
        if not isinstance(finding, dict):
            continue
        key = str(finding.get("id") or finding.get("title") or "").strip()
        if not key:
            continue
        findings[key] = {
            "title": str(finding.get("title") or ""),
            "risk": str(finding.get("risk") or ""),
            "target": str(finding.get("target") or ""),
            "summary": str(finding.get("summary") or ""),
            "evidence_ids": sorted(str(item) for item in (finding.get("evidence_ids") or [])),
            "mitre_attack": sorted(str(item) for item in (finding.get("mitre_attack") or [])),
            "remediation": [str(item) for item in (finding.get("remediation") or [])],
        }

    steps: dict[str, dict[str, Any]] = {}
    for step in bundle.get("steps") or []:
        if not isinstance(step, dict):
            continue
        key = str(step.get("node_id") or "").strip()
        if not key:
            continue
        steps[key] = {
            "title": str(step.get("title") or ""),
            "phase": step.get("phase"),
            "mechanism": str(step.get("mechanism") or ""),
            "verified": bool(step.get("verified")),
            "verify_status": str(step.get("verify_status") or ""),
            "skipped": bool(step.get("skipped")),
            "skip_reason": str(step.get("skip_reason") or ""),
            "dry_run": bool(step.get("dry_run")),
            "return_code": step.get("return_code"),
            "tool": str(step.get("tool") or ""),
            "tool_version": str(step.get("tool_version") or ""),
        }

    credentials: dict[str, dict[str, Any]] = {}
    for credential in bundle.get("credentials") or []:
        if not isinstance(credential, dict):
            continue
        key = str(credential.get("name") or "").strip()
        if not key:
            continue
        credentials[key] = {
            "username": str(credential.get("username") or ""),
            "domain": str(credential.get("domain") or ""),
            "source": str(credential.get("source") or ""),
            "cred_type": str(credential.get("cred_type") or ""),
            "has_password": bool(
                credential.get("has_password")
                or credential.get("password")
                or credential.get("password_mask")
            ),
            "has_nt_hash": bool(
                credential.get("has_nt_hash")
                or credential.get("nt_hash")
                or credential.get("nt_hash_mask")
            ),
            "has_token": bool(
                credential.get("has_token")
                or credential.get("token")
                or credential.get("token_mask")
            ),
            "expires_at": credential.get("expires_at"),
        }

    teardown: dict[str, dict[str, Any]] = {}
    for action in bundle.get("teardown") or []:
        if not isinstance(action, dict):
            continue
        key = f"{action.get('name') or ''}|{action.get('target') or ''}".strip("|")
        if not key:
            continue
        teardown[key] = {
            "description": str(action.get("description") or ""),
            "executed": bool(action.get("executed")),
            "success": bool(action.get("success")),
        }

    evidence: dict[str, dict[str, Any]] = {}
    for record in bundle.get("evidence") or []:
        if not isinstance(record, dict):
            continue
        key = str(record.get("id") or "").strip()
        if not key:
            continue
        evidence[key] = {
            "technique": str(record.get("technique") or ""),
            "target": str(record.get("target") or ""),
            "tool": str(record.get("tool") or ""),
            "confidence": record.get("confidence"),
            "findings": sorted(str(item) for item in (record.get("findings") or [])),
        }

    return {
        "engagement_id": str(bundle.get("engagement_id") or ""),
        "state": {
            "status": str(state.get("status") or summary.get("status") or ""),
            "beachhead": str(state.get("beachhead") or ""),
            "operator": str(state.get("operator") or ""),
            "pending_gate": state.get("pending_gate"),
            "approved_gates": sorted(str(item) for item in (state.get("approved_gates") or [])),
            "completed_nodes": sorted(str(item) for item in as_dict(state.get("completed_nodes"))),
        },
        "summary": {
            key: int(summary.get(key) or 0)
            for key in ("steps", "verified", "unverified", "credentials", "findings", "evidence")
        },
        "findings": findings,
        "steps": steps,
        "credentials": credentials,
        "teardown": teardown,
        "evidence": evidence,
    }


def _changed_fields(previous: dict[str, Any], current: dict[str, Any]) -> dict[str, dict[str, Any]]:
    changed: dict[str, dict[str, Any]] = {}
    for key in sorted(set(previous) | set(current)):
        if previous.get(key) != current.get(key):
            changed[key] = {"previous": previous.get(key), "current": current.get(key)}
    return changed


def _diff_map(
    previous: dict[str, dict[str, Any]], current: dict[str, dict[str, Any]]
) -> dict[str, list[dict[str, Any]]]:
    added = [
        {"key": key, **current[key]}
        for key in sorted(set(current) - set(previous))
    ]
    removed = [
        {"key": key, **previous[key]}
        for key in sorted(set(previous) - set(current))
    ]
    changed: list[dict[str, Any]] = []
    for key in sorted(set(current) & set(previous)):
        if current[key] == previous[key]:
            continue
        changed.append(
            {
                "key": key,
                "fields": sorted(
                    field
                    for field in set(current[key]) | set(previous[key])
                    if current[key].get(field) != previous[key].get(field)
                ),
                "previous": previous[key],
                "current": current[key],
            }
        )
    return {"added": added, "removed": removed, "changed": changed}


def diff_engagement_bundles(
    current: dict[str, Any], previous: dict[str, Any]
) -> dict[str, Any]:
    """Compare two engagement bundles on normalized, secret-free fields."""
    previous_norm = normalize_engagement_bundle(previous)
    current_norm = normalize_engagement_bundle(current)
    state_changed = _changed_fields(previous_norm["state"], current_norm["state"])
    summary_changed = _changed_fields(previous_norm["summary"], current_norm["summary"])
    categories: dict[str, Any] = {}
    for name in ("findings", "steps", "credentials", "teardown", "evidence"):
        categories[name] = _diff_map(previous_norm[name], current_norm[name])
    has_changes = bool(
        state_changed
        or summary_changed
        or any(
            category["added"] or category["removed"] or category["changed"]
            for category in categories.values()
        )
    )
    return {
        "previous_engagement_id": previous_norm["engagement_id"],
        "current_engagement_id": current_norm["engagement_id"],
        "has_changes": has_changes,
        "state": {
            "previous": previous_norm["state"],
            "current": current_norm["state"],
            "changed": state_changed,
        },
        "summary": {
            "previous": previous_norm["summary"],
            "current": current_norm["summary"],
            "changed": summary_changed,
        },
        "categories": categories,
    }


def _md_cell(value: Any) -> str:
    return str(value if value is not None else "").replace("|", "/").replace("\r", " ").replace("\n", " ")


def render_engagement_diff_markdown(diff: dict[str, Any]) -> str:
    """Render a deterministic Markdown view of a normalized report diff."""
    lines = [
        f"# RedStrike Engagement Diff — `{_md_cell(diff.get('current_engagement_id'))}` vs `{_md_cell(diff.get('previous_engagement_id'))}`",
        "",
        f"- Changes detected: `{bool(diff.get('has_changes'))}`",
        "",
    ]

    def section(title: str, changed: dict[str, Any]) -> None:
        lines.append(f"## {title}")
        lines.append("")
        if not changed:
            lines.append("No changes.")
            lines.append("")
            return
        lines.append("| Field | Previous | Current |")
        lines.append("|---|---|---|")
        for key in sorted(changed):
            entry = changed[key]
            lines.append(
                f"| `{_md_cell(key)}` | `{_md_cell(entry.get('previous'))}` | "
                f"`{_md_cell(entry.get('current'))}` |"
            )
        lines.append("")

    section("State", diff.get("state", {}).get("changed") or {})
    section("Summary", diff.get("summary", {}).get("changed") or {})

    labels = {
        "findings": "Findings",
        "steps": "Steps",
        "credentials": "Credentials",
        "teardown": "Teardown",
        "evidence": "Evidence",
    }
    for name, label in labels.items():
        category = (diff.get("categories") or {}).get(name) or {}
        lines.append(f"## {label}")
        lines.append("")
        for bucket in ("added", "removed", "changed"):
            items = category.get(bucket) or []
            if not items:
                continue
            lines.append(f"### {bucket.capitalize()}")
            lines.append("")
            for item in items:
                key = str(item.get("key") or "")
                if bucket == "changed":
                    fields = ", ".join(str(field) for field in (item.get("fields") or []))
                    lines.append(f"- `{_md_cell(key)}` — changed fields: {_md_cell(fields)}")
                elif name == "findings":
                    lines.append(
                        f"- `{_md_cell(key)}` — {_md_cell(item.get('title'))} "
                        f"(`{_md_cell(item.get('risk'))}`)"
                    )
                else:
                    lines.append(f"- `{_md_cell(key)}`")
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"
