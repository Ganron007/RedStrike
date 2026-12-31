"""Self-contained HTML engagement report and diff renderers."""

from __future__ import annotations

import html
import json
from typing import Any

_CSS = """
:root { color-scheme: dark; }
body {
  margin: 0; padding: 24px; background: #0b1020; color: #e2e8f0;
  font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, sans-serif;
  line-height: 1.45;
}
main { max-width: 1120px; margin: 0 auto; }
h1, h2, h3 { color: #f8fafc; line-height: 1.2; }
h1 { font-size: 1.6rem; margin: 0 0 8px; }
h2 { font-size: 1.2rem; margin: 28px 0 10px; border-bottom: 1px solid #24304a; padding-bottom: 6px; }
h3 { font-size: 1rem; margin: 18px 0 8px; }
.meta { color: #94a3b8; font-size: 0.9rem; margin: 0 0 18px; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; margin: 14px 0 20px; }
.card { background: #111a2e; border: 1px solid #24304a; border-radius: 8px; padding: 10px 12px; }
.card .label { color: #94a3b8; font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; }
.card .value { font-size: 1.15rem; font-weight: 600; margin-top: 2px; }
table { width: 100%; border-collapse: collapse; margin: 8px 0 16px; font-size: 0.9rem; }
th, td { border: 1px solid #24304a; padding: 6px 8px; text-align: left; vertical-align: top; }
th { background: #111a2e; color: #cbd5e1; }
code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
code { color: #93c5fd; word-break: break-word; }
pre { background: #0f172a; border: 1px solid #24304a; border-radius: 6px; padding: 10px; overflow-x: auto; white-space: pre-wrap; }
.risk { display: inline-block; border-radius: 999px; padding: 1px 8px; font-size: 0.78rem; border: 1px solid #475569; }
.risk-critical, .risk-high { border-color: #fb7185; color: #fda4af; }
.risk-medium { border-color: #fbbf24; color: #fcd34d; }
.risk-low, .risk-info { border-color: #38bdf8; color: #7dd3fc; }
.muted { color: #94a3b8; }
.finding { border: 1px solid #24304a; border-radius: 8px; padding: 12px; margin: 10px 0; background: #0f172a; }
ul { margin: 6px 0 12px; padding-left: 22px; }
""".strip()


def _e(value: Any) -> str:
    if value is None:
        return ""
    return html.escape(str(value), quote=True)


def _display(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value, sort_keys=True, default=str)
    return str(value)


def _page(title: str, body: list[str]) -> str:
    return "\n".join(
        [
            "<!doctype html>",
            '<html lang="en">',
            "<head>",
            '<meta charset="utf-8">',
            '<meta name="viewport" content="width=device-width, initial-scale=1">',
            (
                '<meta http-equiv="Content-Security-Policy" '
                'content="default-src \'none\'; style-src \'unsafe-inline\'">'
            ),
            f"<title>{_e(title)}</title>",
            f"<style>{_CSS}</style>",
            "</head>",
            "<body><main>",
            *body,
            "</main></body>",
            "</html>",
        ]
    )


def _table(headers: list[str], rows: list[list[str]], empty: str) -> list[str]:
    if not rows:
        return [f'<p class="muted">{_e(empty)}</p>']
    lines = ["<table>", "<thead><tr>"]
    lines.extend(f"<th>{_e(header)}</th>" for header in headers)
    lines.extend(["</tr></thead>", "<tbody>"])
    for row in rows:
        lines.append("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>")
    lines.extend(["</tbody>", "</table>"])
    return lines


def render_engagement_html(bundle: dict[str, Any]) -> str:
    """Render a self-contained, escaped HTML executive report."""
    engagement_id = str(bundle.get("engagement_id") or "")
    summary_raw = bundle.get("summary")
    summary: dict[str, Any] = summary_raw if isinstance(summary_raw, dict) else {}
    state_raw = bundle.get("state")
    state: dict[str, Any] = state_raw if isinstance(state_raw, dict) else {}
    generated_at = bundle.get("generated_at")

    body: list[str] = [
        f"<h1>RedStrike Engagement Report — <code>{_e(engagement_id)}</code></h1>",
        f'<p class="meta">Status: <strong>{_e(summary.get("status") or state.get("status"))}</strong>'
        f" · Beachhead: <code>{_e(state.get('beachhead'))}</code>"
        f" · Operator: <code>{_e(state.get('operator'))}</code>"
        + (f" · Generated: <code>{_e(generated_at)}</code>" if generated_at else "")
        + "</p>",
    ]
    if summary.get("pending_gate"):
        body.append(
            f'<p class="meta">Pending HITL gate: <strong>{_e(summary.get("pending_gate"))}</strong></p>'
        )

    cards = [
        ("Steps", summary.get("steps", 0)),
        ("Verified", summary.get("verified", 0)),
        ("Unverified", summary.get("unverified", 0)),
        ("Credentials", summary.get("credentials", 0)),
        ("Findings", summary.get("findings", 0)),
        ("Evidence", summary.get("evidence", 0)),
    ]
    body.append('<section class="cards">')
    for label, value in cards:
        body.append(
            f'<div class="card"><div class="label">{_e(label)}</div>'
            f'<div class="value">{_e(value)}</div></div>'
        )
    body.append("</section>")

    body.append("<h2>Approvals</h2>")
    approvals = bundle.get("approvals") or []
    approval_rows = [
        [_e(entry.get("gate")), _e(entry.get("ts")), _e(entry.get("note"))]
        for entry in approvals
        if isinstance(entry, dict)
    ]
    body.extend(_table(["Gate", "Timestamp", "Note"], approval_rows, "No explicit operator approvals recorded."))

    body.append("<h2>Steps</h2>")
    steps = bundle.get("steps") or []
    step_rows = []
    for step in steps:
        if not isinstance(step, dict):
            continue
        tool = str(step.get("tool") or "")
        version = str(step.get("tool_version") or "")
        status = step.get("verify_status") or ("dry_run" if step.get("dry_run") else "")
        step_rows.append(
            [
                f"<code>{_e(step.get('node_id'))}</code>",
                _e(step.get("phase")),
                "yes" if step.get("verified") else "no",
                _e(status),
                _e(step.get("mechanism")),
                _e(f"{tool} {version}".strip()),
                _e(step.get("skip_reason")),
            ]
        )
    body.extend(
        _table(
            ["Node", "Phase", "Verified", "Status", "Mechanism", "Tool", "Skip reason"],
            step_rows,
            "No journaled steps found for this engagement.",
        )
    )

    body.append("<h2>Credentials (ledger)</h2>")
    credential_rows = []
    for credential in bundle.get("credentials") or []:
        if not isinstance(credential, dict):
            continue
        material = []
        for label, raw_key, mask_key in (
            ("pwd", "password", "password_mask"),
            ("nt", "nt_hash", "nt_hash_mask"),
            ("token", "token", "token_mask"),
        ):
            value = credential.get(raw_key) or credential.get(mask_key)
            if value:
                material.append(f"{label}:{value}")
        credential_rows.append(
            [
                _e(credential.get("name")),
                _e(credential.get("username")),
                _e(credential.get("domain")),
                _e(credential.get("cred_type") or "password"),
                _e(credential.get("source")),
                f"<code>{_e(' '.join(material) or '—')}</code>",
            ]
        )
    body.extend(
        _table(
            ["Name", "Username", "Domain", "Type", "Source", "Material"],
            credential_rows,
            "No credentials recorded.",
        )
    )
    body.append(
        '<p class="muted">Secrets are masked unless the report was generated with '
        "<code>--include-secrets</code>.</p>"
    )

    body.append("<h2>Teardown queue</h2>")
    teardown_rows = []
    for action in bundle.get("teardown") or []:
        if not isinstance(action, dict):
            continue
        status = "done" if action.get("executed") else "pending"
        teardown_rows.append(
            [
                f"<code>{_e(action.get('name'))}</code>",
                _e(action.get("target")),
                _e(action.get("description")),
                _e(status),
            ]
        )
    body.extend(
        _table(
            ["Name", "Target", "Description", "Status"],
            teardown_rows,
            "No teardown actions registered (nodes can declare teardown: in the graph).",
        )
    )

    body.append("<h2>Findings</h2>")
    findings = [item for item in (bundle.get("findings") or []) if isinstance(item, dict)]
    if not findings:
        body.append(
            '<p class="muted">No findings recorded for this engagement (findings are produced by '
            "<code>/ad/*</code> requests carrying an <code>engagement_id</code>).</p>"
        )
    for finding in findings:
        risk = str(finding.get("risk") or "")
        body.append('<article class="finding">')
        body.append(
            f"<h3>{_e(finding.get('title'))} "
            f'<span class="risk risk-{_e(risk)}">{_e(risk)}</span></h3>'
        )
        body.append(f"<p>Target: <code>{_e(finding.get('target'))}</code></p>")
        if finding.get("mitre_attack"):
            body.append(
                "<p>MITRE ATT&amp;CK: <code>"
                + _e(", ".join(str(item) for item in finding["mitre_attack"]))
                + "</code></p>"
            )
        body.append(f"<p>{_e(finding.get('summary'))}</p>")
        remediation = finding.get("remediation") or []
        if remediation:
            body.append("<p>Remediation:</p><ul>")
            body.extend(f"<li>{_e(item)}</li>" for item in remediation)
            body.append("</ul>")
        body.append("</article>")

    body.append("<h2>Evidence index</h2>")
    evidence_rows = []
    for record in bundle.get("evidence") or []:
        if not isinstance(record, dict):
            continue
        evidence_rows.append(
            [
                f"<code>{_e(record.get('id'))}</code>",
                _e(record.get("technique")),
                _e(record.get("target")),
                _e(record.get("tool")),
                _e(record.get("confidence")),
            ]
        )
    body.extend(
        _table(
            ["Evidence", "Technique", "Target", "Tool", "Confidence"],
            evidence_rows,
            "No evidence records persisted for this engagement.",
        )
    )
    body.append(
        '<p class="muted">Raw tool output is stored with the engagement and scrubbed in this '
        "report; use <code>--include-secrets</code> for the raw form.</p>"
    )
    return _page(f"RedStrike Engagement Report — {engagement_id}", body)


def _diff_changed_table(changed: dict[str, Any]) -> list[str]:
    if not changed:
        return ['<p class="muted">No changes.</p>']
    rows = [
        [
            f"<code>{_e(key)}</code>",
            f"<code>{_e(_display(entry.get('previous')))}</code>",
            f"<code>{_e(_display(entry.get('current')))}</code>",
        ]
        for key, entry in sorted(changed.items())
        if isinstance(entry, dict)
    ]
    return _table(["Field", "Previous", "Current"], rows, "No changes.")


def render_engagement_diff_html(diff: dict[str, Any]) -> str:
    """Render a secret-free normalized engagement diff as self-contained HTML."""
    body: list[str] = [
        (
            f"<h1>RedStrike Engagement Diff — <code>{_e(diff.get('current_engagement_id'))}</code> "
            f"vs <code>{_e(diff.get('previous_engagement_id'))}</code></h1>"
        ),
        f'<p class="meta">Changes detected: <strong>{_e(diff.get("has_changes"))}</strong></p>',
    ]
    body.append("<h2>State</h2>")
    body.extend(_diff_changed_table((diff.get("state") or {}).get("changed") or {}))
    body.append("<h2>Summary</h2>")
    body.extend(_diff_changed_table((diff.get("summary") or {}).get("changed") or {}))

    labels = {
        "findings": "Findings",
        "steps": "Steps",
        "credentials": "Credentials",
        "teardown": "Teardown",
        "evidence": "Evidence",
    }
    for name, label in labels.items():
        category = (diff.get("categories") or {}).get(name) or {}
        body.append(f"<h2>{_e(label)}</h2>")
        any_changes = False
        for bucket in ("added", "removed", "changed"):
            items = category.get(bucket) or []
            if not items:
                continue
            any_changes = True
            body.append(f"<h3>{_e(bucket.capitalize())}</h3><ul>")
            for item in items:
                key = _e(item.get("key"))
                if bucket == "changed":
                    fields = ", ".join(str(field) for field in (item.get("fields") or []))
                    body.append(
                        f"<li><code>{key}</code> — changed fields: {_e(fields)}</li>"
                    )
                else:
                    body.append(f"<li><code>{key}</code></li>")
            body.append("</ul>")
        if not any_changes:
            body.append('<p class="muted">No changes.</p>')
    return _page(
        f"RedStrike Engagement Diff — {diff.get('current_engagement_id')}",
        body,
    )


__all__ = ["render_engagement_diff_html", "render_engagement_html"]
