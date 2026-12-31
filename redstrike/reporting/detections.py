"""Deterministic Sigma/KQL/SPL baseline rule exports from an engagement report."""

from __future__ import annotations

import uuid
from typing import Any

from redstrike.core.opsec import opsec_for_technique, technique_for_intent

_RULE_SPECS: dict[str, dict[str, Any]] = {
    "T1087.002": {
        "title": "Domain Account Discovery via Directory Service Access",
        "description": (
            "Baseline detection for LDAP directory-service enumeration associated "
            "with domain account discovery. Curated mapping; validate before production use."
        ),
        "level": "medium",
        "selection": {},
        "fields": ["SubjectUserName", "ObjectName", "ObjectType", "Properties"],
        "kql": (
            "SecurityEvent | where EventID == 4662 "
            "| project TimeGenerated, Computer, SubjectUserName, ObjectName, ObjectType, Properties"
        ),
        "spl": (
            "index=windows sourcetype=WinEventLog:Security EventCode=4662 "
            "| table _time, Computer, SubjectUserName, ObjectName, ObjectType, Properties"
        ),
    },
    "T1069.002": {
        "title": "Domain Group Discovery via Directory Service Access",
        "description": (
            "Baseline detection for LDAP directory-service group enumeration. "
            "Curated mapping; validate before production use."
        ),
        "level": "medium",
        "selection": {},
        "fields": ["SubjectUserName", "ObjectName", "ObjectType", "Properties"],
        "kql": (
            "SecurityEvent | where EventID == 4662 "
            "| project TimeGenerated, Computer, SubjectUserName, ObjectName, ObjectType, Properties"
        ),
        "spl": (
            "index=windows sourcetype=WinEventLog:Security EventCode=4662 "
            "| table _time, Computer, SubjectUserName, ObjectName, ObjectType, Properties"
        ),
    },
    "T1201": {
        "title": "Password Policy Discovery via Directory Service Access",
        "description": (
            "Baseline detection for directory-service password/lockout policy queries. "
            "Curated mapping; validate before production use."
        ),
        "level": "medium",
        "selection": {},
        "fields": ["SubjectUserName", "ObjectName", "ObjectType", "Properties"],
        "kql": (
            "SecurityEvent | where EventID == 4662 "
            "| project TimeGenerated, Computer, SubjectUserName, ObjectName, ObjectType, Properties"
        ),
        "spl": (
            "index=windows sourcetype=WinEventLog:Security EventCode=4662 "
            "| table _time, Computer, SubjectUserName, ObjectName, ObjectType, Properties"
        ),
    },
    "T1135": {
        "title": "Network Share Discovery",
        "description": (
            "Baseline detection for SMB network share access/enumeration. "
            "Curated mapping; validate before production use."
        ),
        "level": "medium",
        "selection": {},
        "fields": ["SubjectUserName", "ShareName", "ShareLocalPath", "IpAddress"],
        "kql": (
            "SecurityEvent | where EventID == 5140 "
            "| project TimeGenerated, Computer, SubjectUserName, ShareName, ShareLocalPath, IpAddress"
        ),
        "spl": (
            "index=windows sourcetype=WinEventLog:Security EventCode=5140 "
            "| table _time, Computer, SubjectUserName, ShareName, ShareLocalPath, IpAddress"
        ),
    },
    "T1558.003": {
        "title": "Kerberoasting Service Ticket Request (RC4)",
        "description": (
            "Baseline detection for RC4 Kerberos service-ticket requests associated "
            "with Kerberoasting. Curated mapping; validate before production use."
        ),
        "level": "high",
        "selection": {"TicketEncryptionType": "0x17"},
        "fields": ["TargetUserName", "ServiceName", "IpAddress", "TicketEncryptionType"],
        "kql": (
            'SecurityEvent | where EventID == 4769 and TicketEncryptionType == "0x17" '
            "| project TimeGenerated, Computer, TargetUserName, ServiceName, IpAddress, TicketEncryptionType"
        ),
        "spl": (
            'index=windows sourcetype=WinEventLog:Security EventCode=4769 TicketEncryptionType="0x17" '
            "| table _time, Computer, TargetUserName, ServiceName, IpAddress, TicketEncryptionType"
        ),
    },
    "T1558.004": {
        "title": "AS-REP Roasting TGT Request Without Pre-Authentication",
        "description": (
            "Baseline detection for Kerberos TGT requests without pre-authentication "
            "associated with AS-REP roasting. Curated mapping; validate before production use."
        ),
        "level": "high",
        "selection": {"PreAuthType": "0"},
        "fields": ["TargetUserName", "IpAddress", "PreAuthType"],
        "kql": (
            'SecurityEvent | where EventID == 4768 and PreAuthType == "0" '
            "| project TimeGenerated, Computer, TargetUserName, IpAddress, PreAuthType"
        ),
        "spl": (
            'index=windows sourcetype=WinEventLog:Security EventCode=4768 PreAuthType="0" '
            "| table _time, Computer, TargetUserName, IpAddress, PreAuthType"
        ),
    },
    "T1110.003": {
        "title": "Password Spraying - Repeated Authentication Failures",
        "description": (
            "Baseline detection for repeated failed authentication attempts. "
            "Curated mapping; validate before production use."
        ),
        "level": "high",
        "selection": {},
        "fields": ["TargetUserName", "IpAddress", "Failures"],
        "kql": (
            "SecurityEvent | where EventID in (4625, 4771) "
            "| summarize Failures=count() by TargetUserName, IpAddress=SourceNetworkAddress, "
            "bin(TimeGenerated, 5m) | where Failures >= 5"
        ),
        "spl": (
            "index=windows (EventCode=4625 OR EventCode=4771) "
            "| bucket _time span=5m | stats count AS Failures by TargetUserName, IpAddress, _time "
            "| where Failures >= 5"
        ),
    },
    "T1649": {
        "title": "ADCS Certificate Request / Issuance",
        "description": (
            "Baseline detection for Active Directory Certificate Services certificate "
            "requests and issuance. Curated mapping; validate before production use."
        ),
        "level": "high",
        "selection": {},
        "fields": ["SubjectUserName", "Requester", "CertificateTemplate", "RequestId"],
        "kql": (
            "SecurityEvent | where EventID in (4886, 4887) "
            "| project TimeGenerated, Computer, SubjectUserName, Requester, CertificateTemplate, RequestId"
        ),
        "spl": (
            "index=windows (EventCode=4886 OR EventCode=4887) "
            "| table _time, Computer, SubjectUserName, Requester, CertificateTemplate, RequestId"
        ),
    },
}


def _collect_occurrences(bundle: dict[str, Any]) -> tuple[dict[str, dict[str, int]], set[str]]:
    occurrences: dict[str, dict[str, int]] = {}
    unmapped_intents: set[str] = set()

    def record(technique: Any, source: str) -> None:
        tid = str(technique or "").strip()
        if not tid:
            return
        bucket = occurrences.setdefault(tid, {"findings": 0, "evidence": 0, "intents": 0})
        bucket[source] += 1

    for finding in bundle.get("findings") or []:
        if not isinstance(finding, dict):
            continue
        for technique in finding.get("mitre_attack") or []:
            record(technique, "findings")

    for evidence in bundle.get("evidence") or []:
        if not isinstance(evidence, dict):
            continue
        record(evidence.get("technique"), "evidence")

    state = bundle.get("state") or {}
    completed = state.get("completed_nodes") if isinstance(state, dict) else None
    if isinstance(completed, dict):
        for entry in completed.values():
            if not isinstance(entry, dict):
                continue
            intent = str(entry.get("intent") or "").strip()
            if not intent:
                continue
            technique = technique_for_intent(intent)
            if technique:
                record(technique, "intents")
            else:
                unmapped_intents.add(intent)
    return occurrences, unmapped_intents


def render_detection_exports(bundle: dict[str, Any]) -> dict[str, Any]:
    """Build deterministic Sigma/KQL/SPL exports for an engagement bundle."""
    occurrences, unmapped_intents = _collect_occurrences(bundle)
    sigma: list[dict[str, Any]] = []
    kql: list[dict[str, Any]] = []
    spl: list[dict[str, Any]] = []
    unmapped: list[dict[str, Any]] = []

    for technique in sorted(occurrences):
        counts = occurrences[technique]
        profile = opsec_for_technique(technique)
        spec = _RULE_SPECS.get(technique)
        if profile is None or spec is None:
            unmapped.append(
                {
                    "technique": technique,
                    "occurrences": sum(counts.values()),
                    "sources": dict(counts),
                }
            )
            continue
        event_ids = list(profile.expected_event_ids)
        selection: dict[str, Any] = {
            "EventID": event_ids[0] if len(event_ids) == 1 else event_ids,
            **dict(spec["selection"]),
        }
        rule_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"redstrike:detection:{technique}"))
        sigma.append(
            {
                "id": rule_id,
                "title": spec["title"],
                "description": spec["description"],
                "status": "experimental",
                "level": spec["level"],
                "logsource": {"product": "windows", "service": "security"},
                "detection": {"selection": selection, "condition": "selection"},
                "fields": list(spec["fields"]),
                "tags": [f"attack.{technique.lower()}"],
            }
        )
        kql.append(
            {
                "technique": technique,
                "title": spec["title"],
                "query": spec["kql"],
            }
        )
        spl.append(
            {
                "technique": technique,
                "title": spec["title"],
                "query": spec["spl"],
            }
        )

    return {
        "engagement_id": bundle.get("engagement_id"),
        "count": len(sigma),
        "sigma": sigma,
        "kql": kql,
        "spl": spl,
        "unmapped": unmapped,
        "unmapped_intents": sorted(unmapped_intents),
    }


__all__ = ["render_detection_exports"]
