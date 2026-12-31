"""Curated MITRE ATT&CK / OPSEC metadata for reporting and detection export.

This catalog is deliberately small and provenance-oriented: entries correspond
to techniques already emitted by the AD service or mapped typed intents.
Detection rules are baseline templates derived from these profiles, not claims
of live-tuned detections; validate against lab telemetry before operational use.
"""

from __future__ import annotations

from redstrike.core.models import OpsecProfile, OpsecTier

OPSEC_CATALOG: dict[str, OpsecProfile] = {
    "T1087.002": OpsecProfile(
        tier=OpsecTier.BALANCED,
        mitre_attack=["T1087.002"],
        expected_event_ids=[4662],
        noise_score=0.35,
        detection_vectors=["LDAP directory-service access (Windows Security 4662)"],
    ),
    "T1069.002": OpsecProfile(
        tier=OpsecTier.BALANCED,
        mitre_attack=["T1069.002"],
        expected_event_ids=[4662],
        noise_score=0.35,
        detection_vectors=["LDAP directory-service access (Windows Security 4662)"],
    ),
    "T1201": OpsecProfile(
        tier=OpsecTier.BALANCED,
        mitre_attack=["T1201"],
        expected_event_ids=[4662],
        noise_score=0.30,
        detection_vectors=["Directory-service password policy query (Windows Security 4662)"],
    ),
    "T1135": OpsecProfile(
        tier=OpsecTier.BALANCED,
        mitre_attack=["T1135"],
        expected_event_ids=[5140],
        noise_score=0.40,
        detection_vectors=["SMB network share access (Windows Security 5140)"],
    ),
    "T1558.003": OpsecProfile(
        tier=OpsecTier.LOUD,
        mitre_attack=["T1558.003"],
        expected_event_ids=[4769],
        noise_score=0.80,
        detection_vectors=["Kerberos service ticket request, RC4 encryption (Windows Security 4769)"],
    ),
    "T1558.004": OpsecProfile(
        tier=OpsecTier.LOUD,
        mitre_attack=["T1558.004"],
        expected_event_ids=[4768],
        noise_score=0.75,
        detection_vectors=["Kerberos TGT request without pre-authentication (Windows Security 4768)"],
    ),
    "T1110.003": OpsecProfile(
        tier=OpsecTier.LOUD,
        mitre_attack=["T1110.003"],
        expected_event_ids=[4625, 4771],
        noise_score=0.85,
        detection_vectors=["Password spraying / repeated failed authentication (Windows Security 4625/4771)"],
    ),
    "T1649": OpsecProfile(
        tier=OpsecTier.LOUD,
        mitre_attack=["T1649"],
        expected_event_ids=[4886, 4887],
        noise_score=0.70,
        detection_vectors=["ADCS certificate request/issuance (Windows Security 4886/4887)"],
    ),
}

#: Typed intents with a defensible technique mapping from their builder semantics.
INTENT_TECHNIQUES: dict[str, str] = {
    "certipy.find": "T1649",
    "certipy.req": "T1649",
    "certipy.auth": "T1649",
    "certipy.shadow": "T1649",
    "certipy.template": "T1649",
    "rubeus.kerberoast": "T1558.003",
    "impacket.getuserspns": "T1558.003",
    "rubeus.asreproast": "T1558.004",
    "kerbrute.spray": "T1110.003",
    "kerbrute.bruteuser": "T1110.003",
    "kerbrute.userenum": "T1087.002",
    "netexec.rid_brute": "T1087.002",
}


def opsec_for_technique(technique: str | None) -> OpsecProfile | None:
    if not technique:
        return None
    return OPSEC_CATALOG.get(str(technique).strip())


def technique_for_intent(intent: str | None) -> str | None:
    if not intent:
        return None
    return INTENT_TECHNIQUES.get(str(intent).strip())


def opsec_for_intent(intent: str | None) -> OpsecProfile | None:
    return opsec_for_technique(technique_for_intent(intent))


__all__ = [
    "INTENT_TECHNIQUES",
    "OPSEC_CATALOG",
    "opsec_for_intent",
    "opsec_for_technique",
    "technique_for_intent",
]
