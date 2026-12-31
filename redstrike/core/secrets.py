"""Secret extraction from tool output and output scrubbing.

Two jobs:

* ``extract_secrets`` — parse credential material out of tool output
  (kerberoast/AS-REP hashes, secretsdump NT hashes, Rubeus/impacket
  ``/rc4:``/``/aes256:`` keys) so the credential ledger holds REAL material
  instead of name placeholders.
* ``scrub_output`` — redact that same material from derived output (API/MCP
  responses, ``--json`` summaries) while the raw bytes remain available to the
  local activity journal and evidence paths. ``REDSTRIKE_RAW_OUTPUT=1`` opts
  out of scrubbing for local debugging.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass

_KERBEROAST_RE = re.compile(
    r"\$krb5tgs\$\d+\$\*([^$*]+)\$.*?\*\$?([0-9a-fA-F]{32,})"
)
_ASREP_RE = re.compile(
    r"\$krb5asrep\$\d+\$([^:$\s]+):([0-9a-fA-F]{32,})"
)
# secretsdump: DOMAIN\user:rid:lmhash:nthash:::
_SECRETSDUMP_RE = re.compile(
    r"^([A-Za-z0-9._-]*)\(?([^:\s\\]+)\)?:(\d+):([0-9a-fA-F]{32}):([0-9a-fA-F]{32}):::"
    r"|^([A-Za-z0-9._-]*?)\\([^:\s\\]+):(\d+):([0-9a-fA-F]{32}):([0-9a-fA-F]{32}):::",
    re.MULTILINE,
)
# Rubeus / impacket: /rc4:HEX /aes256:HEX /aes128:HEX
_KEY_RE = re.compile(r"/(rc4|aes256|aes128|des):([0-9a-fA-F]{16,})", re.IGNORECASE)
# Mimikatz-style labeled hash lines: `NTLM: <hex>` / `* NTLM : <hex>` / `Hash NTLM: <hex>`
_LABELED_NT_RE = re.compile(r"(?i)\bntlm\s*[:=]\s*([0-9a-fA-F]{32})")
# Entra ID / OAuth material (Phase 9): JWTs and labeled token/cookie values.
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{5,}\b")
_LABELED_TOKEN_RE = re.compile(
    r"(?i)\b(access_token|refresh_token|id_token|client_secret|session_key|prt_cookie|prt|"
    r"primary_refresh_token)\b\s*[=:]\s*[\"']?([A-Za-z0-9._~+/=-]{16,})[\"']?"
)
_BEARER_RE = re.compile(r"(?i)(authorization\s*[=:]\s*bearer\s+)([A-Za-z0-9._~+/=-]{16,})")


@dataclass(frozen=True)
class ParsedSecret:
    kind: str  # kerberoast | asrep | ntlm | rc4 | aes256 | aes128 | des
    value: str  # the crackable/reusable material
    username: str | None = None
    domain: str | None = None
    raw: str = ""  # full matched text (for scrubbing)

    @property
    def is_hash(self) -> bool:
        return self.kind in {"kerberoast", "asrep", "ntlm", "rc4"}


def raw_output_requested() -> bool:
    return os.environ.get("REDSTRIKE_RAW_OUTPUT", "").strip().lower() in {"1", "true", "yes"}


def mask_secret(value: str | None) -> str | None:
    """Return a shape-only mask for a secret value (never the raw value)."""
    if not value:
        return None
    if len(value) <= 6:
        return "***"
    return f"{value[:4]}…{value[-2:]} ({len(value)} chars)"


def extract_secrets(text: str) -> list[ParsedSecret]:
    """High-precision credential extraction (no positional guessing)."""
    if not text:
        return []
    found: list[ParsedSecret] = []
    seen: set[tuple[str, str]] = set()

    def _add(secret: ParsedSecret) -> None:
        marker = (secret.kind, secret.value)
        if secret.value and marker not in seen:
            seen.add(marker)
            found.append(secret)

    for match in _KERBEROAST_RE.finditer(text):
        _add(ParsedSecret(kind="kerberoast", value=match.group(0), username=match.group(1).strip(), raw=match.group(0)))
    for match in _ASREP_RE.finditer(text):
        _add(ParsedSecret(kind="asrep", value=match.group(0), username=match.group(1).strip(), raw=match.group(0)))
    for match in _SECRETSDUMP_RE.finditer(text):
        # two alternative layouts; figure out which captured groups are set
        if match.group(2) is not None:
            domain, username, lm, nt = match.group(1), match.group(2), match.group(4), match.group(5)
        else:
            domain, username, lm, nt = match.group(6), match.group(7), match.group(9), match.group(10)
        _add(ParsedSecret(kind="ntlm", value=nt, username=username, domain=domain or None, raw=match.group(0)))
        if lm and lm.lower() != "aad3b435b51404eeaad3b435b51404ee":
            _add(ParsedSecret(kind="ntlm", value=lm, username=username, domain=domain or None, raw=match.group(0)))
    for match in _KEY_RE.finditer(text):
        _add(ParsedSecret(kind=match.group(1).lower(), value=match.group(2), raw=match.group(0)))
    for match in _LABELED_NT_RE.finditer(text):
        _add(ParsedSecret(kind="ntlm", value=match.group(1), raw=match.group(0)))
    for match in _JWT_RE.finditer(text):
        _add(ParsedSecret(kind="jwt", value=match.group(0), raw=match.group(0)))
    for match in _LABELED_TOKEN_RE.finditer(text):
        _add(ParsedSecret(kind="token", value=match.group(2), raw=match.group(0)))
    for match in _BEARER_RE.finditer(text):
        _add(ParsedSecret(kind="token", value=match.group(2), raw=match.group(0)))
    return found


def scrub_output(text: str) -> str:
    """Redact extracted credential material from derived output (idempotent)."""
    if not text or raw_output_requested():
        return text

    def _scrub_secretsdump(match: re.Match[str]) -> str:
        # A secretsdump row may yield both NT and non-default LM hashes, each
        # with the same ``raw`` match. Scrub the captured fields together so
        # replacing one hash cannot invalidate the later replacement span.
        if match.group(2) is not None:
            hash_groups = (4, 5)
        else:
            hash_groups = (9, 10)
        row = match.group(0)
        replacements: list[tuple[int, int, str]] = []
        for group in hash_groups:
            value = match.group(group)
            if not value:
                continue
            # The standard empty LM hash is a public sentinel, not a secret.
            if group in (4, 9) and value.lower() == "aad3b435b51404eeaad3b435b51404ee":
                continue
            start, end = match.span(group)
            replacements.append((start - match.start(), end - match.start(), "[REDACTED:ntlm]"))
        for start, end, replacement in sorted(replacements, reverse=True):
            row = row[:start] + replacement + row[end:]
        return row

    scrubbed = _SECRETSDUMP_RE.sub(_scrub_secretsdump, text)
    for secret in extract_secrets(text):
        if secret.kind in {"kerberoast", "asrep", "jwt"}:
            scrubbed = scrubbed.replace(secret.raw, f"[REDACTED:{secret.kind}]")
        elif secret.kind == "ntlm" and secret.raw and ":::" in secret.raw:
            # Both hashes in a secretsdump row were handled atomically above.
            continue
        elif secret.kind == "token" and secret.raw != secret.value:
            # labeled form (access_token=...) or Bearer header: keep the label
            scrubbed = scrubbed.replace(secret.raw, secret.raw.replace(secret.value, f"[REDACTED:{secret.kind}]"))
        else:
            scrubbed = scrubbed.replace(secret.value, f"[REDACTED:{secret.kind}]")
    return scrubbed
