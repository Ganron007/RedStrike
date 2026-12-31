"""Structured security audit log for RedStrike (PEND-03).

Events are emitted as single-line JSON records to the dedicated
``redstrike.audit`` logger and, when ``REDSTRIKE_AUDIT_LOG`` is set, appended
to that JSONL file. Records are strictly sanitized: API keys, passwords,
hashes, tokens and other credential-like fields are never logged.
"""

from __future__ import annotations

import json
import logging
import os
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from redstrike.core.runner import redact_argv
from redstrike.core.secrets import scrub_output

AUDIT_LOGGER_NAME = "redstrike.audit"
audit_logger = logging.getLogger(AUDIT_LOGGER_NAME)
audit_logger.setLevel(logging.INFO)
audit_logger.propagate = True

_FILE_LOCK = threading.Lock()

_SENSITIVE_KEY_PARTS = (
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "credential",
    "session_key",
    "hash",
)
_CLI_SECRET_RE = re.compile(
    r"(?i)((?<![\w-])-{1,2}[A-Za-z0-9_-]*"
    r"(?:pass(?:word|wd)?|pwd|secret|token|key|hash(?:es)?)"
    r"[A-Za-z0-9_-]*(?:\s*=\s*|\s+))"
    r"(\"[^\"]*\"|'[^']*'|\S+)"
)
_KV_SECRET_RE = re.compile(
    r"(?i)\b(api[_-]?key|password|passwd|pwd|secret|token|authorization|"
    r"session_key|prt|hash)\b(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;]+)"
)


def _is_sensitive_key(key: str) -> bool:
    normalized = key.strip().lower().replace("-", "_")
    if normalized == "key" or normalized.endswith("_key"):
        return True
    return any(part in normalized for part in _SENSITIVE_KEY_PARTS)


def _scrub_string(value: str) -> str:
    scrubbed = scrub_output(value)
    scrubbed = re.sub(r"(?i)(https?://)[^/\s:@]+:[^/\s@]+@", r"\1***:***@", scrubbed)
    scrubbed = _CLI_SECRET_RE.sub(r"\1***REDACTED***", scrubbed)
    return _KV_SECRET_RE.sub(r"\1\2***REDACTED***", scrubbed)


def _sanitize(value: Any, key: str = "") -> Any:
    if key and _is_sensitive_key(key):
        return "***REDACTED***"
    if isinstance(value, dict):
        return {str(k): _sanitize(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        if key.lower() in {"argv", "args", "command", "cmd"} and all(
            isinstance(item, str) for item in value
        ):
            return [_scrub_string(item) for item in redact_argv(list(value))]
        return [_sanitize(item, key) for item in value]
    if isinstance(value, str):
        return _scrub_string(value)
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return _scrub_string(str(value))


def sanitize_value(value: Any, key: str = "") -> Any:
    """Return a recursively sanitized copy of an event field value."""
    return _sanitize(value, key)


def audit_event(event: str, **fields: Any) -> dict[str, Any]:
    """Emit one sanitized structured audit record and return it."""
    record: dict[str, Any] = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "event": event,
    }
    for key, value in fields.items():
        record[str(key)] = _sanitize(value, str(key))
    payload = json.dumps(record, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    audit_logger.info(payload)
    path = os.environ.get("REDSTRIKE_AUDIT_LOG", "").strip()
    if path:
        try:
            target = Path(path)
            target.parent.mkdir(parents=True, exist_ok=True)
            with _FILE_LOCK:
                with target.open("a", encoding="utf-8") as handle:
                    handle.write(payload + "\n")
                try:
                    os.chmod(target, 0o600)
                except OSError:
                    pass
        except OSError:
            # Audit sink failure must never break the request path.
            pass
    return record


__all__ = ["AUDIT_LOGGER_NAME", "audit_event", "sanitize_value"]
