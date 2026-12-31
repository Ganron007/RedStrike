from __future__ import annotations

import json
import logging
import os
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from redstrike.runtime import crypto
from redstrike.runtime.filelock import EngagementFileLock, atomic_write

logger = logging.getLogger(__name__)


@dataclass
class Credential:
    name: str
    username: str
    password: str | None = None
    nt_hash: str | None = None
    domain: str | None = None
    source: str = "seed"
    notes: str | None = None
    #: password | nt_hash | ticket | cert | token | federated (Phase 9: tokens)
    cred_type: str | None = None
    #: Token/PFX material that is neither a password nor an NT hash.
    token: str | None = None
    expires_at: str | None = None

    def has_material(self) -> bool:
        return bool(self.password or self.nt_hash or self.token)


class MissingCredentialError(LookupError):
    """Fail-closed: required credential not in engagement ledger."""


class CredentialLedger:
    """Per-engagement credential store under ~/.redstrike/engagements/<id>/creds.json.

    The file carries an HMAC-SHA256 seal over its contents (see
    ``redstrike/runtime/crypto.py``): tampering is detected and fails closed
    unless ``REDSTRIKE_LEDGER_UNVERIFIED=1`` is set for recovery. With the
    optional ``cryptography`` package and ``REDSTRIKE_LEDGER_ENCRYPT=1`` the
    ledger is additionally encrypted at rest (AES-256-GCM).
    """

    def __init__(
        self,
        engagement_id: str,
        *,
        root: Path | None = None,
    ) -> None:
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
        self.path = self.dir / "creds.json"
        self._creds: dict[str, Credential] = {}
        self._baseline_creds: dict[str, Credential] = {}
        self._key: bytes | None = None
        if self.path.is_file():
            with EngagementFileLock(self.dir):
                self._load()

    def _key_bytes(self, *, create: bool) -> bytes:
        if self._key is None or create:
            self._key = crypto.load_key(self.dir, create=create)
        return self._key

    def _load(self) -> None:
        raw = json.loads(self.path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise crypto.IntegrityError(
                f"ledger {self.path} is not a sealed JSON object (legacy or corrupt)"
            )

        integrity = raw.get("integrity")
        is_encrypted = "encrypted" in raw
        if is_encrypted:
            # The seal covers the CIPHERTEXT envelope; verify before decrypting.
            if not integrity and not crypto.unverified_allowed():
                raise crypto.IntegrityError(
                    f"encrypted ledger {self.path} has no integrity seal (tamper or downgrade)"
                )
            if integrity:
                try:
                    key = self._key_bytes(create=False)
                    if not crypto.verify(raw["encrypted"], integrity, key=key):
                        raise crypto.IntegrityError(
                            f"ledger {self.path} failed HMAC verification (tampered or wrong key)"
                        )
                except crypto.IntegrityError:
                    if not crypto.unverified_allowed():
                        raise
                    logger.warning(
                        "ledger %s failed integrity verification; loading UNVERIFIED (operator override)",
                        self.path,
                    )
            plaintext = crypto.decrypt_text(raw["encrypted"], key=self._key_bytes(create=False))
            raw = json.loads(plaintext) if plaintext else {}

        items = raw.get("credentials", raw) if isinstance(raw, dict) else {}

        if not is_encrypted:
            if integrity:
                try:
                    key = self._key_bytes(create=False)
                    if not crypto.verify(items, integrity, key=key):
                        raise crypto.IntegrityError(
                            f"ledger {self.path} failed HMAC verification (tampered or wrong key)"
                        )
                except crypto.IntegrityError:
                    if not crypto.unverified_allowed():
                        raise
                    logger.warning(
                        "ledger %s failed integrity verification; loading UNVERIFIED (operator override)",
                        self.path,
                    )
            else:
                if not crypto.unverified_allowed():
                    raise crypto.IntegrityError(
                        f"ledger {self.path} has no integrity seal; use import_legacy() for an explicit migration or REDSTRIKE_LEDGER_UNVERIFIED=1 for recovery"
                    )
                logger.warning(
                    "ledger %s has no integrity seal; loading under legacy/unverified policy",
                    self.path,
                )

        self._creds = {}
        if isinstance(items, dict):
            for name, payload in items.items():
                self._creds[name] = _from_payload(name, payload)
        elif isinstance(items, list):
            for payload in items:
                name = str(payload["name"])
                self._creds[name] = _from_payload(name, payload)
        self._baseline_creds = _copy_credentials(self._creds)

    def save(self) -> None:
        with EngagementFileLock(self.dir):
            allow_legacy_replace = getattr(self, "_allow_legacy_replace", False)
            latest = (
                CredentialLedger(self.engagement_id, root=self.dir.parent)
                if self.path.is_file() and not allow_legacy_replace
                else None
            )
            merged = _copy_credentials(latest._creds if latest is not None else {})
            baseline = self._baseline_creds
            missing = object()
            for name in sorted(set(baseline) | set(self._creds)):
                before = baseline.get(name, missing)
                after = self._creds.get(name, missing)
                if after == before:
                    continue
                current = (latest._creds.get(name, missing) if latest is not None else missing)
                if current != before and current != after:
                    raise RuntimeError(
                        f"concurrent credential update conflict for '{name}' in engagement "
                        f"'{self.engagement_id}'; reload the ledger and retry"
                    )
                if after is missing:
                    merged.pop(name, None)
                else:
                    credential = self._creds.get(name)
                    if credential is not None:
                        merged[name] = _copy_credentials({name: credential})[name]

            key = self._key_bytes(create=True)
            credentials = {name: asdict(cred) for name, cred in sorted(merged.items())}
            payload: dict[str, Any] = {
                "engagement_id": self.engagement_id,
                "credentials": credentials,
            }
            envelope: dict[str, Any] = {"engagement_id": self.engagement_id}
            if crypto.encryption_requested():
                if not crypto.encryption_available():
                    raise RuntimeError(
                        "REDSTRIKE_LEDGER_ENCRYPT requested but 'cryptography' package is unavailable"
                    )
                encrypted = crypto.encrypt_text(json.dumps(payload), key=key)
                if encrypted is None:
                    raise RuntimeError("Failed to produce encrypted ledger envelope")
                envelope["encrypted"] = encrypted
                envelope["integrity"] = crypto.seal(encrypted, key=key)
            if "encrypted" not in envelope:
                envelope["credentials"] = credentials
                envelope["integrity"] = crypto.seal(credentials, key=key)
            atomic_write(self.path, json.dumps(envelope, indent=2) + "\n")
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass
            self._creds = merged
            self._baseline_creds = _copy_credentials(merged)
            self._allow_legacy_replace = False

    @classmethod
    def import_legacy(
        cls,
        source_path: Path | str,
        engagement_id: str,
        *,
        root: Path | None = None,
    ) -> CredentialLedger:
        """Explicitly import an unsealed legacy ledger with documented provenance."""
        src = Path(source_path)
        if not src.is_file():
            raise FileNotFoundError(f"Source ledger file not found: {source_path}")
        if not engagement_id or "/" in engagement_id or "\\" in engagement_id:
            raise ValueError("engagement_id must be a simple identifier")
        # Import is the sole normal path that accepts an unsealed source. The
        # target constructor remains strict, including when an attacker has
        # removed both the seal and the sidecar key.
        ledger = cls.__new__(cls)
        ledger.engagement_id = engagement_id
        if root is not None:
            base = Path(root)
        else:
            env_home = os.environ.get("REDSTRIKE_HOME")
            base = (
                Path(env_home) / "engagements"
                if env_home
                else Path.home() / ".redstrike" / "engagements"
            )
        ledger.dir = Path(base) / engagement_id
        ledger.path = ledger.dir / "creds.json"
        if ledger.path.is_file() and src.resolve() != ledger.path.resolve():
            raise FileExistsError(
                f"credential ledger already exists for engagement '{engagement_id}'; "
                "refusing to replace it during legacy import"
            )
        ledger._creds = {}
        ledger._baseline_creds = {}
        ledger._allow_legacy_replace = True
        ledger._key = None
        raw = json.loads(src.read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or "encrypted" in raw:
            raise ValueError("import_legacy accepts a plaintext JSON credential ledger only")
        items = raw.get("credentials", raw)
        ledger._creds = {}
        if isinstance(items, dict):
            for name, payload in items.items():
                ledger._creds[name] = _from_payload(name, payload)
        elif isinstance(items, list):
            for payload in items:
                name = str(payload["name"])
                ledger._creds[name] = _from_payload(name, payload)
        ledger._baseline_creds = {}
        ledger.dir.mkdir(parents=True, exist_ok=True)
        marker = ledger.dir / ".legacy_import"
        marker.write_text(
            json.dumps({
                "source": str(src.resolve()),
                "imported_at": datetime.now(timezone.utc).isoformat(),
            }),
            encoding="utf-8",
        )
        ledger.save()
        return ledger

    def seed(self, credentials: list[dict[str, Any]] | dict[str, Any], *, overwrite: bool = False) -> int:
        added = 0
        if isinstance(credentials, dict) and "credentials" in credentials:
            credentials = credentials["credentials"]
        if isinstance(credentials, dict):
            iterable = [
                {**payload, "name": name} if isinstance(payload, dict) else payload
                for name, payload in credentials.items()
            ]
        else:
            iterable = list(credentials)

        for payload in iterable:
            name = str(payload["name"])
            if name in self._creds and not overwrite:
                continue
            self._creds[name] = _from_payload(name, payload)
            added += 1
        self.save()
        return added

    def put(self, cred: Credential, *, persist: bool = True) -> None:
        self._creds[cred.name] = cred
        if persist:
            self.save()

    def setdefault(self, cred: Credential) -> Credential:
        """Flow-preserving insert: never downgrade an entry that already has
        material with a placeholder, but DO upgrade a placeholder when real
        material arrives (e.g. a seed name later resolved by a parser).
        """
        existing = self._creds.get(cred.name)
        if existing is None:
            self._creds[cred.name] = cred
            self.save()
            return cred
        if not existing.has_material() and cred.has_material():
            self._creds[cred.name] = cred
            self.save()
            return cred
        return existing

    def has(self, name: str) -> bool:
        return name in self._creds

    def get(self, name: str) -> Credential | None:
        return self._creds.get(name)

    def require(self, name: str) -> Credential:
        cred = self._creds.get(name)
        if cred is None:
            raise MissingCredentialError(
                f"credential '{name}' missing from engagement '{self.engagement_id}' "
                f"(fail-closed; seed ledger or earn via prior step)"
            )
        return cred

    def names(self) -> list[str]:
        return sorted(self._creds)


def _from_payload(name: str, payload: dict[str, Any]) -> Credential:
    return Credential(
        name=name,
        username=str(payload.get("username") or name),
        password=payload.get("password"),
        nt_hash=payload.get("nt_hash"),
        domain=payload.get("domain"),
        source=str(payload.get("source") or "seed"),
        notes=payload.get("notes"),
        cred_type=payload.get("cred_type"),
        token=payload.get("token"),
        expires_at=payload.get("expires_at"),
    )


def _copy_credentials(credentials: dict[str, Credential]) -> dict[str, Credential]:
    return {name: Credential(**asdict(credential)) for name, credential in credentials.items()}
