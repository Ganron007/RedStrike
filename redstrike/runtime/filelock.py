"""Cross-process locking and recoverable multi-file engagement commits."""

from __future__ import annotations

import base64
import contextvars
import hashlib
import json
import logging
import os
import threading
import uuid
from pathlib import Path
from typing import IO, Any, TypedDict, cast

from typing_extensions import Self

_TRANSACTION_FILE = ".transaction.json"
_TRANSACTION_FILES = frozenset(
    {"state.json", "creds.json", "findings.json", "evidence.jsonl", "teardown.json"}
)
_LOGGER = logging.getLogger(__name__)
_HELD_LOCKS = threading.local()


class _HeldLock(TypedDict):
    handle: IO[bytes]
    depth: int


def _lock_registry() -> dict[str, _HeldLock]:
    registry = getattr(_HELD_LOCKS, "registry", None)
    if registry is None:
        registry = {}
        _HELD_LOCKS.registry = registry
    return cast(dict[str, _HeldLock], registry)


def _lock_handle(handle: IO[bytes]) -> None:
    if os.name == "nt":
        import msvcrt

        msvcrt_mod: Any = msvcrt
        handle.seek(0, os.SEEK_END)
        if handle.tell() == 0:
            handle.write(b"\0")
            handle.flush()
        handle.seek(0)
        msvcrt_mod.locking(handle.fileno(), msvcrt_mod.LK_LOCK, 1)
    else:
        import fcntl

        fcntl_mod: Any = fcntl
        fcntl_mod.flock(handle.fileno(), fcntl_mod.LOCK_EX)


def _unlock_handle(handle: IO[bytes]) -> None:
    if os.name == "nt":
        import msvcrt

        msvcrt_mod: Any = msvcrt
        handle.seek(0)
        msvcrt_mod.locking(handle.fileno(), msvcrt_mod.LK_UNLCK, 1)
    else:
        import fcntl

        fcntl_mod: Any = fcntl
        fcntl_mod.flock(handle.fileno(), fcntl_mod.LOCK_UN)


def _fsync_directory(directory: Path) -> None:
    if os.name != "posix":
        return
    try:
        fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def _replace_file(directory: Path, name: str, payload: bytes) -> None:
    """Durably replace one allowlisted engagement file."""
    if name not in _TRANSACTION_FILES:
        raise ValueError(f"unsupported engagement transaction file: {name}")
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name == "posix":
        os.chmod(directory, 0o700)
    target = directory / name
    tmp = directory / f".{name}.{uuid.uuid4().hex}.tmp"
    try:
        fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, target)
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
        _fsync_directory(directory)
    finally:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass


def _recover_transaction(directory: Path) -> None:
    manifest = directory / _TRANSACTION_FILE
    if not manifest.exists():
        return
    if manifest.is_symlink():
        raise RuntimeError("engagement transaction manifest cannot be a symlink")
    try:
        data = json.loads(manifest.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("version") != 1:
            raise ValueError("unsupported transaction manifest")
        entries = data.get("files")
        if not isinstance(entries, list) or not entries:
            raise ValueError("transaction manifest has no files")
        decoded: list[tuple[str, bytes]] = []
        names: set[str] = set()
        for entry in entries:
            if not isinstance(entry, dict):
                raise TypeError("invalid transaction entry")
            name = entry.get("name")
            encoded = entry.get("data")
            digest = entry.get("sha256")
            before_exists = entry.get("before_exists")
            before_encoded = entry.get("before_data")
            before_digest = entry.get("before_sha256")
            if (
                not isinstance(name, str)
                or name not in _TRANSACTION_FILES
                or name in names
                or not isinstance(encoded, str)
                or not isinstance(digest, str)
                or not isinstance(before_exists, bool)
                or not isinstance(before_encoded, str)
                or not isinstance(before_digest, str)
            ):
                raise ValueError("invalid transaction file record")
            payload = base64.b64decode(encoded, validate=True)
            if not hashlib.sha256(payload).hexdigest() == digest:
                raise ValueError("transaction file digest mismatch")
            previous = base64.b64decode(before_encoded, validate=True)
            if not hashlib.sha256(previous).hexdigest() == before_digest:
                raise ValueError("transaction backup digest mismatch")
            if not before_exists and previous:
                raise ValueError("absent transaction backup contains data")
            names.add(name)
            decoded.append((name, payload))
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"engagement transaction recovery failed: {exc}") from exc

    for name, payload in decoded:
        _replace_file(directory, name, payload)
    manifest.unlink()
    _fsync_directory(directory)


class EngagementFileLock:
    """Lock one engagement's read/modify/write operations on Windows and POSIX."""

    def __init__(self, directory: Path) -> None:
        self.directory = Path(directory)
        self.handle: IO[bytes] | None = None
        self._key: str | None = None

    def __enter__(self) -> Self:
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        if os.name == "posix":
            os.chmod(self.directory, 0o700)
        key = str(self.directory.resolve())
        registry = _lock_registry()
        held = registry.get(key)
        if held is not None:
            held["depth"] = held["depth"] + 1
            self.handle = held["handle"]
            self._key = key
            return self

        lock_path = self.directory / ".lock"
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        if os.name == "posix":
            os.chmod(lock_path, 0o600)
        handle = os.fdopen(fd, "r+b")
        try:
            _lock_handle(handle)
            _recover_transaction(self.directory)
        except BaseException:
            handle.close()
            raise
        registry[key] = {"handle": handle, "depth": 1}
        self.handle = handle
        self._key = key
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        if self.handle is None or self._key is None:
            return
        registry = _lock_registry()
        held = registry.get(self._key)
        if held is None:
            self.handle = None
            self._key = None
            return
        depth = held["depth"] - 1
        if depth:
            held["depth"] = depth
            self.handle = None
            self._key = None
            return
        registry.pop(self._key, None)
        handle = held["handle"]
        try:
            _unlock_handle(handle)
        finally:
            handle.close()
            self.handle = None
            self._key = None


_ACTIVE_TRANSACTION: contextvars.ContextVar[EngagementTransaction | None] = (
    contextvars.ContextVar("redstrike_engagement_transaction", default=None)
)


class EngagementTransaction:
    """Stage engagement files and roll forward the whole set after a crash."""

    def __init__(self, directory: Path) -> None:
        self.directory = Path(directory)
        self.files: dict[str, bytes] = {}
        self.lock: EngagementFileLock | None = None
        self._token: contextvars.Token | None = None
        self._joined = False

    def __enter__(self) -> Self:
        active = _ACTIVE_TRANSACTION.get()
        if active is not None:
            if active.directory.resolve() != self.directory.resolve():
                raise RuntimeError("nested engagement transactions must use the same directory")
            self._joined = True
            return self
        self.lock = EngagementFileLock(self.directory)
        self.lock.__enter__()
        self._token = _ACTIVE_TRANSACTION.set(self)
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        if self._joined:
            return
        try:
            if exc_type is None and self.files:
                _commit_transaction(self.directory, self.files)
        finally:
            if self._token is not None:
                _ACTIVE_TRANSACTION.reset(self._token)
            if self.lock is not None:
                self.lock.__exit__(exc_type, exc_value, traceback)


def _commit_transaction(directory: Path, files: dict[str, bytes]) -> None:
    entries: list[dict[str, Any]] = []
    for name, payload in sorted(files.items()):
        if name not in _TRANSACTION_FILES:
            raise ValueError(f"unsupported engagement transaction file: {name}")
        target = directory / name
        before_exists = target.is_file()
        before = target.read_bytes() if before_exists else b""
        entries.append(
            {
                "name": name,
                "data": base64.b64encode(payload).decode("ascii"),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "before_exists": before_exists,
                "before_data": base64.b64encode(before).decode("ascii"),
                "before_sha256": hashlib.sha256(before).hexdigest(),
            }
        )
    manifest_data = json.dumps(
        {"version": 1, "transaction_id": uuid.uuid4().hex, "files": entries},
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    tmp = directory / f".{_TRANSACTION_FILE}.{uuid.uuid4().hex}.tmp"
    target = directory / _TRANSACTION_FILE
    try:
        fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(manifest_data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, target)
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
        _fsync_directory(directory)
    finally:
        try:
            tmp.unlink()
        except FileNotFoundError:
            pass

    try:
        for entry in entries:
            _replace_file(directory, entry["name"], base64.b64decode(entry["data"]))
        target.unlink()
        _fsync_directory(directory)
    except BaseException:
        # A handled write error should leave the old complete snapshot visible.
        # If rollback itself fails, retain the manifest so the next lock holder
        # can finish the transaction consistently.
        try:
            for entry in reversed(entries):
                name = entry["name"]
                current = directory / name
                new_payload = base64.b64decode(entry["data"])
                if current.is_file() and current.read_bytes() == new_payload:
                    if entry["before_exists"]:
                        old_payload = base64.b64decode(entry["before_data"])
                        _replace_file(directory, name, old_payload)
                    else:
                        current.unlink()
                        _fsync_directory(directory)
            target.unlink(missing_ok=True)
            _fsync_directory(directory)
        except OSError:
            # Keep the recovery manifest so the next lock holder can finish
            # rollback; preserve the original transaction failure for caller.
            _LOGGER.warning("transaction rollback could not finish; recovery manifest retained", exc_info=True)
        raise


def atomic_write(path: Path, payload: bytes | str) -> None:
    """Replace a store file, staging it when called inside a transaction."""
    path = Path(path)
    encoded = payload.encode("utf-8") if isinstance(payload, str) else bytes(payload)
    active = _ACTIVE_TRANSACTION.get()
    if active is not None:
        if path.parent.resolve() != active.directory.resolve():
            raise RuntimeError("transactional engagement writes must stay in the engagement directory")
        if path.name not in _TRANSACTION_FILES:
            raise ValueError(f"unsupported engagement transaction file: {path.name}")
        active.files[path.name] = encoded
        return
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    _replace_file(path.parent, path.name, encoded)
