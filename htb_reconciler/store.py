"""Durable local configuration tree and write-ahead journal."""

from __future__ import annotations

import fcntl
import json
import os
import re
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, Optional

from .model import PolicySpec


class StateError(RuntimeError):
    """State storage or locking failed."""


def atomic_write_json(path: Path, payload: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_name, path)
        _fsync_directory(path.parent)
    except BaseException:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass
        raise


def _fsync_directory(directory: Path) -> None:
    try:
        fd = os.open(str(directory), os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def sanitize_filename(value: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(value)).strip("._-")
    return safe[:160] or "unnamed"


def default_state(interface: Optional[str] = None) -> Dict[str, Any]:
    now = time.time()
    return {
        "schema_version": 1,
        "interface": interface,
        "created_at": now,
        "updated_at": now,
        "committed_version": None,
        "committed_fingerprint": None,
        "committed_spec_path": None,
        "active_generation_id": None,
        "rollback_generation_id": None,
        "generations": {},
        "transaction": None,
        "last_apply": None,
        "last_rollback": None,
        "events": [],
    }


class StateStore:
    """Filesystem-backed reconciler state.

    ``state.json`` is replaced atomically.  ``journal.jsonl`` is an append-only
    event log used for forensic recovery.  Policy documents are stored immutably
    under ``versions/`` so rollback can rebuild a previous tree even if its hot
    generation was garbage collected.
    """

    def __init__(self, state_dir: str | Path):
        self.root = Path(state_dir)
        self.state_path = self.root / "state.json"
        self.journal_path = self.root / "journal.jsonl"
        self.versions_dir = self.root / "versions"
        self.backups_dir = self.root / "backups"
        self.lock_path = self.root / "controller.lock"
        self.root.mkdir(parents=True, exist_ok=True)
        self.versions_dir.mkdir(parents=True, exist_ok=True)
        self.backups_dir.mkdir(parents=True, exist_ok=True)

    def load(self) -> Dict[str, Any]:
        if not self.state_path.exists():
            return default_state()
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as exc:
            raise StateError(f"cannot load state {self.state_path}: {exc}") from exc
        if not isinstance(data, dict):
            raise StateError("state.json must contain a JSON object")
        base = default_state(data.get("interface"))
        base.update(data)
        base.setdefault("generations", {})
        base.setdefault("events", [])
        return base

    def save(self, state: Dict[str, Any]) -> Dict[str, Any]:
        state["updated_at"] = time.time()
        atomic_write_json(self.state_path, state)
        return state

    def append_journal(self, record: Dict[str, Any]) -> Dict[str, Any]:
        record = dict(record)
        record.setdefault("ts", time.time())
        record.setdefault("seq", self._next_journal_seq())
        with self.journal_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        return record

    def read_journal(self) -> Iterator[Dict[str, Any]]:
        if not self.journal_path.exists():
            return
        with self.journal_path.open("r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    yield {"_journal_error": "invalid_json", "line": line[:200]}

    def _next_journal_seq(self) -> int:
        seq = 0
        if self.journal_path.exists():
            with self.journal_path.open("r", encoding="utf-8") as handle:
                for line in handle:
                    try:
                        seq = max(seq, int(json.loads(line).get("seq", 0)))
                    except (json.JSONDecodeError, ValueError, AttributeError):
                        continue
        return seq + 1

    def save_spec(self, spec: PolicySpec) -> Path:
        filename = f"{sanitize_filename(spec.version)}-{spec.fingerprint()[:12]}.json"
        path = self.versions_dir / filename
        atomic_write_json(path, spec.canonical_dict())
        self.append_journal(
            {
                "type": "spec-saved",
                "version": spec.version,
                "fingerprint": spec.fingerprint(),
                "path": str(path),
            }
        )
        return path

    def load_spec_file(self, path: str | Path) -> PolicySpec:
        from .model import load_spec

        return load_spec(path)

    def write_backup(self, name: str, content: str) -> Path:
        safe = sanitize_filename(name)
        path = self.backups_dir / f"{time.strftime('%Y%m%dT%H%M%S')}-{safe}.txt"
        path.write_text(content, encoding="utf-8")
        return path

    @contextmanager
    def lock(self, *, timeout_seconds: float = 10.0) -> Iterator[None]:
        self.lock_path.touch(exist_ok=True)
        fd = os.open(str(self.lock_path), os.O_RDWR | os.O_CREAT, 0o600)
        deadline = time.monotonic() + timeout_seconds
        try:
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise StateError("timed out waiting for controller lock")
                    time.sleep(0.02)
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def add_event(self, state: Dict[str, Any], event: Dict[str, Any], *, keep: int = 200) -> None:
        event = dict(event)
        event.setdefault("ts", time.time())
        events = state.setdefault("events", [])
        events.append(event)
        if len(events) > keep:
            del events[:-keep]
