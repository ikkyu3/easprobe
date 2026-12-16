"""Persistent EAS client state, separated per endpoint / account / device.

State files hold protocol state (PolicyKey, SyncKeys, folder list, negotiated
protocol version). They contain no passwords and no cookies. Files are
created with mode 0600 inside a 0700 directory.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import secrets
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .config import validate_device_id
from .errors import StateError

STATE_FORMAT = 1


def default_state_dir() -> Path:
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "easprobe" / "state"
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(base) / "easprobe"


def generate_device_id() -> str:
    """A random, clearly identifiable test DeviceId (32 alphanumerics)."""
    return "EASP" + secrets.token_hex(14).upper()


@dataclass
class Folder:
    server_id: str
    parent_id: str
    display_name: str
    type: int


@dataclass
class CollectionState:
    sync_key: str = "0"
    eas_class: str | None = None
    last_status: int | None = None


@dataclass
class DeviceState:
    endpoint: str
    username: str
    device_id: str
    device_type: str
    format: int = STATE_FORMAT
    protocol_version: str | None = None
    server_versions: list[str] = field(default_factory=list)
    server_commands: list[str] = field(default_factory=list)
    policy_key: str | None = None
    policy_acknowledged_status: int | None = None
    folder_sync_key: str = "0"
    folders: dict[str, Folder] = field(default_factory=dict)
    collections: dict[str, CollectionState] = field(default_factory=dict)
    created_at: str = ""
    updated_at: str = ""

    def collection(self, collection_id: str) -> CollectionState:
        return self.collections.setdefault(collection_id, CollectionState())

    def find_folder(self, name_or_id: str) -> Folder | None:
        if name_or_id in self.folders:
            return self.folders[name_or_id]
        lowered = name_or_id.lower()
        matches = [f for f in self.folders.values() if f.display_name.lower() == lowered]
        return matches[0] if len(matches) == 1 else None

    def to_json(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> DeviceState:
        if data.get("format") != STATE_FORMAT:
            raise StateError(f"Unsupported state file format {data.get('format')!r}")
        folders = {k: Folder(**v) for k, v in data.get("folders", {}).items()}
        cols = {k: CollectionState(**v) for k, v in data.get("collections", {}).items()}
        known = {k: v for k, v in data.items() if k not in ("folders", "collections")}
        return cls(**known, folders=folders, collections=cols)


class StateStore:
    def __init__(self, directory: str | os.PathLike[str] | None = None) -> None:
        self.directory = Path(directory).expanduser() if directory else default_state_dir()

    @staticmethod
    def key(endpoint: str, username: str, device_id: str | None) -> str:
        material = "\x1f".join([endpoint.rstrip("/").lower(), username.lower(), device_id or "<auto>"])
        return hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]

    def path_for(self, endpoint: str, username: str, device_id: str | None) -> Path:
        return self.directory / f"{self.key(endpoint, username, device_id)}.json"

    def load(self, endpoint: str, username: str, device_id: str | None, device_type: str) -> DeviceState:
        path = self.path_for(endpoint, username, device_id)
        if path.exists():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                state = DeviceState.from_json(data)
            except (json.JSONDecodeError, TypeError, KeyError) as exc:
                raise StateError(
                    f"State file {path} is corrupt: {exc}", hint="Remove it with 'easprobe state reset'."
                ) from exc
            if device_id and state.device_id != device_id:
                raise StateError(f"State file {path} belongs to another DeviceId")
            return state
        dev = device_id or generate_device_id()
        validate_device_id(dev)
        now = dt.datetime.now(dt.UTC).isoformat(timespec="seconds")
        return DeviceState(
            endpoint=endpoint, username=username, device_id=dev, device_type=device_type, created_at=now, updated_at=now
        )

    def save(self, state: DeviceState, *, requested_device_id: str | None) -> Path:
        state.updated_at = dt.datetime.now(dt.UTC).isoformat(timespec="seconds")
        self.directory.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(self.directory, 0o700)
        path = self.path_for(state.endpoint, state.username, requested_device_id)
        tmp = path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        if sys.platform != "win32":
            os.fchmod(fd, 0o600)  # a leftover temporary file keeps its old mode otherwise
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(state.to_json(), fh, indent=2, sort_keys=True)
        os.replace(tmp, path)
        return path

    def reset(self, endpoint: str, username: str, device_id: str | None) -> bool:
        path = self.path_for(endpoint, username, device_id)
        if path.exists():
            path.unlink()
            return True
        return False

    def list(self) -> list[DeviceState]:
        if not self.directory.is_dir():
            return []
        out = []
        for p in sorted(self.directory.glob("*.json")):
            try:
                out.append(DeviceState.from_json(json.loads(p.read_text(encoding="utf-8"))))
            except (json.JSONDecodeError, TypeError, KeyError, StateError):
                continue
        return out
