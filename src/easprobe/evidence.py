"""Evidence (audit trail) recording.

Levels:

* ``minimal``  - request/response metadata only (method, masked URL and headers, status, timings, EAS Status).
* ``redacted`` - (default) also the XML bodies masked with :func:`masking.mask_xml` and a WBXML
  re-encoding of that masked XML (``*.redacted.wbxml``). Non-WBXML bodies (HTML error pages,
  plain text) are not stored; only their size, type and SHA-256 are.
* ``full``     - raw, unmasked bodies and headers. These files can contain credentials (e.g. Basic
  Authorization), cookies, e-mail content and personal data. Handle them as confidential.

What stays readable at ``minimal`` and ``redacted``: the endpoint host and path, DeviceId and
DeviceType (a test identifier the tester chose), protocol version, SyncKeys, CollectionIds, ServerIds,
HTTP and EAS status values, policy settings, server URLs from redirects and Autodiscover, and the
issuer, validity and fingerprint of a client certificate. The user name, PolicyKey, cookies,
Authorization values, message content and personal data are replaced.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import __version__
from .diagnose import Diagnosis
from .errors import WBXMLError
from .masking import mask_headers, mask_text, mask_url, mask_xml
from .status import StatusFinding
from .transport import HttpExchange
from .wbxml import encode, to_xml

FULL_WARNING = (
    "Evidence level 'full' stores raw requests and responses, which can include credentials, "
    "session cookies, message content and personal data."
)


def _safe_label(label: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", label)[:60] or "exchange"


def _write(path: Path, data: bytes | str) -> None:
    write_private(path, data)


def write_private(path: Path, data: bytes | str) -> None:
    """Write a file readable only by the owner, also when it already existed with other permissions."""
    # O_BINARY: without it Windows opens the descriptor in text mode and writes LF as CRLF.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600)
    if sys.platform != "win32":
        os.fchmod(fd, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data.encode("utf-8") if isinstance(data, str) else data)


@dataclass
class EvidenceRecord:
    exchange: HttpExchange
    label: str
    command: str | None = None
    protocol_version: str | None = None
    request_root: ET.Element | None = None
    response_root: ET.Element | None = None
    statuses: list[StatusFinding] | None = None
    outcome: str | None = None
    messages: list[str] | None = None
    diagnosis: Diagnosis | None = None


def _diagnosis(d: Diagnosis | None, full: bool) -> dict[str, object] | None:
    if d is None:
        return None
    if full:
        return d.as_dict()
    return {
        "summary": mask_text(d.summary),
        "observed": [mask_text(x) for x in d.observed],
        "possible_causes": d.possible_causes,
        "next_steps": d.next_steps,
    }


class EvidenceRecorder:
    def __init__(self, directory: str | os.PathLike[str], level: str = "redacted") -> None:
        self.level = level
        stamp = dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%SZ")
        self.directory = Path(directory).expanduser() / f"run-{stamp}"
        self.directory.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(self.directory, 0o700)
        self.counter = 0
        self.files: list[str] = []

    def write_manifest(self, info: dict[str, Any]) -> None:
        manifest = {
            "tool": "easprobe",
            "version": __version__,
            "created_at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
            "evidence_level": self.level,
            "warning": FULL_WARNING if self.level == "full" else None,
            **info,
        }
        _write(self.directory / "run.json", json.dumps(manifest, indent=2, ensure_ascii=False))

    def record(self, rec: EvidenceRecord) -> Path:
        self.counter += 1
        base = f"{self.counter:03d}-{_safe_label(rec.label)}"
        ex = rec.exchange
        full = self.level == "full"
        files: list[str] = []
        bodies: dict[str, Any] = {}

        if self.level != "minimal":
            for which, root, raw in (
                ("request", rec.request_root, ex.request_body),
                ("response", rec.response_root, ex.response_body),
            ):
                if root is not None:
                    shown = root if full else mask_xml(root)
                    name = f"{base}.{which}.xml"
                    _write(self.directory / name, to_xml(shown))
                    files.append(name)
                    if full and raw:
                        name = f"{base}.{which}.wbxml"
                        _write(self.directory / name, raw)
                        files.append(name)
                    elif not full:
                        try:
                            blob = encode(shown)
                        except WBXMLError:
                            blob = b""
                        if blob:
                            name = f"{base}.{which}.redacted.wbxml"
                            _write(self.directory / name, blob)
                            files.append(name)
                elif raw and full:
                    name = f"{base}.{which}.body.bin"
                    _write(self.directory / name, raw)
                    files.append(name)
                elif raw:
                    bodies[which] = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(), "stored": False}

        doc = {
            "label": rec.label,
            "command": rec.command,
            "protocol_version": rec.protocol_version,
            "evidence_level": self.level,
            "request": {
                "started_at": ex.started_at,
                "method": ex.method,
                "url": ex.url if full else mask_url(ex.url),
                "headers": ex.request_headers if full else mask_headers(ex.request_headers),
                "body_bytes": len(ex.request_body or b""),
            },
            "response": {
                "http_status": ex.status_code,
                "reason": ex.reason,
                "http_version": ex.http_version,
                "headers": ex.response_headers if full else mask_headers(ex.response_headers),
                "body_bytes": len(ex.response_body),
                "truncated": ex.truncated,
                "elapsed_ms": ex.elapsed_ms,
                "tls": ex.tls.__dict__ if ex.tls else None,
                "auth_round_trips": ex.auth_round_trips,
                "http_requests": 1 + len(ex.auth_round_trips),
                "redirect_location": ex.redirect_location if full else mask_url(ex.redirect_location),
                "redirect_cross_origin": ex.redirect_cross_origin,
            },
            "eas": {
                "outcome": rec.outcome,
                "statuses": [s.as_dict() for s in rec.statuses or []],
                "messages": [m if full else mask_text(m) for m in rec.messages or []],
                "diagnosis": _diagnosis(rec.diagnosis, full),
            },
            "files": files,
            "unstored_bodies": bodies,
        }
        name = f"{base}.json"
        _write(self.directory / name, json.dumps(doc, indent=2, ensure_ascii=False))
        self.files.extend([name, *files])
        return self.directory / name
