"""Parsing of captured HTTP traffic for offline inspection.

Supported inputs:

* a raw HTTP/1.x request or response (e.g. Burp "Copy to file", or an
  ``nc``/proxy capture), optionally chunked and/or gzip/deflate encoded;
* a Burp Suite "Save items" XML export (``<items><item><request base64="true">``);
* a bare WBXML document.
"""

from __future__ import annotations

import base64
import binascii
import zlib
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import defusedxml.ElementTree as DET

from .errors import ProtocolError

MAX_INPUT = 64 * 1024 * 1024
MAX_DECOMPRESSED = 64 * 1024 * 1024


@dataclass
class HttpMessage:
    kind: str  # "request" or "response"
    start_line: str
    headers: list[tuple[str, str]]
    body: bytes
    method: str | None = None
    target: str | None = None
    status_code: int | None = None
    notes: list[str] = field(default_factory=list)

    def header(self, name: str) -> str | None:
        n = name.lower()
        for k, v in self.headers:
            if k.lower() == n:
                return v
        return None

    @property
    def query(self) -> str:
        if not self.target:
            return ""
        return urlsplit(self.target).query


@dataclass
class CapturedItem:
    source: str
    request: HttpMessage | None = None
    response: HttpMessage | None = None
    url: str | None = None


def _dechunk(body: bytes) -> bytes:
    out = bytearray()
    pos = 0
    while True:
        end = body.find(b"\r\n", pos)
        if end < 0:
            raise ProtocolError("Malformed chunked body (missing chunk size line)")
        size_s = body[pos:end].split(b";", 1)[0].strip()
        try:
            size = int(size_s, 16)
        except ValueError as exc:
            raise ProtocolError(f"Malformed chunk size {size_s!r}") from exc
        pos = end + 2
        if size == 0:
            break
        out += body[pos : pos + size]
        pos += size + 2
    return bytes(out)


def _inflate(body: bytes, encoding: str) -> bytes:
    """Decompress with an output cap (protects against decompression bombs)."""
    if encoding == "deflate":
        try:
            return _bounded(zlib.decompressobj(), body)
        except zlib.error:
            return _bounded(zlib.decompressobj(-zlib.MAX_WBITS), body)
    return _bounded(zlib.decompressobj(16 + zlib.MAX_WBITS), body)


def _bounded(d: Any, body: bytes) -> bytes:
    out = d.decompress(body, MAX_DECOMPRESSED)
    if d.unconsumed_tail:
        raise ProtocolError(f"Decompressed body exceeds {MAX_DECOMPRESSED} bytes")
    return bytes(out)


def parse_http(data: bytes) -> HttpMessage:
    if len(data) > MAX_INPUT:
        raise ProtocolError("Input too large")
    sep = data.find(b"\r\n\r\n")
    sep_len = 4
    if sep < 0:
        sep = data.find(b"\n\n")
        sep_len = 2
    if sep < 0:
        head, body = data, b""
    else:
        head, body = data[:sep], data[sep + sep_len :]
    lines = head.decode("iso-8859-1").replace("\r\n", "\n").split("\n")
    start = lines[0].strip()
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if not line.strip():
            continue
        if line[:1] in (" ", "\t") and headers:
            k, v = headers[-1]
            headers[-1] = (k, v + " " + line.strip())
            continue
        if ":" not in line:
            raise ProtocolError(f"Malformed header line: {line[:80]!r}")
        k, v = line.split(":", 1)
        headers.append((k.strip(), v.strip()))
    parts = start.split(" ", 2)
    if start.upper().startswith("HTTP/"):
        try:
            code = int(parts[1])
        except (IndexError, ValueError) as exc:
            raise ProtocolError(f"Malformed status line: {start!r}") from exc
        msg = HttpMessage("response", start, headers, body, status_code=code)
    elif len(parts) >= 2:
        msg = HttpMessage("request", start, headers, body, method=parts[0], target=parts[1])
    else:
        raise ProtocolError(f"Not an HTTP message (start line {start[:60]!r})")

    te = (msg.header("Transfer-Encoding") or "").lower()
    if "chunked" in te:
        msg.body = _dechunk(msg.body)
        msg.notes.append("chunked transfer encoding removed")
    ce = (msg.header("Content-Encoding") or "").lower()
    if ce in ("gzip", "x-gzip", "deflate"):
        try:
            msg.body = _inflate(msg.body, ce)
            msg.notes.append(f"{ce} content encoding removed")
        except (zlib.error, ProtocolError) as exc:
            msg.notes.append(f"{ce} decoding failed: {exc}")
    return msg


def parse_burp_xml(data: bytes) -> list[CapturedItem]:
    try:
        root = DET.fromstring(data, forbid_dtd=False, forbid_entities=True, forbid_external=True)
    except Exception as exc:  # defusedxml raises several exception types
        raise ProtocolError(f"Not a valid Burp XML export: {exc}") from exc
    items = []
    for idx, item in enumerate(root.findall("item"), 1):
        ci = CapturedItem(source=f"burp-item-{idx}", url=(item.findtext("url") or None))
        for which in ("request", "response"):
            el = item.find(which)
            if el is None or not (el.text or "").strip():
                continue
            raw_text = el.text or ""
            if el.get("base64") == "true":
                try:
                    raw = base64.b64decode(raw_text)
                except (binascii.Error, ValueError) as exc:
                    raise ProtocolError(f"Item {idx}: invalid base64 in <{which}>") from exc
            else:
                raw = raw_text.encode("iso-8859-1", "replace")
            setattr(ci, which, parse_http(raw))
        items.append(ci)
    return items


def load_capture(data: bytes, name: str = "input") -> list[CapturedItem]:
    """Detect the input type and return captured items."""
    head = data.lstrip()[:200]
    if (head.startswith(b"<?xml") and b"<items" in data[:2000]) or head.startswith(b"<items"):
        return parse_burp_xml(data)
    msg = parse_http(data)
    ci = CapturedItem(source=name)
    if msg.kind == "request":
        ci.request = msg
    else:
        ci.response = msg
    return [ci]
