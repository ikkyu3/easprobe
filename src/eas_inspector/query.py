"""ActiveSync request URI query values ([MS-ASHTTP] 2.2.1.1.1).

Both formats are implemented:

* plain text: ``Cmd=Sync&User=...&DeviceId=...&DeviceType=...`` (2.2.1.1.1.2)
* base64-encoded binary query (2.2.1.1.1.1, versions 12.1+)
"""

from __future__ import annotations

import base64
import binascii
import struct
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, quote, unquote, urlencode

from .errors import ProtocolError

#: [MS-ASHTTP] 2.2.1.1.1.1.2 Command Codes
COMMAND_CODES: dict[str, int] = {
    "Sync": 0,
    "SendMail": 1,
    "SmartForward": 2,
    "SmartReply": 3,
    "GetAttachment": 4,
    "FolderSync": 9,
    "FolderCreate": 10,
    "FolderDelete": 11,
    "FolderUpdate": 12,
    "MoveItems": 13,
    "GetItemEstimate": 14,
    "MeetingResponse": 15,
    "Search": 16,
    "Settings": 17,
    "Ping": 18,
    "ItemOperations": 19,
    "Provision": 20,
    "ResolveRecipients": 21,
    "ValidateCert": 22,
    "Find": 23,
}
COMMAND_NAMES = {v: k for k, v in COMMAND_CODES.items()}

#: [MS-ASHTTP] 2.2.1.1.1.1.3 Command Parameters
PARAMETER_TAGS: dict[str, int] = {
    "AttachmentName": 0,
    "CollectionId": 1,
    "ItemId": 3,
    "LongId": 4,
    "Occurrence": 6,
    "Options": 7,
    "User": 8,
}
PARAMETER_NAMES = {v: k for k, v in PARAMETER_TAGS.items()}

#: Protocol version byte values used by the base64 format.
VERSION_BYTES = {"12.1": 121, "14.0": 140, "14.1": 141, "16.0": 160, "16.1": 161}
VERSION_FROM_BYTE = {v: k for k, v in VERSION_BYTES.items()}


@dataclass
class EASQuery:
    command: str
    user: str | None
    device_id: str
    device_type: str
    protocol_version: str | None = None
    policy_key: int | None = None
    locale: int = 0x0409
    parameters: dict[str, str | bytes] = field(default_factory=dict)
    encoding: str = "plain"


def build_plain(q: EASQuery) -> str:
    """Build a plain-text query value. Order follows the ABNF in 2.2.1.1.1.2."""
    if not q.user:
        raise ProtocolError("The plain text query format requires a User value")
    items: list[tuple[str, str]] = [
        ("Cmd", q.command),
        ("User", q.user),
        ("DeviceId", q.device_id),
        ("DeviceType", q.device_type),
    ]
    for k, v in q.parameters.items():
        items.append((k, v.decode("utf-8") if isinstance(v, bytes) else v))
    return urlencode(items, quote_via=quote, safe="@")


def build_base64(q: EASQuery) -> str:
    if q.protocol_version not in VERSION_BYTES:
        raise ProtocolError(f"Base64 query value is not defined for protocol version {q.protocol_version!r}")
    if q.command not in COMMAND_CODES:
        raise ProtocolError(f"Command {q.command!r} has no base64 command code")
    dev = q.device_id.encode("ascii")
    dtype = q.device_type.encode("ascii")
    if not 0 < len(dev) <= 255 or len(dtype) > 255:
        raise ProtocolError("DeviceId/DeviceType too long for base64 query value")
    out = bytearray([VERSION_BYTES[q.protocol_version], COMMAND_CODES[q.command]])
    out += struct.pack("<H", q.locale)
    out += bytes([len(dev)]) + dev
    if q.policy_key is None:
        out += b"\x00"
    else:
        out += b"\x04" + struct.pack("<I", q.policy_key)
    out += bytes([len(dtype)]) + dtype
    params = dict(q.parameters)
    if q.user:
        params.setdefault("User", q.user)
    for name, value in params.items():
        if name not in PARAMETER_TAGS:
            raise ProtocolError(f"Parameter {name!r} cannot be expressed in the base64 query value")
        raw = value if isinstance(value, bytes) else value.encode("utf-8")
        if len(raw) > 255:
            raise ProtocolError(f"Parameter {name!r} is too long ({len(raw)} > 255)")
        out += bytes([PARAMETER_TAGS[name], len(raw)]) + raw
    # '+', '/' and '=' are percent-encoded: a server that form-decodes the query would
    # otherwise turn '+' into a space. The spec example contains none of them.
    return quote(base64.b64encode(bytes(out)).decode("ascii"), safe="")


def build_query(q: EASQuery) -> str:
    return build_base64(q) if q.encoding == "base64" else build_plain(q)


def parse_query(query: str) -> EASQuery:
    """Parse either query format (detected automatically)."""
    query = query.lstrip("?")
    if any(part.startswith("Cmd=") for part in query.split("&")):
        return _parse_plain(query)
    return _parse_base64(query)


def _parse_plain(query: str) -> EASQuery:
    pairs = parse_qsl(query, keep_blank_values=True)
    d: dict[str, str] = {}
    params: dict[str, str | bytes] = {}
    for k, v in pairs:
        if k in ("Cmd", "User", "DeviceId", "DeviceType"):
            d[k] = v
        else:
            params[k] = v
    if "Cmd" not in d:
        raise ProtocolError("Plain text query has no Cmd parameter")
    return EASQuery(
        command=d["Cmd"],
        user=d.get("User"),
        device_id=d.get("DeviceId", ""),
        device_type=d.get("DeviceType", ""),
        parameters=params,
        encoding="plain",
    )


def _parse_base64(query: str) -> EASQuery:
    raw_q = unquote(query)
    try:
        raw = base64.b64decode(raw_q + "=" * (-len(raw_q) % 4), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ProtocolError(f"Query is neither plain text nor valid base64: {exc}") from exc
    pos = 0

    def take(n: int) -> bytes:
        nonlocal pos
        if pos + n > len(raw):
            raise ProtocolError("Truncated base64 query value")
        b = raw[pos : pos + n]
        pos += n
        return b

    ver = take(1)[0]
    cmd = take(1)[0]
    locale = struct.unpack("<H", take(2))[0]
    dev = take(take(1)[0]).decode("ascii", "replace")
    pk_len = take(1)[0]
    if pk_len not in (0, 4):
        raise ProtocolError(f"Invalid policy key length {pk_len} (must be 0 or 4)")
    policy_key = struct.unpack("<I", take(4))[0] if pk_len == 4 else None
    dtype = take(take(1)[0]).decode("ascii", "replace")
    params: dict[str, str | bytes] = {}
    user = None
    while pos < len(raw):
        tag = take(1)[0]
        value = take(take(1)[0])
        name = PARAMETER_NAMES.get(tag, f"Tag{tag}")
        if name == "User":
            user = value.decode("utf-8", "replace")
        elif name == "Options":
            params[name] = value
        else:
            params[name] = value.decode("utf-8", "replace")
    return EASQuery(
        command=COMMAND_NAMES.get(cmd, f"Unknown({cmd})"),
        user=user,
        device_id=dev,
        device_type=dtype,
        protocol_version=VERSION_FROM_BYTE.get(ver, f"unknown({ver})"),
        policy_key=policy_key,
        locale=locale,
        parameters=params,
        encoding="base64",
    )
