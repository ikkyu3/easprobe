"""WBXML -> XML element tree decoder for Exchange ActiveSync.

Implements the subset of WBXML 1.3 used by [MS-ASWBXML] section 2.1.3:
tag tokens, code page switching, inline strings and opaque data. String
tables are tolerated when reading; attributes, processing instructions,
literal tags and extension tokens are not used by ActiveSync and are
rejected.
"""

from __future__ import annotations

import base64
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from ..errors import WBXMLDecodeError
from . import constants as C
from .codepages import INSPECTOR_NS, PAGES_BY_NUMBER, UNKNOWN_NS, lookup_token

OPAQUE_ATTR = f"{{{INSPECTOR_NS}}}opaque"

#: Elements whose opaque content is normally text (MIME) and may be shown as text.
TEXTUAL_OPAQUE_ELEMENTS = frozenset({("ComposeMail", "Mime")})

DEFAULT_MAX_DEPTH = 128
DEFAULT_MAX_INPUT = 64 * 1024 * 1024


@dataclass
class TraceEntry:
    """One decoded token, for annotated hex output."""

    offset: int
    raw: bytes
    description: str
    depth: int = 0


@dataclass
class DecodeResult:
    root: ET.Element
    version: int
    public_id: int
    charset: int
    trace: list[TraceEntry] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def eof(self) -> bool:
        return self.pos >= len(self.data)

    def byte(self) -> int:
        if self.pos >= len(self.data):
            raise WBXMLDecodeError("Unexpected end of WBXML data", offset=self.pos)
        b = self.data[self.pos]
        self.pos += 1
        return b

    def mb_u_int32(self) -> int:
        """Read a WBXML multi-byte unsigned integer (max 5 bytes / 32 bits)."""
        start = self.pos
        value = 0
        for _ in range(5):
            b = self.byte()
            value = (value << 7) | (b & 0x7F)
            if not b & 0x80:
                if value > 0xFFFFFFFF:
                    break
                return value
        raise WBXMLDecodeError("Invalid mb_u_int32 value", offset=start)

    def cstring(self) -> bytes:
        end = self.data.find(b"\x00", self.pos)
        if end < 0:
            raise WBXMLDecodeError("Unterminated inline string (missing NUL)", offset=self.pos)
        s = self.data[self.pos : end]
        self.pos = end + 1
        return s

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise WBXMLDecodeError(
                f"Declared length {n} exceeds remaining data ({len(self.data) - self.pos} bytes)",
                offset=self.pos,
            )
        s = self.data[self.pos : self.pos + n]
        self.pos += n
        return s


def _decode_text(raw: bytes, offset: int) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise WBXMLDecodeError(f"Inline string is not valid UTF-8: {exc.reason}", offset=offset) from exc


def _append_text(stack: list[ET.Element], text: str) -> None:
    current = stack[-1]
    if len(current):
        last = current[-1]
        last.tail = (last.tail or "") + text
    else:
        current.text = (current.text or "") + text


def decode(
    data: bytes,
    *,
    strict: bool = True,
    opaque_as_text: bool = True,
    trace: bool = False,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_input: int = DEFAULT_MAX_INPUT,
) -> DecodeResult:
    """Decode an ActiveSync WBXML document.

    :param strict: raise on unknown tokens/code pages instead of emitting
        placeholder elements in the ``urn:eas-inspector:unknown`` namespace.
    :param opaque_as_text: render opaque data of textual elements (MIME) as
        UTF-8 text when it is valid UTF-8; other opaque data is always base64.
    :param trace: collect a per-token trace for annotated hex dumps.
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("WBXML input must be bytes")
    data = bytes(data)
    if len(data) == 0:
        raise WBXMLDecodeError("Empty input: no WBXML data", offset=0)
    if len(data) > max_input:
        raise WBXMLDecodeError(f"Input too large ({len(data)} bytes > limit {max_input})")

    r = _Reader(data)
    entries: list[TraceEntry] = []
    warnings: list[str] = []

    def note(start: int, desc: str, depth: int = 0) -> None:
        if trace:
            entries.append(TraceEntry(start, data[start : r.pos], desc, depth))

    # --- header -------------------------------------------------------
    start = r.pos
    version = r.byte()
    if version not in (0x01, 0x02, 0x03):
        raise WBXMLDecodeError(
            f"Unsupported WBXML version byte 0x{version:02X}; ActiveSync uses 0x03 (WBXML 1.3)",
            offset=start,
            hint="The data may not be WBXML (e.g. HTML error page, gzip, or multipart content).",
        )
    note(start, f"Version: WBXML {(version >> 4) + 1}.{version & 0x0F}")
    if version != C.WBXML_VERSION_1_3:
        warnings.append(f"WBXML version byte is 0x{version:02X}, ActiveSync clients send 0x03")

    start = r.pos
    public_id = r.mb_u_int32()
    if public_id == 0:
        # Public identifier given as a string table index.
        r.mb_u_int32()
        note(start, "Public identifier: string table reference")
    else:
        note(start, f"Public identifier: 0x{public_id:02X}" + (" (unknown)" if public_id == 1 else ""))

    start = r.pos
    charset = r.mb_u_int32()
    note(start, f"Charset: MIBenum {charset}" + (" (UTF-8)" if charset == C.CHARSET_UTF8 else ""))
    if charset != C.CHARSET_UTF8:
        msg = f"Charset MIBenum {charset} is not UTF-8 (106); ActiveSync requires UTF-8"
        if strict:
            raise WBXMLDecodeError(msg, offset=start)
        warnings.append(msg)

    start = r.pos
    strtbl_len = r.mb_u_int32()
    string_table = r.take(strtbl_len)
    note(start, f"String table length: {strtbl_len}")
    if strtbl_len:
        warnings.append("Document has a string table; [MS-ASWBXML] says string tables are not used")

    # --- body ----------------------------------------------------------
    page = 0
    stack: list[ET.Element] = []
    root: ET.Element | None = None

    while not r.eof():
        start = r.pos
        tok = r.byte()
        depth = len(stack)

        if tok == C.SWITCH_PAGE:
            new_page = r.byte()
            if new_page not in PAGES_BY_NUMBER:
                if strict:
                    raise WBXMLDecodeError(f"Unknown code page {new_page}", offset=start)
                warnings.append(f"Unknown code page {new_page} at offset {start}")
            page = new_page
            ns = PAGES_BY_NUMBER[page].namespace if page in PAGES_BY_NUMBER else "?"
            note(start, f"SWITCH_PAGE -> code page {page} ({ns})", depth)
            continue

        if tok == C.END:
            if not stack:
                raise WBXMLDecodeError("END token without an open element", offset=start)
            closed = stack.pop()
            note(start, f"END </{_display_name(closed)}>", len(stack))
            if not stack:
                # Root closed: anything after it is trailing garbage.
                if not r.eof():
                    msg = f"{len(data) - r.pos} trailing byte(s) after the root element"
                    if strict:
                        raise WBXMLDecodeError(msg, offset=r.pos)
                    warnings.append(msg)
                break
            continue

        if tok == C.STR_I:
            if not stack:
                raise WBXMLDecodeError("Inline string outside of any element", offset=start)
            raw = r.cstring()
            text = _decode_text(raw, start + 1)
            _append_text(stack, text)
            note(start, f"STR_I {text!r}" if len(text) <= 60 else f"STR_I ({len(raw)} bytes)", depth)
            continue

        if tok == C.STR_T:
            if not stack:
                raise WBXMLDecodeError("String table reference outside of any element", offset=start)
            idx = r.mb_u_int32()
            if idx >= len(string_table):
                raise WBXMLDecodeError(f"String table index {idx} out of range", offset=start)
            end = string_table.find(b"\x00", idx)
            raw = string_table[idx : end if end >= 0 else len(string_table)]
            text = _decode_text(raw, start)
            _append_text(stack, text)
            note(start, f"STR_T [{idx}] {text!r}", depth)
            continue

        if tok == C.ENTITY:
            if not stack:
                raise WBXMLDecodeError("Entity outside of any element", offset=start)
            cp = r.mb_u_int32()
            try:
                ch = chr(cp)
            except (ValueError, OverflowError) as exc:
                raise WBXMLDecodeError(f"Invalid character entity {cp}", offset=start) from exc
            _append_text(stack, ch)
            warnings.append("ENTITY token used; [MS-ASWBXML] says entities are not used")
            note(start, f"ENTITY U+{cp:04X}", depth)
            continue

        if tok == C.OPAQUE:
            if not stack:
                raise WBXMLDecodeError("Opaque data outside of any element", offset=start)
            length = r.mb_u_int32()
            blob = r.take(length)
            elem = stack[-1]
            if len(elem) or elem.text:
                raise WBXMLDecodeError("Opaque data mixed with other content is not supported", offset=start)
            ns, local = _split(elem.tag)
            as_text = None
            if opaque_as_text and (ns, local) in TEXTUAL_OPAQUE_ELEMENTS:
                try:
                    as_text = blob.decode("utf-8")
                except UnicodeDecodeError:
                    as_text = None
            if as_text is not None and "\x00" not in as_text:
                elem.text = as_text
                elem.set(OPAQUE_ATTR, "text")
            else:
                elem.text = base64.b64encode(blob).decode("ascii")
                elem.set(OPAQUE_ATTR, "base64")
            note(start, f"OPAQUE ({length} bytes)", depth)
            continue

        if tok in (C.PI, C.LITERAL, C.LITERAL_A, C.LITERAL_C, C.LITERAL_AC) or tok in (
            C.EXT_I_0,
            C.EXT_I_1,
            C.EXT_I_2,
            C.EXT_T_0,
            C.EXT_T_1,
            C.EXT_T_2,
            C.EXT_0,
            C.EXT_1,
            C.EXT_2,
        ):
            name = C.GLOBAL_TOKEN_NAMES.get(tok, hex(tok))
            raise WBXMLDecodeError(
                f"Global token {name} (0x{tok:02X}) is not used by ActiveSync WBXML and is not supported",
                offset=start,
            )

        # --- tag token ------------------------------------------------
        if tok & C.TAG_HAS_ATTRIBUTES:
            raise WBXMLDecodeError(
                f"Tag 0x{tok:02X} declares attributes; [MS-ASWBXML] does not use attribute encoding",
                offset=start,
            )
        has_content = bool(tok & C.TAG_HAS_CONTENT)
        ident = tok & C.TAG_ID_MASK
        tag = lookup_token(page, ident)
        if tag is None:
            ns_name = PAGES_BY_NUMBER[page].namespace if page in PAGES_BY_NUMBER else f"cp{page}"
            msg = f"Unknown tag token 0x{ident:02X} in code page {page} ({ns_name})"
            if strict:
                raise WBXMLDecodeError(msg, offset=start)
            warnings.append(msg)
            clark = f"{{{UNKNOWN_NS}}}cp{page}_0x{ident:02X}"
        else:
            clark = tag.clark

        if stack:
            if len(stack) >= max_depth:
                raise WBXMLDecodeError(f"Nesting depth exceeds limit {max_depth}", offset=start)
            elem = ET.SubElement(stack[-1], clark)
        else:
            if root is not None:
                raise WBXMLDecodeError("More than one root element", offset=start)
            elem = ET.Element(clark)
            root = elem
        note(start, f"<{_display_name(elem)}{'' if has_content else ' /'}>", depth)
        if has_content:
            stack.append(elem)

    if root is None:
        raise WBXMLDecodeError("No root element found", offset=r.pos)
    if stack:
        raise WBXMLDecodeError(
            f"Truncated WBXML: {len(stack)} element(s) not closed (<{_display_name(stack[-1])}>)",
            offset=r.pos,
        )
    return DecodeResult(
        root=root, version=version, public_id=public_id, charset=charset, trace=entries, warnings=warnings
    )


def _split(clark: str) -> tuple[str, str]:
    if clark.startswith("{"):
        ns, _, local = clark[1:].partition("}")
        return ns, local
    return "", clark


def _display_name(elem: ET.Element) -> str:
    ns, local = _split(elem.tag)
    return f"{ns}:{local}" if ns else local
