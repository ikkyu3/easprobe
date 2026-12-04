"""XML element tree -> ActiveSync WBXML encoder ([MS-ASWBXML])."""

from __future__ import annotations

import base64
import binascii
import xml.etree.ElementTree as ET

from ..errors import WBXMLEncodeError
from . import constants as C
from .codepages import INSPECTOR_NS, UNKNOWN_NS, lookup_tag, page_for_namespace
from .decoder import OPAQUE_ATTR
from .xmlio import STRING_ATTR

#: Elements that MUST be sent as opaque data. [MS-ASCMD] 2.2.3.109:
#: "The Mime element content is transferred as an opaque BLOB within the WBXML tags".
DEFAULT_OPAQUE_ELEMENTS = frozenset({("ComposeMail", "Mime")})

HEADER = bytes([C.WBXML_VERSION_1_3, C.PUBLIC_ID_UNKNOWN, C.CHARSET_UTF8, 0x00])


def _mb_u_int32(value: int) -> bytes:
    if value < 0 or value > 0xFFFFFFFF:
        raise WBXMLEncodeError(f"Value {value} out of mb_u_int32 range")
    out = [value & 0x7F]
    value >>= 7
    while value:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    return bytes(reversed(out))


def _split(clark: str) -> tuple[str, str]:
    if clark.startswith("{"):
        ns, _, local = clark[1:].partition("}")
        return ns, local
    return "", clark


class _Encoder:
    def __init__(self, default_namespace: str | None) -> None:
        self.out = bytearray(HEADER)
        self.page = 0
        self.default_namespace = default_namespace

    def _switch(self, page: int) -> None:
        if page != self.page:
            self.out += bytes([C.SWITCH_PAGE, page])
            self.page = page

    def _string(self, text: str, where: str) -> None:
        if "\x00" in text:
            raise WBXMLEncodeError(f"Text of <{where}> contains a NUL character, which inline strings cannot carry")
        self.out.append(C.STR_I)
        self.out += text.encode("utf-8")
        self.out.append(0x00)

    def element(self, elem: ET.Element, path: str) -> None:
        if not isinstance(elem.tag, str):
            # Comments / processing instructions from the parser are dropped.
            return
        ns, local = _split(elem.tag)
        if not ns:
            if self.default_namespace is None:
                raise WBXMLEncodeError(
                    f"Element <{local}> at {path} has no namespace",
                    hint='Declare the EAS namespace, e.g. <FolderSync xmlns="FolderHierarchy">.',
                )
            ns = self.default_namespace
        if ns == UNKNOWN_NS:
            raise WBXMLEncodeError(
                f"Element <{local}> at {path} is a placeholder for an unknown token and cannot be encoded"
            )
        if page_for_namespace(ns) is None:
            raise WBXMLEncodeError(
                f"Namespace {ns!r} of <{local}> at {path} is not an ActiveSync code page",
                hint="Valid namespaces: AirSync, FolderHierarchy, Provision, Settings, ... (see 'eas-inspector codepages').",
            )
        page = page_for_namespace(ns)
        assert page is not None
        tag = lookup_tag(ns, local)
        if tag is None:
            hint = "Check the spelling against [MS-ASWBXML] or run 'eas-inspector codepages --namespace NS'."
            near = page.by_lower_name.get(local.lower())
            if near is not None:
                hint = f"Tag names are case-sensitive: did you mean <{near.name}>?"
            raise WBXMLEncodeError(f"Unknown tag <{local}> in namespace {page.namespace} at {path or '/'}", hint=hint)
        here = f"{path}/{tag.namespace}:{tag.name}"

        for attr in elem.attrib:
            if attr not in (OPAQUE_ATTR, STRING_ATTR):
                a_ns, a_local = _split(attr)
                if a_ns == INSPECTOR_NS:
                    raise WBXMLEncodeError(f"Unknown inspector attribute {a_local!r} on {here}")
                raise WBXMLEncodeError(f"Attribute {attr!r} on {here}: ActiveSync WBXML does not encode XML attributes")

        opaque_mode = elem.get(OPAQUE_ATTR)
        if opaque_mode is None and (tag.namespace, tag.name) in DEFAULT_OPAQUE_ELEMENTS:
            opaque_mode = "text"
        children = [c for c in elem if isinstance(c.tag, str)]
        text = elem.text or ""
        string_mode = elem.get(STRING_ATTR)
        if string_mode is not None:
            if string_mode != "base64" or children or opaque_mode not in (None, "none"):
                raise WBXMLEncodeError(f"{here}: {STRING_ATTR} must be 'base64' on a text-only, non-opaque element")
            try:
                text = base64.b64decode("".join(text.split()), validate=True).decode("utf-8")
            except (binascii.Error, ValueError) as exc:
                raise WBXMLEncodeError(f"{here}: invalid base64 string content ({exc})") from exc

        if opaque_mode not in (None, "none"):
            if children:
                raise WBXMLEncodeError(f"{here} is marked opaque but has child elements")
            if opaque_mode == "base64":
                try:
                    blob = base64.b64decode("".join(text.split()), validate=True)
                except (binascii.Error, ValueError) as exc:
                    raise WBXMLEncodeError(f"{here}: invalid base64 opaque content ({exc})") from exc
            elif opaque_mode == "text":
                blob = text.encode("utf-8")
            else:
                raise WBXMLEncodeError(f"{here}: unknown opaque mode {opaque_mode!r} (use base64, text or none)")
            self._switch(tag.page)
            if blob:
                self.out.append(tag.token | C.TAG_HAS_CONTENT)
                self.out.append(C.OPAQUE)
                self.out += _mb_u_int32(len(blob))
                self.out += blob
                self.out.append(C.END)
            else:
                self.out.append(tag.token)
            return

        # Whitespace between child elements is formatting, not content.
        if children:
            lead = text if text.strip() else ""
            tails = [(c, c.tail if c.tail and c.tail.strip() else "") for c in children]
        else:
            lead = text
            tails = []
        has_content = bool(lead) or bool(children)

        self._switch(tag.page)
        self.out.append(tag.token | (C.TAG_HAS_CONTENT if has_content else 0))
        if not has_content:
            return
        if lead:
            self._string(lead, here)
        for child, tail in tails:
            self.element(child, here)
            if tail:
                self._string(tail, here)
        self.out.append(C.END)


def encode(root: ET.Element, *, default_namespace: str | None = None) -> bytes:
    """Encode an element tree into ActiveSync WBXML.

    Element tags must be namespaced (Clark notation ``{AirSync}Sync``), unless
    ``default_namespace`` is given for un-namespaced elements.
    """
    if isinstance(root, ET.ElementTree):
        root = root.getroot()
    enc = _Encoder(default_namespace)
    enc.element(root, "")
    return bytes(enc.out)


def unsupported_tags(root: ET.Element, version: str) -> list[str]:
    """Paths of elements whose token [MS-ASWBXML] does not list for *version*."""
    out: list[str] = []
    for elem in root.iter():
        if not isinstance(elem.tag, str):
            continue
        ns, local = _split(elem.tag)
        tag = lookup_tag(ns, local) if ns else None
        if tag is not None and not tag.supported_in(version):
            out.append(f"{tag.namespace}:{tag.name} (listed for {tag.versions})")
    return sorted(set(out))
