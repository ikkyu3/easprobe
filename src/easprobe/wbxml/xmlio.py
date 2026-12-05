"""Safe XML parsing and deterministic pretty printing for EAS documents."""

from __future__ import annotations

import base64
import re
import xml.etree.ElementTree as ET
from xml.sax.saxutils import quoteattr

import defusedxml.ElementTree as DET
from defusedxml import DefusedXmlException

from ..errors import XMLInputError
from .codepages import ANNOTATION_NS, PREFERRED_PREFIXES, normalize_namespace

MAX_XML_INPUT = 64 * 1024 * 1024

#: Marks element text that was base64-encoded by :func:`to_xml` because it contains
#: characters XML 1.0 cannot represent (e.g. U+000B from a mail body). The encoder
#: turns it back into an inline string.
STRING_ATTR = f"{{{ANNOTATION_NS}}}string"

_XML_ILLEGAL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")


def _escape(text: str) -> str:
    # CR must be a character reference, otherwise XML parsers normalise CRLF to LF
    # and a decode -> edit -> encode round trip would change mail bodies.
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\r", "&#13;")


def parse_xml(data: str | bytes) -> ET.Element:
    """Parse XML with DTDs, entity declarations and external references forbidden.

    Namespace URIs are normalised to the canonical EAS names ("AirSync:" ->
    "AirSync", "Gal" -> "GAL") so that spec examples can be used verbatim.
    """
    if len(data) > MAX_XML_INPUT:
        raise XMLInputError(f"XML input too large ({len(data)} bytes)")
    data = data.strip().encode("utf-8") if isinstance(data, str) else data.strip()
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    try:
        root = DET.fromstring(data, forbid_dtd=True, forbid_entities=True, forbid_external=True)
    except DefusedXmlException as exc:
        raise XMLInputError(
            f"Refusing unsafe XML construct: {exc.__class__.__name__}",
            hint="DTDs and entity declarations are disabled to prevent XXE/entity expansion.",
        ) from exc
    except ET.ParseError as exc:
        raise XMLInputError(f"XML is not well-formed: {exc}") from exc
    for elem in root.iter():
        if isinstance(elem.tag, str) and elem.tag.startswith("{"):
            ns, _, local = elem.tag[1:].partition("}")
            elem.tag = f"{{{normalize_namespace(ns)}}}{local}"
    assert isinstance(root, ET.Element)
    return root


def _split(clark: str) -> tuple[str, str]:
    if clark.startswith("{"):
        ns, _, local = clark[1:].partition("}")
        return ns, local
    return "", clark


def to_xml(root: ET.Element, *, pretty: bool = True, declaration: bool = True) -> str:
    """Serialise *root* using the root namespace as default namespace and
    [MS-ASCMD]-style prefixes for every other namespace."""
    used: list[str] = []
    for elem in root.iter():
        if not isinstance(elem.tag, str):
            continue
        ns, _ = _split(elem.tag)
        if ns and ns not in used:
            used.append(ns)
        attr_names = list(elem.attrib)
        if not len(elem) and elem.text and _XML_ILLEGAL.search(elem.text):
            attr_names.append(STRING_ATTR)
        for attr in attr_names:
            ans, _ = _split(attr)
            if ans and ans not in used:
                used.append(ans)
    root_ns, _ = _split(root.tag)
    prefixes: dict[str, str] = {}
    taken: set[str] = set()
    for ns in used:
        if ns == root_ns:
            prefixes[ns] = ""
            continue
        base = PREFERRED_PREFIXES.get(ns, "ns")
        p = base
        i = 1
        while p in taken:
            i += 1
            p = f"{base}{i}"
        taken.add(p)
        prefixes[ns] = p

    def qname(clark: str) -> str:
        ns, local = _split(clark)
        if not ns:
            return local
        p = prefixes[ns]
        return f"{p}:{local}" if p else local

    out: list[str] = []
    if declaration:
        out.append('<?xml version="1.0" encoding="utf-8"?>\n')

    def write(elem: ET.Element, depth: int, pretty: bool) -> None:
        if not isinstance(elem.tag, str):
            return
        indent = "  " * depth if pretty else ""
        attrs = ""
        text = elem.text or ""
        children = [c for c in elem if isinstance(c.tag, str)]
        attrib = dict(elem.attrib)
        if not children and _XML_ILLEGAL.search(text):
            attrib[STRING_ATTR] = "base64"
            text = base64.b64encode(text.encode("utf-8", "surrogatepass")).decode("ascii")
        if depth == 0:
            for ns in used:
                p = prefixes[ns]
                attrs += f" xmlns={quoteattr(ns)}" if not p else f" xmlns:{p}={quoteattr(ns)}"
        for k, v in attrib.items():
            attrs += f" {qname(k)}={quoteattr(v, {chr(13): '&#13;'})}"
        name = qname(elem.tag)
        if not children:
            if text:
                out.append(f"{indent}<{name}{attrs}>{_escape(text)}</{name}>")
            else:
                out.append(f"{indent}<{name}{attrs}/>")
            return
        mixed = bool(text.strip()) or any(c.tail and c.tail.strip() for c in children)
        nl = "\n" if pretty and not mixed else ""
        out.append(f"{indent}<{name}{attrs}>")
        if mixed:
            # Mixed content: indentation would become part of the text, so write verbatim.
            out.append(_escape(text))
        for child in children:
            out.append(nl)
            write(child, depth + 1, pretty and not mixed)
            if mixed and child.tail:
                out.append(_escape(child.tail))
        out.append(f"{nl}{indent if nl else ''}</{name}>")

    write(root, 0, pretty)
    out.append("\n" if pretty else "")
    return "".join(out)
