"""Safe XML parsing and deterministic pretty printing for EAS documents."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape, quoteattr

import defusedxml.ElementTree as DET
from defusedxml import DefusedXmlException

from ..errors import XMLInputError
from .codepages import PREFERRED_PREFIXES, normalize_namespace

MAX_XML_INPUT = 64 * 1024 * 1024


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
        for attr in elem.attrib:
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

    def write(elem: ET.Element, depth: int) -> None:
        if not isinstance(elem.tag, str):
            return
        indent = "  " * depth if pretty else ""
        attrs = ""
        if depth == 0:
            for ns in used:
                p = prefixes[ns]
                attrs += f" xmlns={quoteattr(ns)}" if not p else f" xmlns:{p}={quoteattr(ns)}"
        for k, v in elem.attrib.items():
            attrs += f" {qname(k)}={quoteattr(v)}"
        children = [c for c in elem if isinstance(c.tag, str)]
        text = elem.text or ""
        name = qname(elem.tag)
        if not children:
            if text:
                out.append(f"{indent}<{name}{attrs}>{escape(text)}</{name}>")
            else:
                out.append(f"{indent}<{name}{attrs}/>")
        else:
            out.append(f"{indent}<{name}{attrs}>")
            if text.strip():
                out.append(("\n" if pretty else "") + ("  " * (depth + 1) if pretty else "") + escape(text))
            for child in children:
                if pretty:
                    out.append("\n")
                write(child, depth + 1)
                if child.tail and child.tail.strip():
                    out.append(escape(child.tail))
            out.append(("\n" + indent if pretty else "") + f"</{name}>")

    write(root, 0)
    out.append("\n" if pretty else "")
    return "".join(out)
