"""Builders and parsers for individual ActiveSync commands ([MS-ASCMD])."""

from __future__ import annotations

import xml.etree.ElementTree as ET


def E(ns: str, name: str, text: str | None = None, *children: ET.Element) -> ET.Element:
    """Create an element ``{ns}name`` with optional text and children."""
    elem = ET.Element(f"{{{ns}}}{name}")
    if text is not None:
        elem.text = text
    for c in children:
        elem.append(c)
    return elem


def child_text(elem: ET.Element | None, ns: str, name: str) -> str | None:
    if elem is None:
        return None
    c = elem.find(f"{{{ns}}}{name}")
    return c.text if c is not None and c.text is not None else (None if c is None else "")


def local(elem: ET.Element) -> str:
    return elem.tag.rpartition("}")[2]
