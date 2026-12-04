"""Offline ActiveSync WBXML codec ([MS-ASWBXML]).

Typical use::

    from eas_inspector.wbxml import xml_to_wbxml, wbxml_to_xml
    blob = xml_to_wbxml('<FolderSync xmlns="FolderHierarchy"><SyncKey>0</SyncKey></FolderSync>')
    print(wbxml_to_xml(blob))
"""

from __future__ import annotations

import xml.etree.ElementTree as ET

from .codepages import INSPECTOR_NS, UNKNOWN_NS, lookup_tag, lookup_token, namespaces
from .decoder import OPAQUE_ATTR, DecodeResult, decode
from .encoder import encode, unsupported_tags
from .hexdump import annotated, hexdump
from .xmlio import STRING_ATTR, parse_xml, to_xml

__all__ = [
    "INSPECTOR_NS",
    "OPAQUE_ATTR",
    "STRING_ATTR",
    "UNKNOWN_NS",
    "DecodeResult",
    "annotated",
    "decode",
    "encode",
    "hexdump",
    "lookup_tag",
    "lookup_token",
    "namespaces",
    "parse_xml",
    "to_xml",
    "unsupported_tags",
    "wbxml_to_xml",
    "xml_to_wbxml",
]


def xml_to_wbxml(xml: str | bytes | ET.Element) -> bytes:
    root = xml if isinstance(xml, ET.Element) else parse_xml(xml)
    return encode(root)


def wbxml_to_xml(data: bytes, *, strict: bool = True, pretty: bool = True) -> str:
    return to_xml(decode(data, strict=strict).root, pretty=pretty)
