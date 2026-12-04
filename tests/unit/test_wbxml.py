"""WBXML codec tests ([MS-ASWBXML])."""

from __future__ import annotations

import base64
import xml.etree.ElementTree as ET

import pytest

from eas_inspector.errors import WBXMLDecodeError, WBXMLEncodeError, XMLInputError
from eas_inspector.wbxml import (
    annotated,
    decode,
    encode,
    hexdump,
    parse_xml,
    to_xml,
    unsupported_tags,
    wbxml_to_xml,
    xml_to_wbxml,
)
from eas_inspector.wbxml._codepage_data import CODE_PAGE_DATA
from eas_inspector.wbxml.codepages import PAGES_BY_NUMBER, lookup_tag, lookup_token, normalize_namespace
from eas_inspector.wbxml.decoder import OPAQUE_ATTR

# [MS-ASWBXML] section 3 "Protocol Examples": WBXML encoding of a Sync response.
SPEC_EXAMPLE = bytes.fromhex(
    "03 01 6A 00 45 5C 4F 50 03 43 6F 6E 74 61 63 74 73 00 01 4B 03 32 00 01 52 03 32 00 01 4E 03 31 00 01"
    " 56 47 4D 03 32 3A 31 00 01 5D 00 11 4A 46 03 31 00 01 4C 03 30 00 01 4D 03 31 00 01 01 00 01 5E 03 46"
    " 75 6E 6B 2C 20 44 6F 6E 00 01 5F 03 44 6F 6E 00 01 69 03 46 75 6E 6B 00 01 00 11 56 03 31 00 01 01 01"
    " 01 01 01 01"
)


def test_spec_example_decodes_to_expected_structure() -> None:
    res = decode(SPEC_EXAMPLE)
    root = res.root
    assert res.version == 0x03 and res.public_id == 1 and res.charset == 0x6A
    assert root.tag == "{AirSync}Sync"
    col = root.find("{AirSync}Collections/{AirSync}Collection")
    assert col is not None
    assert col.findtext("{AirSync}Class") == "Contacts"
    assert col.findtext("{AirSync}SyncKey") == "2"
    assert col.findtext("{AirSync}CollectionId") == "2"
    assert col.findtext("{AirSync}Status") == "1"
    add = col.find("{AirSync}Commands/{AirSync}Add")
    assert add is not None
    assert add.findtext("{AirSync}ServerId") == "2:1"
    data = add.find("{AirSync}ApplicationData")
    assert data is not None
    assert data.findtext("{Contacts}FileAs") == "Funk, Don"
    assert data.findtext("{Contacts}FirstName") == "Don"
    assert data.findtext("{Contacts}LastName") == "Funk"
    assert data.findtext("{AirSyncBase}NativeBodyType") == "1"
    pref = data.find("{AirSyncBase}Body")
    assert pref is not None and pref.findtext("{AirSyncBase}Type") == "1"


def test_spec_example_round_trip_is_byte_identical() -> None:
    assert encode(decode(SPEC_EXAMPLE).root) == SPEC_EXAMPLE
    # Through XML text as well.
    xml = wbxml_to_xml(SPEC_EXAMPLE)
    assert xml_to_wbxml(xml) == SPEC_EXAMPLE


def test_encode_minimal_document() -> None:
    root = ET.Element("{FolderHierarchy}FolderSync")
    ET.SubElement(root, "{FolderHierarchy}SyncKey").text = "0"
    # FolderHierarchy = page 7; FolderSync = 0x16, SyncKey = 0x12
    assert encode(root) == bytes.fromhex("03016A00 00 07 56 52 03 3000 01 01")


def test_empty_element_has_no_content_bit() -> None:
    root = ET.Element("{AirSync}Sync")
    ET.SubElement(root, "{AirSync}GetChanges")
    data = encode(root)
    assert data == bytes.fromhex("03016A00 45 13 01")


def test_parse_xml_with_prefixes_and_aliases() -> None:
    xml = (
        '<Sync xmlns="AirSync:" xmlns:gal="Gal"><Collections><Collection><SyncKey>0</SyncKey>'
        "<CollectionId>1</CollectionId></Collection></Collections><gal:DisplayName>x</gal:DisplayName></Sync>"
    )
    root = parse_xml(xml)
    assert root.tag == "{AirSync}Sync"
    assert root.find("{GAL}DisplayName") is not None
    assert decode(encode(root)).root.find("{GAL}DisplayName") is not None


def test_namespace_normalisation() -> None:
    assert normalize_namespace("AirSync:") == "AirSync"
    assert normalize_namespace("gal") == "GAL"
    assert normalize_namespace("AirSyncBase") == "AirSyncBase"


def test_codepage_tables_are_consistent() -> None:
    assert CODE_PAGE_DATA[3] == ("AirNotify", {})  # AirNotify is not used ([MS-ASWBXML] 2.1.2.1)
    assert sorted(CODE_PAGE_DATA) == list(range(26))
    for page, (ns, tags) in CODE_PAGE_DATA.items():
        assert 0 <= page <= 255
        names = set()
        for tok, (name, _versions) in tags.items():
            assert 0x05 <= tok <= 0x3F, (ns, name, hex(tok))
            names.add(name)
            tag = lookup_tag(ns, name)
            assert tag is not None and tag.page == page and tag.token == tok
            assert lookup_token(page, tok) == tag
        assert len(names) == len(tags), f"duplicate tag names in {ns}"
        assert PAGES_BY_NUMBER[page].namespace == ns


@pytest.mark.parametrize(
    ("ns", "name", "page", "token"),
    [
        ("AirSync", "Sync", 0, 0x05),
        ("Email", "Subject", 2, 0x14),
        ("FolderHierarchy", "FolderSync", 7, 0x16),
        ("Provision", "Provision", 14, 0x05),
        ("Provision", "PolicyKey", 14, 0x09),
        ("Settings", "DeviceInformation", 18, 0x16),
        ("ComposeMail", "SendMail", 21, 0x05),
        ("ComposeMail", "Mime", 21, 0x10),
        ("ItemOperations", "Fetch", 20, 0x06),
        ("GetItemEstimate", "Estimate", 6, 0x0C),
    ],
)
def test_known_tokens(ns: str, name: str, page: int, token: int) -> None:
    tag = lookup_tag(ns, name)
    assert tag is not None
    assert (tag.page, tag.token) == (page, token)


def test_mime_is_encoded_as_opaque_and_round_trips() -> None:
    root = ET.Element("{ComposeMail}SendMail")
    ET.SubElement(root, "{ComposeMail}ClientId").text = "abc"
    mime = "Subject: t\r\n\r\nhello"
    ET.SubElement(root, "{ComposeMail}Mime").text = mime
    data = encode(root)
    assert bytes([0xC3, len(mime)]) + mime.encode() in data
    back = decode(data).root
    m = back.find("{ComposeMail}Mime")
    assert m is not None and m.text == mime


def test_explicit_opaque_base64_attribute() -> None:
    root = ET.Element("{AirSyncBase}Body")
    d = ET.SubElement(root, "{AirSyncBase}Data")
    d.text = base64.b64encode(b"\x00\x01\xff").decode()
    d.set(OPAQUE_ATTR, "base64")
    data = encode(root)
    assert bytes([0xC3, 3, 0, 1, 0xFF]) in data
    back = decode(data).root.find("{AirSyncBase}Data")
    assert back is not None
    assert back.get(OPAQUE_ATTR) == "base64"
    assert base64.b64decode(back.text or "") == b"\x00\x01\xff"
    assert encode(decode(data).root) == data


def test_whitespace_between_elements_is_ignored() -> None:
    a = parse_xml("<FolderSync xmlns='FolderHierarchy'>\n  <SyncKey>0</SyncKey>\n</FolderSync>")
    b = parse_xml("<FolderSync xmlns='FolderHierarchy'><SyncKey>0</SyncKey></FolderSync>")
    assert encode(a) == encode(b)


def test_unicode_text_round_trip() -> None:
    root = ET.Element("{Email}Subject")
    root.text = "日本語の件名 ✓"
    assert decode(encode(root)).root.text == root.text


@pytest.mark.parametrize(
    ("data", "fragment"),
    [
        (b"", "Empty"),
        (bytes.fromhex("03016A"), "end of WBXML"),
        (bytes.fromhex("03016A00 45"), "not closed"),
        (bytes.fromhex("03016A00 45 03 4142"), "terminat"),
        (bytes.fromhex("03016A00 00 FE 45 01"), "code page"),
        (bytes.fromhex("03016A00 3F 01"), "token"),
        (bytes.fromhex("03016A00 C5 01"), "attribute"),
        (bytes.fromhex("03016A00 45 01 45 01"), "after"),
        (bytes.fromhex("03016A00 45 C3 05 41 01"), "exceeds remaining"),
        (bytes.fromhex("03016A00 45 03 FF FE 00 01"), "UTF-8"),
    ],
)
def test_decode_errors(data: bytes, fragment: str) -> None:
    with pytest.raises(WBXMLDecodeError) as ei:
        decode(data)
    assert fragment.lower() in str(ei.value).lower()


def test_string_table_is_tolerated_with_warning() -> None:
    # [MS-ASWBXML] 2.1.3: string tables are not used by EAS; decoder accepts but warns.
    res = decode(bytes.fromhex("03016A01 41 45 01"))
    assert res.root.tag == "{AirSync}Sync"
    assert any("string table" in w for w in res.warnings)


def test_decode_depth_limit() -> None:
    depth = 10
    body = bytes([0x45]) * depth + bytes([0x01]) * depth
    with pytest.raises(WBXMLDecodeError, match="depth"):
        decode(bytes.fromhex("03016A00") + body, max_depth=5)
    assert decode(bytes.fromhex("03016A00") + body, max_depth=depth).root is not None


def test_decode_input_limit() -> None:
    with pytest.raises(WBXMLDecodeError, match="too large"):
        decode(SPEC_EXAMPLE, max_input=10)


def test_lenient_mode_keeps_unknown_tokens() -> None:
    data = bytes.fromhex("03016A00 45 7F 03 7800 01 01")  # 0x3F|0x40 = unknown token on page 0
    with pytest.raises(WBXMLDecodeError):
        decode(data)
    res = decode(data, strict=False)
    assert res.warnings
    child = res.root[0]
    assert child.tag.startswith("{urn:eas-inspector:unknown}cp0_0x3F")
    assert child.text == "x"


def test_trace_and_dumps() -> None:
    res = decode(SPEC_EXAMPLE, trace=True)
    text = annotated(res.trace)
    assert "WBXML 1.3" in text
    assert "Sync" in text
    dump = hexdump(SPEC_EXAMPLE)
    assert dump.startswith("00000000")
    assert "03 01 6a 00" in dump.lower()


@pytest.mark.parametrize(
    "xml",
    [
        "<FolderSync xmlns='FolderHierarchy' a='1'/>",
        "<FolderSync xmlns='NoSuchNamespace'/>",
        "<NoSuchTag xmlns='FolderHierarchy'/>",
        "<FolderSync/>",
    ],
)
def test_encode_errors(xml: str) -> None:
    with pytest.raises(WBXMLEncodeError):
        encode(parse_xml(xml))


def test_encode_rejects_nul() -> None:
    root = ET.Element("{Email}Subject")
    root.text = "a\x00b"
    with pytest.raises(WBXMLEncodeError):
        encode(root)


def test_default_namespace_for_unqualified_xml() -> None:
    root = ET.fromstring("<FolderSync><SyncKey>0</SyncKey></FolderSync>")
    assert encode(root, default_namespace="FolderHierarchy") == bytes.fromhex("03016A00 00 07 56 52 03 3000 01 01")


@pytest.mark.parametrize(
    "xml",
    [
        '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e "boom">]><FolderSync xmlns="FolderHierarchy">&e;</FolderSync>',
        '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>'
        '<FolderSync xmlns="FolderHierarchy">&e;</FolderSync>',
        '<?xml version="1.0"?><!DOCTYPE x SYSTEM "http://127.0.0.1:1/x.dtd"><FolderSync xmlns="FolderHierarchy"/>',
    ],
)
def test_xml_input_rejects_dtd_and_entities(xml: str) -> None:
    with pytest.raises(XMLInputError):
        parse_xml(xml)


def test_to_xml_is_deterministic_and_reparseable() -> None:
    root = decode(SPEC_EXAMPLE).root
    a = to_xml(root)
    b = to_xml(decode(SPEC_EXAMPLE).root)
    assert a == b
    assert 'xmlns="AirSync"' in a
    assert "xmlns:contacts=" in a
    assert encode(parse_xml(a)) == SPEC_EXAMPLE


def test_crlf_survives_xml_round_trip() -> None:
    # Mail bodies and MIME use CRLF; an XML parser would normalise a literal CR away.
    root = ET.Element("{AirSyncBase}Body")
    ET.SubElement(root, "{AirSyncBase}Data").text = "line 1\r\nline 2\r\n"
    data = encode(root)
    assert encode(parse_xml(to_xml(decode(data).root))) == data


def test_text_with_xml_illegal_characters_round_trips() -> None:
    root = ET.Element("{Email}Subject")
    root.text = "tab\tvertical\x0bform\x0c"
    data = encode(root)
    xml = to_xml(decode(data).root)
    assert 'wbxml:string="base64"' in xml
    assert encode(parse_xml(xml)) == data


def test_mixed_content_is_written_verbatim() -> None:
    root = parse_xml('<Sync xmlns="AirSync">\n …\n  <Status>1</Status>\n …\n</Sync>')
    data = encode(root)
    assert encode(parse_xml(to_xml(decode(data).root))) == data


def test_tag_names_are_case_sensitive() -> None:
    with pytest.raises(WBXMLEncodeError) as ei:
        encode(parse_xml("<FolderSync xmlns='FolderHierarchy'><synckey>0</synckey></FolderSync>"))
    assert ei.value.hint is not None and "SyncKey" in ei.value.hint


def test_spec_spelling_aliases() -> None:
    # [MS-ASPROV] spells Provision 0x21 "AllowWifi" as well as "AllowWiFi".
    assert lookup_tag("Provision", "AllowWifi") == lookup_tag("Provision", "AllowWiFi")
    assert lookup_tag("Email", "AttOid") is not None


def test_unsupported_tags_for_protocol_version() -> None:
    root = parse_xml(
        "<Sync xmlns='AirSync'><Collections><Collection><SyncKey>1</SyncKey><CollectionId>1</CollectionId>"
        "<Options><Truncation>1</Truncation></Options></Collection></Collections></Sync>"
    )
    issues = unsupported_tags(root, "16.1")
    assert issues == ["AirSync:Truncation (listed for 2.5)"]
    assert unsupported_tags(root, "2.5") == []
