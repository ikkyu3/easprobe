"""WBXML 1.3 global tokens (WAP-192-WBXML) used by [MS-ASWBXML]."""

from __future__ import annotations

SWITCH_PAGE = 0x00
END = 0x01
ENTITY = 0x02
STR_I = 0x03
LITERAL = 0x04
EXT_I_0 = 0x40
EXT_I_1 = 0x41
EXT_I_2 = 0x42
PI = 0x43
LITERAL_C = 0x44
EXT_T_0 = 0x80
EXT_T_1 = 0x81
EXT_T_2 = 0x82
STR_T = 0x83
LITERAL_A = 0x84
EXT_0 = 0xC0
EXT_1 = 0xC1
EXT_2 = 0xC2
OPAQUE = 0xC3
LITERAL_AC = 0xC4

TAG_HAS_CONTENT = 0x40
TAG_HAS_ATTRIBUTES = 0x80
TAG_ID_MASK = 0x3F

#: Header written by EAS clients: version 1.3, unknown public id, UTF-8, empty string table.
WBXML_VERSION_1_3 = 0x03
PUBLIC_ID_UNKNOWN = 0x01
CHARSET_UTF8 = 0x6A  # IANA MIBenum 106

GLOBAL_TOKEN_NAMES = {
    SWITCH_PAGE: "SWITCH_PAGE",
    END: "END",
    ENTITY: "ENTITY",
    STR_I: "STR_I",
    LITERAL: "LITERAL",
    EXT_I_0: "EXT_I_0",
    EXT_I_1: "EXT_I_1",
    EXT_I_2: "EXT_I_2",
    PI: "PI",
    LITERAL_C: "LITERAL_C",
    EXT_T_0: "EXT_T_0",
    EXT_T_1: "EXT_T_1",
    EXT_T_2: "EXT_T_2",
    STR_T: "STR_T",
    LITERAL_A: "LITERAL_A",
    EXT_0: "EXT_0",
    EXT_1: "EXT_1",
    EXT_2: "EXT_2",
    OPAQUE: "OPAQUE",
    LITERAL_AC: "LITERAL_AC",
}
