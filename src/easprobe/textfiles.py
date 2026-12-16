"""Reading text files written by common Windows and Unix tools."""

from __future__ import annotations

from pathlib import Path

_UTF16_BOMS = (b"\xff\xfe", b"\xfe\xff")


def decode_text(data: bytes) -> str:
    """Decode UTF-8 (with or without BOM) or UTF-16 with BOM, as PowerShell 5.1 writes it by default.

    Raises UnicodeDecodeError for anything else.
    """
    if data.startswith(_UTF16_BOMS):
        return data.decode("utf-16")
    return data.decode("utf-8-sig")


def read_text(path: str | Path) -> str:
    return decode_text(Path(path).expanduser().read_bytes())
