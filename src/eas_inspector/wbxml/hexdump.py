"""Hex dump helpers for WBXML payloads."""

from __future__ import annotations

from .decoder import TraceEntry


def hexdump(data: bytes, *, width: int = 16, limit: int | None = None) -> str:
    """Classic offset / hex / ASCII dump."""
    shown = data if limit is None else data[:limit]
    lines = []
    for off in range(0, len(shown), width):
        chunk = shown[off : off + width]
        hexpart = " ".join(f"{b:02X}" for b in chunk)
        asc = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in chunk)
        lines.append(f"{off:08X}  {hexpart:<{width * 3 - 1}}  |{asc}|")
    if limit is not None and len(data) > limit:
        lines.append(f"... ({len(data) - limit} more bytes)")
    return "\n".join(lines)


def annotated(trace: list[TraceEntry], *, max_bytes: int = 12) -> str:
    """Token-by-token dump similar to the table in [MS-ASWBXML] section 3."""
    lines = []
    for e in trace:
        raw = e.raw
        hexpart = " ".join(f"{b:02X}" for b in raw[:max_bytes])
        if len(raw) > max_bytes:
            hexpart += " .."
        lines.append(f"{e.offset:08X}  {hexpart:<{max_bytes * 3 + 2}}  {'  ' * e.depth}{e.description}")
    return "\n".join(lines)
