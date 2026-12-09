"""Console rendering helpers (human-readable and JSON)."""

from __future__ import annotations

import json
import sys
from typing import Any, TextIO

from .client import CommandResult
from .diagnose import Diagnosis
from .masking import MaskMode, console_headers, console_text, console_url, console_xml, headers_label, xml_label
from .status import HTTP_STATUS_MEANINGS
from .transport import HttpExchange
from .wbxml import hexdump, to_xml


class Printer:
    def __init__(
        self,
        *,
        json_mode: bool = False,
        verbose: int = 0,
        stream: TextIO | None = None,
        mode: MaskMode = "analysis",
    ) -> None:
        self.json_mode = json_mode
        self.verbose = verbose
        #: Console masking mode (see easprobe.masking): "analysis" (default), "mask" or "unmask".
        self.mode: MaskMode = mode
        self.stream = stream or sys.stdout
        self.data: dict[str, Any] = {}

    # Text output is suppressed in JSON mode; JSON is printed once at the end.
    def line(self, text: str = "") -> None:
        if not self.json_mode:
            print(text, file=self.stream)

    def heading(self, text: str) -> None:
        self.line()
        self.line(f"== {text}")

    def kv(self, key: str, value: Any, indent: int = 2) -> None:
        if value is None or value == "" or value == []:
            return
        if isinstance(value, list):
            value = ", ".join(str(v) for v in value)
        self.line(f"{' ' * indent}{key + ':':<28} {value}")

    def table(self, headers: list[str], rows: list[list[Any]], indent: int = 2) -> None:
        if not rows:
            return
        widths = [len(h) for h in headers]
        for r in rows:
            for i, c in enumerate(r):
                widths[i] = min(max(widths[i], len(str(c))), 60)
        fmt = " " * indent + "  ".join(f"{{:<{w}}}" for w in widths)
        self.line(fmt.format(*headers))
        self.line(" " * indent + "  ".join("-" * w for w in widths))
        for r in rows:
            self.line(fmt.format(*[str(c)[:60] for c in r]))

    def put(self, key: str, value: Any) -> None:
        self.data[key] = value

    def flush_json(self) -> None:
        if self.json_mode:
            print(json.dumps(self.data, indent=2, ensure_ascii=False, default=str), file=self.stream)


def exchange_summary(ex: HttpExchange, mode: MaskMode = "analysis") -> dict[str, Any]:
    return {
        "method": ex.method,
        "url": console_url(ex.url, mode),
        "http_status": ex.status_code,
        "reason": ex.reason,
        "http_version": ex.http_version,
        "elapsed_ms": ex.elapsed_ms,
        "tls": ex.tls.__dict__ if ex.tls else None,
        "request_headers": console_headers(ex.request_headers, mode),
        "response_headers": console_headers(ex.response_headers, mode),
        "request_body_bytes": len(ex.request_body or b""),
        "response_body_bytes": len(ex.response_body),
        "auth_round_trips": ex.auth_round_trips,
        "redirect_location": console_url(ex.redirect_location, mode),
        "redirect_cross_origin": ex.redirect_cross_origin,
    }


def print_exchange(p: Printer, ex: HttpExchange, *, show_headers: bool) -> None:
    p.kv("HTTP request", f"{ex.method} {console_url(ex.url, p.mode)}")
    meaning = HTTP_STATUS_MEANINGS.get(ex.status_code or 0, "")
    p.kv("HTTP status", f"{ex.status_code} {ex.reason or ''}".strip() + (f"  ({meaning})" if meaning else ""))
    p.kv("Response time", f"{ex.elapsed_ms} ms")
    if ex.tls:
        p.kv("TLS", f"{ex.tls.version} {ex.tls.cipher or ''}".strip())
    if ex.auth_round_trips:
        p.kv("Auth round trips", " -> ".join(str(s) for s in [*ex.auth_round_trips, ex.status_code]))
    if ex.redirect_location:
        p.kv(
            "Redirect (not followed)",
            str(console_url(ex.redirect_location, p.mode))
            + ("  [DIFFERENT ORIGIN]" if ex.redirect_cross_origin else ""),
        )
    if show_headers:
        p.line(f"  Request headers ({headers_label(p.mode)}):")
        for k, v in console_headers(ex.request_headers, p.mode):
            p.line(f"    {k}: {v}")
        p.line(f"  Response headers ({headers_label(p.mode)}):")
        for k, v in console_headers(ex.response_headers, p.mode):
            p.line(f"    {k}: {v}")


def print_result(p: Printer, res: CommandResult, *, show_xml: bool, show_wbxml: bool) -> None:
    print_exchange(p, res.exchange, show_headers=p.verbose > 0)
    p.kv("Protocol version", res.protocol_version)
    outcome = {
        "success": "SUCCESS",
        "eas-error": "EAS COMMAND FAILED (HTTP OK)",
        "http-error": "HTTP ERROR",
        "decode-error": "WBXML DECODE ERROR",
        "unexpected-content": "UNEXPECTED RESPONSE (not WBXML)",
        "empty-response": "UNEXPECTED EMPTY RESPONSE",
        "truncated": "RESPONSE TRUNCATED (size limit)",
        "incomplete-response": "INCOMPLETE RESPONSE (required Status missing)",
    }.get(res.outcome, res.outcome)
    p.kv("Outcome", outcome)
    if res.statuses:
        p.line("  EAS Status elements:")
        for s in res.statuses:
            mark = "ok " if s.ok else "ERR"
            p.line(f"    [{mark}] {s.path} = {s.raw}  {s.name + ' - ' if s.name else ''}{s.meaning}  ({s.source})")
    for m in res.messages:
        p.line(f"  ! {console_text(m, p.mode)}")
    if res.diagnosis:
        print_diagnosis(p, res.diagnosis)
    if show_xml:
        if res.request_root is not None:
            p.line(f"  --- request XML ({xml_label(p.mode)}) ---")
            p.line(to_xml(console_xml(res.request_root, p.mode)))
        if res.response_root is not None:
            p.line(f"  --- response XML ({xml_label(p.mode)}) ---")
            p.line(to_xml(console_xml(res.response_root, p.mode)))
    if show_wbxml:
        if res.exchange.request_body:
            p.line("  --- request WBXML (raw, unmasked) ---")
            p.line(hexdump(res.exchange.request_body, limit=4096))
        if res.exchange.response_body:
            p.line("  --- response body (raw, unmasked) ---")
            p.line(hexdump(res.exchange.response_body, limit=4096))


def diagnosis_dict(d: Diagnosis, mode: MaskMode = "analysis") -> dict[str, object]:
    return {
        "summary": console_text(d.summary, mode),
        "observed": [console_text(x, mode) for x in d.observed],
        "possible_causes": [console_text(x, mode) for x in d.possible_causes],
        "next_steps": d.next_steps,
    }


def print_diagnosis(p: Printer, d: Diagnosis) -> None:
    shown = diagnosis_dict(d, p.mode)
    p.line(f"  Diagnosis: {shown['summary']}")
    for title, items in (
        ("Observed", shown["observed"]),
        ("Possible causes (not verified)", shown["possible_causes"]),
        ("Next steps", shown["next_steps"]),
    ):
        if isinstance(items, list) and items:
            p.line(f"    {title}:")
            for item in items:
                p.line(f"      - {item}")


def result_json(res: CommandResult, *, include_xml: bool, mode: MaskMode = "analysis") -> dict[str, Any]:
    d: dict[str, Any] = {
        "command": res.command,
        "protocol_version": res.protocol_version,
        "outcome": res.outcome,
        "http": exchange_summary(res.exchange, mode),
        "eas_statuses": [s.as_dict() for s in res.statuses],
        "needs_provisioning": res.needs_provisioning,
        "messages": [console_text(m, mode) for m in res.messages],
        "diagnosis": diagnosis_dict(res.diagnosis, mode) if res.diagnosis else None,
    }
    if include_xml:
        if res.request_root is not None:
            d["request_xml"] = to_xml(console_xml(res.request_root, mode))
        if res.response_root is not None:
            d["response_xml"] = to_xml(console_xml(res.response_root, mode))
    return d
