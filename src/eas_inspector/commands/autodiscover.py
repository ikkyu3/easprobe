"""Autodiscover command for ActiveSync ([MS-ASCMD] 2.2.1.1).

The request and response are plain XML, not WBXML. Only the endpoint given by
the user is contacted: the standard candidate URLs derived from the e-mail
domain are listed for information, and Redirect responses or HTTP redirects
are reported but never followed (a redirect would send credentials to another
host).
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

REQUEST_NS = "http://schemas.microsoft.com/exchange/autodiscover/mobilesync/requestschema/2006"
MOBILESYNC_RESPONSE_NS = "http://schemas.microsoft.com/exchange/autodiscover/mobilesync/responseschema/2006"
RESPONSE_NS = "http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006"
CONTENT_TYPE = "text/xml"

# [MS-ASCMD] 2.2.3.64
FRAMEWORK_ERROR_CODES = {
    600: "Invalid request sent to the Autodiscover service",
    601: "No provider for the requested AcceptableResponseSchema (the mobilesync schema is not served here)",
}
# [MS-ASCMD] 2.2.3.177.1
STATUS_CODES = {1: "Success", 2: "Protocol error"}


def candidate_urls(email: str) -> list[str]:
    """The two URLs [MS-ASCMD] section 4.2 derives from the e-mail domain (not contacted)."""
    domain = email.rsplit("@", 1)[-1].strip().lower()
    return [
        f"https://{domain}/autodiscover/autodiscover.xml",
        f"https://autodiscover.{domain}/autodiscover/autodiscover.xml",
    ]


def build_request(email: str) -> ET.Element:
    root = ET.Element(f"{{{REQUEST_NS}}}Autodiscover")
    req = ET.SubElement(root, f"{{{REQUEST_NS}}}Request")
    ET.SubElement(req, f"{{{REQUEST_NS}}}EMailAddress").text = email
    ET.SubElement(req, f"{{{REQUEST_NS}}}AcceptableResponseSchema").text = MOBILESYNC_RESPONSE_NS
    return root


def request_body(root: ET.Element) -> bytes:
    body = ET.tostring(root, encoding="unicode", default_namespace=REQUEST_NS)
    return ('<?xml version="1.0" encoding="utf-8"?>\n' + body).encode("utf-8")


@dataclass
class ServerSetting:
    type: str | None
    url: str | None
    name: str | None
    server_data: str | None


@dataclass
class AutodiscoverResult:
    kind: str  # "settings", "redirect", "error", "framework-error", "unknown"
    culture: str | None = None
    display_name: str | None = None
    email: str | None = None
    redirect: str | None = None
    servers: list[ServerSetting] = field(default_factory=list)
    error_status: int | None = None
    error_code: int | None = None
    error_message: str | None = None
    debug_data: str | None = None

    @property
    def mobilesync_urls(self) -> list[str]:
        return [s.url for s in self.servers if s.url and (s.type or "").lower() == "mobilesync"]


def _text(parent: ET.Element | None, ns: str, name: str) -> str | None:
    if parent is None:
        return None
    el = parent.find(f"{{{ns}}}{name}")
    if el is None or el.text is None:
        return None
    return el.text.strip() or None


def _int(value: str | None) -> int | None:
    return int(value) if value and value.strip().lstrip("-").isdigit() else None


def parse_response(root: ET.Element) -> AutodiscoverResult:
    if root.tag != f"{{{RESPONSE_NS}}}Autodiscover":
        return AutodiscoverResult(kind="unknown")
    ms = root.find(f"{{{MOBILESYNC_RESPONSE_NS}}}Response")
    if ms is None:
        # Framework-level error, e.g. the mobilesync provider is not available ([MS-ASCMD] 4.2.5).
        err = root.find(f"{{{RESPONSE_NS}}}Response/{{{RESPONSE_NS}}}Error")
        return AutodiscoverResult(
            kind="framework-error" if err is not None else "unknown",
            error_code=_int(_text(err, RESPONSE_NS, "ErrorCode")),
            error_message=_text(err, RESPONSE_NS, "Message"),
            debug_data=_text(err, RESPONSE_NS, "DebugData"),
        )
    ns = MOBILESYNC_RESPONSE_NS
    user = ms.find(f"{{{ns}}}User")
    res = AutodiscoverResult(
        kind="unknown",
        culture=_text(ms, ns, "Culture"),
        display_name=_text(user, ns, "DisplayName"),
        email=_text(user, ns, "EMailAddress"),
    )
    action = ms.find(f"{{{ns}}}Action")
    if action is None:
        return res
    res.redirect = _text(action, ns, "Redirect")
    err = action.find(f"{{{ns}}}Error")
    for server in action.findall(f"{{{ns}}}Settings/{{{ns}}}Server"):
        res.servers.append(
            ServerSetting(
                type=_text(server, ns, "Type"),
                url=_text(server, ns, "Url"),
                name=_text(server, ns, "Name"),
                server_data=_text(server, ns, "ServerData"),
            )
        )
    if err is not None:
        res.kind = "error"
        res.error_status = _int(_text(err, ns, "Status"))
        res.error_code = _int(_text(err, ns, "ErrorCode"))
        res.error_message = _text(err, ns, "Message")
        res.debug_data = _text(err, ns, "DebugData")
    elif res.redirect:
        res.kind = "redirect"
    elif res.servers:
        res.kind = "settings"
    return res
