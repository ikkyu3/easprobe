"""Explain failed exchanges: what was observed vs. what might cause it.

Everything in ``observed`` is read from the response. Everything in
``possible_causes`` is a hypothesis for the tester to confirm; the tool cannot
see the server configuration.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from .status import COMMON_STATUS, PROVISIONING_STATUSES

if TYPE_CHECKING:
    from .client import CommandResult
    from .transport import HttpExchange

# Response headers set by Exchange itself ([MS-ASHTTP] 2.2.2.1.2.x and the
# front-end/back-end headers Exchange 2013+ adds).
EXCHANGE_HEADERS = (
    "MS-Server-ActiveSync",
    "MS-ASProtocolVersions",
    "X-MS-ASThrottle",
    "X-MS-Location",
    "X-MS-RP",
    "request-id",
    "X-FEServer",
    "X-BEServer",
    "X-CalculatedBETarget",
    "X-DiagInfo",
)

# Cookie-name prefixes and Server header values that identify common load
# balancers, reverse proxies and WAFs.
_INTERMEDIARY_COOKIES = (
    ("BIGipServer", "F5 BIG-IP LTM"),
    ("MRHSession", "F5 BIG-IP APM"),
    ("LastMRH_Session", "F5 BIG-IP APM"),
    ("TS01", "F5 BIG-IP ASM"),
    ("NSC_", "Citrix NetScaler/ADC"),
    ("citrix_ns_id", "Citrix NetScaler/ADC"),
    ("MSISAuth", "AD FS / Web Application Proxy"),
    ("EdgeAccessCookie", "Web Application Proxy"),
    ("AWSALB", "AWS Application Load Balancer"),
    ("incap_ses", "Imperva"),
    ("__cf", "Cloudflare"),
)
_INTERMEDIARY_SERVERS = ("BigIP", "BIG-IP", "NetScaler", "nginx", "Apache", "cloudflare", "AkamaiGHost", "envoy")

# IIS sub-status codes that appear in IIS error pages (documented by Microsoft for IIS 7+).
_IIS_SUBSTATUS = {
    "401.1": "IIS: logon failed (credentials rejected)",
    "401.2": "IIS: logon failed due to server configuration (the requested auth method is not enabled)",
    "403.4": "IIS: SSL required",
    "403.7": "IIS: client certificate required",
    "403.13": "IIS: client certificate revoked",
    "403.16": "IIS: client certificate untrusted or invalid",
    "403.17": "IIS: client certificate expired or not yet valid",
    "404.0": "IIS: not found",
    "500.19": "IIS: configuration error",
}

_MAILBOX_ACCESS = {123, 124, 125, 126, 127, 128, 129, 130, 131, 177}
_SYNC_STATE = {132, 133, 134, 135, 136}


@dataclass
class Diagnosis:
    summary: str
    observed: list[str] = field(default_factory=list)
    possible_causes: list[str] = field(default_factory=list)
    next_steps: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, object]:
        return dict(self.__dict__)


def exchange_markers(ex: HttpExchange) -> list[str]:
    return [h for h in EXCHANGE_HEADERS if ex.header(h) is not None]


def intermediary_markers(ex: HttpExchange) -> list[str]:
    found: list[str] = []
    for cookie in ex.headers_all("Set-Cookie"):
        name = cookie.split("=", 1)[0].strip()
        for prefix, product in _INTERMEDIARY_COOKIES:
            if name.startswith(prefix):
                found.append(f"cookie {name} ({product})")
    server = ex.header("Server") or ""
    for s in _INTERMEDIARY_SERVERS:
        if s.lower() in server.lower():
            found.append(f"Server: {server}")
            break
    if server.startswith("Microsoft-HTTPAPI"):
        found.append(f"Server: {server} (answered by HTTP.sys, not by the IIS application)")
    if ex.header("Via"):
        found.append(f"Via: {ex.header('Via')}")
    return found


def _html_title(body: bytes) -> str | None:
    m = re.search(rb"<title[^>]*>(.{1,200}?)</title>", body[:65536], re.I | re.S)
    if not m:
        return None
    return " ".join(m.group(1).decode("utf-8", "replace").split())


def _iis_substatus(body: bytes) -> str | None:
    m = re.search(rb"\b(40[13]|404|500)\.(\d{1,2})\b", body[:65536])
    if not m:
        return None
    code = f"{m.group(1).decode()}.{m.group(2).decode()}"
    return code if code in _IIS_SUBSTATUS else None


def _content_type(ex: HttpExchange) -> str:
    return (ex.header("Content-Type") or "").split(";")[0].strip().lower()


def describe_origin(ex: HttpExchange) -> list[str]:
    """Facts about who produced a response."""
    facts = []
    ex_marks = exchange_markers(ex)
    mid = intermediary_markers(ex)
    facts.append("Exchange response headers: " + (", ".join(ex_marks) if ex_marks else "none"))
    if mid:
        facts.append("Intermediary indicators: " + "; ".join(mid))
    ctype = _content_type(ex)
    if ex.response_body:
        facts.append(f"Body: {len(ex.response_body)} bytes, Content-Type {ctype or '(none)'}")
        title = _html_title(ex.response_body) if "html" in ctype or ex.response_body.lstrip()[:1] == b"<" else None
        if title:
            facts.append(f"HTML title: {title!r}")
        sub = _iis_substatus(ex.response_body)
        if sub:
            facts.append(f"IIS status {sub} in body ({_IIS_SUBSTATUS[sub]})")
    return facts


def _from_origin_hint(ex: HttpExchange) -> list[str]:
    if not exchange_markers(ex):
        return [
            "The response has no Exchange-specific headers: it may come from a load balancer, reverse proxy, "
            "WAF or another web server in front of Exchange."
        ]
    return []


def diagnose_http(ex: HttpExchange, *, auth_method: str | None = None, client_cert: bool = False) -> Diagnosis:
    code = ex.status_code or 0
    d = Diagnosis(summary=f"HTTP {code} {ex.reason or ''}".strip())
    d.observed += describe_origin(ex)
    sub = _iis_substatus(ex.response_body) if ex.response_body else None
    schemes = [v.split(" ", 1)[0] for v in ex.headers_all("WWW-Authenticate")]
    if code == 401:
        d.observed.append("WWW-Authenticate: " + (", ".join(schemes) if schemes else "(none)"))
        offered = {s.lower() for s in schemes}
        ntlm_via_negotiate = auth_method == "ntlm" and "negotiate" in offered
        if auth_method in ("basic", "ntlm") and schemes and auth_method not in offered and not ntlm_via_negotiate:
            d.possible_causes.append(f"'{auth_method}' is not enabled on this endpoint (offered: {', '.join(schemes)})")
        if not schemes:
            d.possible_causes.append("No authentication challenge: an intermediary may be rejecting the request")
        if sub == "401.2":
            d.possible_causes.append("The authentication method is not enabled on the IIS virtual directory")
        d.possible_causes += [
            "Wrong user name, domain or password; the account may be locked",
            "The user name format is not accepted (try UPN, DOMAIN\\user or --domain)",
        ]
        if auth_method == "ntlm":
            d.possible_causes.append(
                "Extended Protection (channel binding) mismatch, e.g. through a TLS-intercepting proxy "
                "(compare with --no-ntlm-cbt)"
            )
        d.next_steps.append(
            "Sign in with the same account through another client (e.g. Outlook on the web) to separate a "
            "credential problem from an ActiveSync-specific restriction"
        )
    elif code == 403:
        if sub in ("403.7", "403.13", "403.16", "403.17"):
            d.possible_causes.append(_IIS_SUBSTATUS[sub])
            if not client_cert:
                d.next_steps.append("Provide a client certificate with --client-cert")
        elif sub == "403.4":
            d.possible_causes.append("The URL uses http:// but the virtual directory requires TLS")
        else:
            d.possible_causes += [
                "The user is not enabled for ActiveSync (CASMailbox ActiveSyncEnabled=$false)",
                "An access rule, device quarantine or block rule denies this DeviceId/DeviceType",
                "A client certificate is required or was rejected (check 'connect')",
                "A reverse proxy or WAF policy denied the request",
            ]
            d.possible_causes += _from_origin_hint(ex)
    elif code == 449:
        d.possible_causes.append("The server requires provisioning (HTTP 449 is used by protocol versions before 14.0)")
        d.next_steps.append("Run 'easprobe provision'")
    elif code == 451:
        d.observed.append(f"Redirect target (not followed): {ex.redirect_location or '(no X-MS-Location header)'}")
        d.possible_causes.append(
            "The mailbox is served by another endpoint ([MS-ASHTTP] 3.1.5.2.2); re-run with --url set to the "
            "X-MS-Location value if that host is in scope"
        )
    elif code in (456, 457):
        d.possible_causes.append("The account is blocked" if code == 456 else "The user's password has expired")
    elif code == 404:
        d.possible_causes += [
            "Wrong path: the ActiveSync virtual directory is normally /Microsoft-Server-ActiveSync",
            "The path is not published through the reverse proxy or load balancer",
        ]
        d.possible_causes += _from_origin_hint(ex)
    elif code in (400, 501):
        d.possible_causes += [
            "The server rejected the request format (protocol version, query string or WBXML body)",
            "The request was altered by an intermediary",
        ]
    elif code == 500:
        d.possible_causes += [
            "Server-side error in Exchange (check the server's ActiveSync logs)",
            "The mailbox could not be reached (e.g. mailbox on another site or version)",
        ]
        d.next_steps.append("[MS-ASHTTP] 3.1.5.2.1 suggests running Autodiscover after HTTP 401/403/500")
    elif code in (502, 504):
        d.possible_causes.append("A gateway or load balancer could not reach the Exchange server")
        d.possible_causes += _from_origin_hint(ex)
    elif code == 503:
        retry = ex.header("Retry-After")
        d.observed.append(f"Retry-After: {retry or '(none)'}")
        d.possible_causes += ["The client was throttled", "The server or a pool member is unavailable"]
        d.possible_causes += _from_origin_hint(ex)
    elif code == 507:
        d.possible_causes.append("The mailbox is full")
    elif 300 <= code < 400:
        d.observed.append(f"Redirect target (not followed): {ex.redirect_location or '(no Location header)'}")
        d.possible_causes.append(
            "A reverse proxy or pre-authentication gateway redirects to a login page (ActiveSync clients "
            "cannot follow interactive logins)"
        )
    elif 200 <= code < 300:
        pass
    else:
        d.possible_causes += _from_origin_hint(ex)
    return d


def diagnose_options(ex: HttpExchange, *, via_proxy: bool = False) -> Diagnosis:
    """HTTP 200 to OPTIONS without the ActiveSync headers of [MS-ASHTTP] 2.2.4.1.2."""
    d = Diagnosis(summary="HTTP 200 to OPTIONS, but not an ActiveSync OPTIONS response")
    d.observed.append(
        "MS-ASProtocolVersions: absent; MS-ASProtocolCommands: "
        + ("present" if ex.header("MS-ASProtocolCommands") else "absent")
    )
    d.observed += describe_origin(ex)
    if ex.url.startswith("https://") and ex.tls is None:
        d.observed.append("TLS details of the connection were not available")
    if via_proxy:
        d.possible_causes.append(
            "The proxy generated this response itself, e.g. because its own TLS connection to the server failed "
            "(check the proxy's event log for errors such as certificate_required)"
        )
    d.possible_causes += [
        "A gateway, login page or another web server answered instead of Exchange",
        "The URL does not point to the ActiveSync virtual directory",
    ]
    d.next_steps.append("Run 'easprobe connect' without --proxy to see the server's own answer")
    return d


def diagnose_result(
    res: CommandResult, *, auth_method: str | None = None, client_cert: bool = False
) -> Diagnosis | None:
    """Return a diagnosis for an unsuccessful command result, or None if it succeeded."""
    if res.ok:
        return None
    ex = res.exchange
    if res.outcome == "http-error":
        return diagnose_http(ex, auth_method=auth_method, client_cert=client_cert)

    if res.outcome in ("decode-error", "unexpected-content", "empty-response", "truncated", "incomplete-response"):
        d = Diagnosis(summary=f"HTTP {ex.status_code} but the body is not a usable ActiveSync response")
        d.observed += describe_origin(ex)
        if ex.response_body:
            d.observed.append(f"First bytes: {ex.response_body[:16].hex(' ')}")
        if res.decode_error:
            d.observed.append(f"WBXML decoder: {res.decode_error}")
        if ex.truncated:
            d.observed.append("The body was truncated at the response size limit")
        if res.outcome == "empty-response":
            d.observed.append(f"Empty body; {res.command} responses are expected to contain WBXML")
        if res.response_root is not None:
            d.observed.append(f"Response root element: {res.response_root.tag}")
        if res.outcome == "incomplete-response":
            d.possible_causes.append("The server or an intermediary returned a partial or non-conforming response")
        d.possible_causes += _from_origin_hint(ex)
        d.possible_causes += [
            "A login or error page from a gateway was returned with HTTP 200",
            "The response is not WBXML (e.g. multipart, HTML or plain text)",
        ]
        d.next_steps.append("Re-run with --show-wbxml or --evidence-level full to keep the raw body")
        return d

    if res.outcome != "eas-error":
        return None
    bad = [s for s in res.statuses if not s.ok]
    values = {s.value for s in bad if s.value is not None}
    first = bad[0]
    d = Diagnosis(summary=f"HTTP {ex.status_code}, EAS Status {first.raw} at {first.path}")
    d.observed.append("HTTP authentication succeeded: the server processed the command and answered with an EAS Status")
    for s in bad[:5]:
        d.observed.append(f"{s.path} = {s.raw} ({s.name or s.meaning})")
    if values & PROVISIONING_STATUSES:
        d.summary += " - device policy / provisioning"
        d.possible_causes.append(
            "The refusal is a device-policy decision, not an authentication failure: the server requires a "
            "current PolicyKey from a completed provisioning"
        )
        if 144 in values or 143 in values:
            d.possible_causes.append("The stored PolicyKey is no longer valid (policy changed or refreshed)")
        if 139 in values or 141 in values:
            d.possible_causes.append(
                "The server does not accept clients that cannot fully apply the policy; EASProbe does not "
                "claim compliance it cannot provide"
            )
        if 140 in values:
            d.possible_causes.append(
                "A remote wipe was requested for this DeviceId; stop and contact the administrator"
            )
        d.next_steps.append("Run 'easprobe provision' and review the 'unmet' policy settings")
    if values & _MAILBOX_ACCESS:
        names = ", ".join(COMMON_STATUS[v][0] for v in sorted(values & _MAILBOX_ACCESS))
        d.summary += " - mailbox access denied"
        d.possible_causes.append(
            f"Exchange refused mailbox access for this user or device ({names}): ActiveSync disabled for the user, "
            "device access rules/quarantine, or the device partnership limit"
        )
    if values & _SYNC_STATE or _sync_key_error(res):
        d.summary += " - synchronisation state"
        d.possible_causes.append("The SyncKey stored by EASProbe does not match the server's sync state")
        d.next_steps.append("Re-run with --reset to start again from SyncKey 0")
    if values & {137, 138}:
        d.possible_causes.append("The command or protocol version is not supported by this server for this request")
        d.next_steps.append("Check 'easprobe options' and set --protocol-version explicitly")
    if values & {110, 111, 114}:
        d.possible_causes.append("Transient or server-side error in Exchange")
    if values & {165}:
        d.possible_causes.append("The server requires settings:DeviceInformation in the Provision request")
    return d


def _sync_key_error(res: CommandResult) -> bool:
    for s in res.statuses:
        if s.value is None or s.ok:
            continue
        if s.namespace == "AirSync" and s.value == 3:
            return True
        if s.namespace == "FolderHierarchy" and s.value == 9:
            return True
        if s.namespace == "GetItemEstimate" and s.value in (3, 4):
            return True
    return False
