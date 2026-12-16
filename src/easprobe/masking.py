"""Redaction of secrets and personal data in headers, URLs, XML and log text.

Redacted values that may need correlation (addresses, names, subjects) are
replaced with a short keyed hash token (``[REDACTED:pii:1a2b3c4d]``) so the
same value maps to the same token within one run, without revealing it.

Evidence files use the full masking (``mask_xml``, ``mask_url``, ``mask_headers``, ``mask_text``)
at the ``minimal`` and ``redacted`` levels. Console and ``--json`` output use one of three modes
(see ``console_*``):

* ``analysis`` (default): protocol data (user name, URLs, DeviceId, PolicyKey, SyncKey, subjects,
  addresses) is shown; credentials, cookies, NTLM/Negotiate data, passwords and message content
  are not.
* ``mask`` (``--mask``): the same masking as evidence.
* ``unmask`` (``--unmask``): XML, including message content, as received; credentials, cookies and
  NTLM/Negotiate data are still masked.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import re
import secrets
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit, urlunsplit

from .wbxml.codepages import ANNOTATION_NS

_RUN_KEY = secrets.token_bytes(16)

MaskMode = Literal["analysis", "mask", "unmask"]

SECRET_HEADERS = {"authorization", "proxy-authorization", "x-ms-credential-service-url"}
TOKEN_HEADERS = {"x-ms-policykey"}
URL_HEADERS = {"location", "x-ms-location"}
CHALLENGE_HEADERS = {"www-authenticate", "proxy-authenticate"}

#: Elements whose content is message/attachment content or a secret: always fully replaced.
CONTENT_ELEMENTS: set[tuple[str, str]] = {
    ("ComposeMail", "Mime"),
    ("AirSyncBase", "Data"),
    ("AirSyncBase", "Preview"),
    ("ItemOperations", "Data"),
    ("Email", "Body"),
    ("Email", "MIMEData"),
    ("Contacts", "Body"),
    ("Contacts", "Picture"),
    ("Calendar", "Body"),
    ("Tasks", "Body"),
    ("GAL", "Data"),
    ("ResolveRecipients", "Data"),
    ("ResolveRecipients", "Certificate"),
    ("ResolveRecipients", "MiniCertificate"),
    ("ValidateCert", "Certificate"),
    ("Settings", "Password"),
    ("Settings", "OofMessage"),
    ("Settings", "ReplyMessage"),
    ("ItemOperations", "Password"),
    ("Search", "Password"),
    ("RightsManagement", "RightsManagementLicense"),
}

# Element values kept as-is because they are protocol data needed to analyse an exchange and
# carry no personal content. Every other leaf value is replaced (see mask_xml).
_KEEP_ANY_NS = {
    "Status",
    "SyncKey",
    "CollectionId",
    "ServerId",
    "ParentId",
    "ClientId",
    "Class",
    "Type",
    "WindowSize",
    "FilterType",
    "Truncated",
    "EstimatedDataSize",
    "Estimate",
    "Count",
    "MoreAvailable",
    "PolicyType",
    "BodyType",
    "TruncationSize",
    "NativeBodyType",
    "MessageClass",
    "InternetCPID",
    "ContentClass",
    "Store",
    "Range",
    "Total",
    "Read",
    "Importance",
    "DeletesAsMoves",
    "GetChanges",
    "Conflict",
    "MIMESupport",
    "MIMETruncation",
    "Supported",
    "SaveInSentItems",
    "AllOrNone",
}
_KEEP: set[tuple[str, str]] = {
    ("Email", "DateReceived"),
    ("Settings", "Model"),
    ("Settings", "OS"),
    ("Settings", "UserAgent"),
    ("Settings", "FriendlyName"),
    ("Settings", "OofState"),
}
#: Autodiscover ([MS-ASCMD] 2.2.1.1): server settings are kept, user identity and debug data are not.
_AUTODISCOVER_NS = {
    "http://schemas.microsoft.com/exchange/autodiscover/mobilesync/requestschema/2006",
    "http://schemas.microsoft.com/exchange/autodiscover/mobilesync/responseschema/2006",
    "http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006",
}
_AUTODISCOVER_KEEP = {
    "Culture",
    "Type",
    "Url",
    "Name",
    "ServerData",
    "Status",
    "ErrorCode",
    "Message",
    "AcceptableResponseSchema",
}
#: Settings and policy values in the Provision namespace are kept, except the PolicyKey.
_SECRET_LOCAL = {"PolicyKey"}
_SMALL_NUMBER = re.compile(r"-?\d{1,3}")


_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_USER_PARAM_RE = re.compile(r"([?&]User=)([^&\s]+)", re.IGNORECASE)
_AUTH_LINE_RE = re.compile(r"(?im)^((?:proxy-)?authorization:\s*)(\S+)(\s+)?(.*)$")
_COOKIE_LINE_RE = re.compile(r"(?im)^((?:set-)?cookie:\s*)(.*)$")
_URL_USERINFO_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.\-]*://)[^/\s@]+@")


def redact_url(url: str | None) -> str | None:
    """Remove user:password from a URL (e.g. an authenticated proxy URL) before displaying it."""
    if not url:
        return url
    parts = urlsplit(url)
    if parts.username is None and parts.password is None:
        return url
    host = parts.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    netloc = "[REDACTED]@" + host + (f":{parts.port}" if parts.port else "")
    return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))


def token(value: str, kind: str = "pii") -> str:
    digest = hmac.new(_RUN_KEY, value.encode("utf-8"), hashlib.sha256).hexdigest()[:8]
    return f"[REDACTED:{kind}:{digest}]"


def _split(clark: str) -> tuple[str, str]:
    if clark.startswith("{"):
        ns, _, local = clark[1:].partition("}")
        return ns, local
    return "", clark


def mask_header(name: str, value: str) -> str:
    n = name.lower()
    if n in SECRET_HEADERS:
        scheme = value.split(" ", 1)[0] if " " in value else ""
        return f"{scheme} [REDACTED]".strip()
    if n in TOKEN_HEADERS:
        return token(value, "policykey")
    if n in URL_HEADERS:
        return mask_url(value) or value
    if n == "cookie":
        names = [c.split("=", 1)[0].strip() for c in value.split(";") if c.strip()]
        return "; ".join(f"{c}=[REDACTED]" for c in names)
    if n == "set-cookie":
        first, _, attrs = value.partition(";")
        cname = first.split("=", 1)[0].strip()
        return f"{cname}=[REDACTED]" + (f";{attrs}" if attrs else "")
    if n in CHALLENGE_HEADERS:
        # NTLM/Negotiate challenge blobs reveal host/domain names and the server challenge.
        parts = value.split(" ", 1)
        if len(parts) == 2 and parts[0].lower() in ("ntlm", "negotiate") and len(parts[1]) > 16:
            return f"{parts[0]} [REDACTED blob {len(parts[1])} chars]"
        return value
    return value


def mask_headers(headers: list[tuple[str, str]]) -> list[tuple[str, str]]:
    return [(k, mask_header(k, v)) for k, v in headers]


def mask_secret_header(name: str, value: str) -> str:
    """Mask only credentials: Authorization, cookie values, NTLM/Negotiate blobs, URL user info."""
    n = name.lower()
    if n in SECRET_HEADERS or n in CHALLENGE_HEADERS or n in ("cookie", "set-cookie"):
        return mask_header(name, value)
    if n in URL_HEADERS:
        return redact_url(value) or value
    return value


def mask_secret_text(text: str) -> str:
    """Redact Authorization/Cookie header lines and credentials embedded in URLs in free text."""
    text = _AUTH_LINE_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)} [REDACTED]" if m.group(4) else f"{m.group(1)}[REDACTED]", text
    )
    text = _COOKIE_LINE_RE.sub(lambda m: f"{m.group(1)}[REDACTED]", text)
    return _URL_USERINFO_RE.sub(lambda m: f"{m.group(1)}[REDACTED]@", text)


def mask_text(text: str) -> str:
    """Redact credentials (see mask_secret_text), ``User=`` parameters, e-mail addresses, certificate
    thumbprints and the home directory (which names the account)."""
    text = mask_secret_text(text)
    text = _USER_PARAM_RE.sub(lambda m: m.group(1) + token(m.group(2), "user"), text)
    text = _EMAIL_RE.sub(lambda m: token(m.group(0), "email"), text)
    text = _THUMBPRINT_RE.sub(lambda m: token(m.group(0).upper(), "cert"), text)
    return home_relative(text)


_THUMBPRINT_RE = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{40}(?![0-9A-Fa-f])")


def home_relative(text: str) -> str:
    """Write the home directory as ``~``, so that a shared path does not name the account."""
    home = str(Path.home())
    if len(home) < 2:
        return text
    flags = re.IGNORECASE if sys.platform == "win32" else 0
    return re.sub(re.escape(home) + r"(?=\W|$)", "~", text, flags=flags)


def _keep(ns: str, local: str) -> bool:
    if local in _SECRET_LOCAL:
        return False
    if ns in _AUTODISCOVER_NS:
        return local in _AUTODISCOVER_KEEP
    return local in _KEEP_ANY_NS or (ns, local) in _KEEP or ns == "Provision"


def _replace_content(elem: ET.Element, text: str) -> None:
    elem.text = f"[REDACTED content, {len(text)} chars]"
    # The placeholder is plain text, not base64 opaque data any more.
    for attr in (f"{{{ANNOTATION_NS}}}opaque", f"{{{ANNOTATION_NS}}}string"):
        if attr in elem.attrib:
            elem.attrib.pop(attr)


def mask_content_xml(root: ET.Element) -> ET.Element:
    """Return a deep copy in which only message content and secrets (CONTENT_ELEMENTS) are replaced.

    Bodies, MIME, passwords, certificates and similar values become a length placeholder; every
    other value, including the PolicyKey and personal data, is kept for protocol analysis.
    """
    clone = copy.deepcopy(root)
    for elem in clone.iter():
        if isinstance(elem.tag, str) and not len(elem) and elem.text and _split(elem.tag) in CONTENT_ELEMENTS:
            _replace_content(elem, elem.text)
    return clone


def mask_xml(root: ET.Element) -> ET.Element:
    """Return a redacted deep copy of an EAS or Autodiscover XML tree.

    Only the values of known protocol elements are kept. Message content becomes a length
    placeholder, PolicyKey and every other value (including elements this tool does not know)
    become a per-run token, so new or unexpected elements are masked by default.
    """
    clone = copy.deepcopy(root)
    for elem in clone.iter():
        if not isinstance(elem.tag, str) or len(elem) or not elem.text:
            continue
        ns, local = _split(elem.tag)
        text = elem.text
        if (ns, local) in CONTENT_ELEMENTS:
            _replace_content(elem, text)
        elif local in _SECRET_LOCAL:
            elem.text = token(text, "policykey")
        elif _keep(ns, local) or (_SMALL_NUMBER.fullmatch(text.strip()) and ns not in ("Contacts", "Contacts2", "GAL")):
            continue
        else:
            elem.text = token(text)
    return clone


def mask_url(url: str | None) -> str | None:
    """Mask credentials, the User parameter and base64 query values in an ActiveSync URL."""
    if not url:
        return url
    from .errors import EASProbeError
    from .query import parse_query

    parts = urlsplit(redact_url(url) or url)
    query = parts.query
    if query and not any(p.startswith("Cmd=") for p in query.split("&")):
        # Base64 query value ([MS-ASHTTP] 2.2.1.1.1.1): it embeds the user name and PolicyKey.
        try:
            q = parse_query(query)
            query = (
                f"[base64 query: Cmd={q.command} DeviceId={q.device_id} DeviceType={q.device_type} "
                f"Version={q.protocol_version} PolicyKey={'present' if q.policy_key is not None else 'none'}"
                + (f" User={token(q.user, 'user')}" if q.user else "")
                + "]"
            )
        except EASProbeError:
            query = "[unparsed query]"
    else:
        query = _USER_PARAM_RE.sub(lambda m: m.group(1) + token(m.group(2), "user"), "?" + query)[1:] if query else ""
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))


def mask_identity(info: dict[str, object]) -> dict[str, object]:
    """Certificate details for evidence: identifying fields (names, serial number, fingerprints) become
    tokens; validity, key type, EKU and key storage are kept."""
    out = dict(info)
    for key in ("subject", "issuer", "serial", "thumbprint", "sha256"):
        if out.get(key):
            out[key] = token(str(out[key]), "cert")
    sans = out.get("subject_alt_names")
    if isinstance(sans, list):
        out["subject_alt_names"] = [token(str(v), "cert") for v in sans]
    return out


# --- console and --json output ----------------------------------------------------------------


def console_url(url: str | None, mode: MaskMode) -> str | None:
    return mask_url(url) if mode == "mask" else redact_url(url)


def console_headers(headers: list[tuple[str, str]], mode: MaskMode) -> list[tuple[str, str]]:
    if mode == "mask":
        return mask_headers(headers)
    return [(k, mask_secret_header(k, v)) for k, v in headers]


def console_text(text: str, mode: MaskMode) -> str:
    return mask_text(text) if mode == "mask" else mask_secret_text(text)


def console_xml(root: ET.Element, mode: MaskMode) -> ET.Element:
    if mode == "mask":
        return mask_xml(root)
    if mode == "analysis":
        return mask_content_xml(root)
    return root


def console_value(value: str | None, mode: MaskMode, kind: str = "pii") -> str | None:
    """A user name, address or similar value: a token with --mask, otherwise shown."""
    return token(value, kind) if mode == "mask" and value else value


def xml_label(mode: MaskMode) -> str:
    return {"mask": "masked", "analysis": "content masked", "unmask": "unmasked"}[mode]


def headers_label(mode: MaskMode) -> str:
    return "masked" if mode == "mask" else "credentials masked"
