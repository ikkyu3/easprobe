"""Redaction of secrets and personal data in headers, URLs, XML and log text.

Redacted values that may need correlation (addresses, names, subjects) are
replaced with a short keyed hash token (``[REDACTED:pii:1a2b3c4d]``) so the
same value maps to the same token within one run, without revealing it.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import re
import secrets
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit, urlunsplit

from .wbxml.codepages import INSPECTOR_NS

_RUN_KEY = secrets.token_bytes(16)

SECRET_HEADERS = {"authorization", "proxy-authorization", "x-ms-credential-service-url"}
COOKIE_HEADERS = {"cookie", "set-cookie"}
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

#: Elements with personal data: replaced with a correlatable hash token.
PII_ELEMENTS: set[tuple[str, str]] = {
    ("Email", "To"),
    ("Email", "Cc"),
    ("Email", "From"),
    ("Email", "ReplyTo"),
    ("Email", "DisplayTo"),
    ("Email", "Subject"),
    ("Email", "ThreadTopic"),
    ("Email", "Organizer"),
    ("Email", "Location"),
    ("Email2", "Sender"),
    ("Email2", "Bcc"),
    ("Email2", "UmCallerID"),
    ("Email2", "UmUserNotes"),
    ("AirSyncBase", "DisplayName"),
    ("AirSyncBase", "Annotation"),
    ("Settings", "SMTPAddress"),
    ("Settings", "PrimarySmtpAddress"),
    ("Settings", "UserDisplayName"),
    ("Settings", "AccountName"),
    ("Settings", "PhoneNumber"),
    ("Settings", "IMEI"),
    ("Calendar", "OrganizerEmail"),
    ("Calendar", "OrganizerName"),
    ("Calendar", "Email"),
    ("Calendar", "Name"),
    ("Calendar", "Subject"),
    ("Calendar", "Location"),
    ("Tasks", "Subject"),
    ("Notes", "Subject"),
    ("GAL", "DisplayName"),
    ("GAL", "EmailAddress"),
    ("GAL", "Phone"),
    ("GAL", "MobilePhone"),
    ("GAL", "HomePhone"),
    ("GAL", "FirstName"),
    ("GAL", "LastName"),
    ("GAL", "Alias"),
    ("ResolveRecipients", "DisplayName"),
    ("ResolveRecipients", "EmailAddress"),
    ("ResolveRecipients", "To"),
    ("Find", "DisplayCc"),
    ("Find", "DisplayBcc"),
    ("ComposeMail", "Name"),
    ("ComposeMail", "Email"),
}
# Every Contacts / Contacts2 element except structural ones is personal data.
_CONTACT_STRUCTURAL = {"Categories", "Children"}

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_AUTH_LINE_RE = re.compile(r"(?im)^((?:proxy-)?authorization:\s*)(\S+)(\s+)?(.*)$")
_COOKIE_LINE_RE = re.compile(r"(?im)^((?:set-)?cookie:\s*)(.*)$")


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


def mask_text(text: str) -> str:
    """Redact Authorization/Cookie header lines and e-mail addresses in free text."""
    text = _AUTH_LINE_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)} [REDACTED]" if m.group(4) else f"{m.group(1)}[REDACTED]", text
    )
    text = _COOKIE_LINE_RE.sub(lambda m: f"{m.group(1)}[REDACTED]", text)
    return _EMAIL_RE.sub(lambda m: token(m.group(0), "email"), text)


def mask_xml(root: ET.Element) -> ET.Element:
    """Return a redacted deep copy of an EAS XML tree."""
    clone = copy.deepcopy(root)
    for elem in clone.iter():
        ns, local = _split(elem.tag)
        key = (ns, local)
        has_children = len(elem) > 0
        if has_children:
            continue
        text = elem.text
        if not text:
            continue
        if key in CONTENT_ELEMENTS:
            n = len(text)
            elem.text = f"[REDACTED content, {n} chars]"
            # The placeholder is plain text, not base64 opaque data any more.
            if f"{{{INSPECTOR_NS}}}opaque" in elem.attrib:
                elem.set(f"{{{INSPECTOR_NS}}}opaque", "text")
        elif key in PII_ELEMENTS or (ns in ("Contacts", "Contacts2") and local not in _CONTACT_STRUCTURAL):
            elem.text = token(text)
        elif _EMAIL_RE.search(text):
            elem.text = _EMAIL_RE.sub(lambda m: token(m.group(0), "email"), text)
    return clone
