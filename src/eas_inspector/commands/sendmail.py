"""SendMail command ([MS-ASCMD] 2.2.1.17), protocol versions 14.0 and later.

For 14.0/14.1/16.0/16.1 the request body is WBXML with ComposeMail:ClientId,
SaveInSentItems and Mime (sent as opaque data). Versions 2.5-12.1 (raw
``message/rfc822`` body) are not supported by this tool.
"""

from __future__ import annotations

import secrets
import xml.etree.ElementTree as ET
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from ..errors import UsageError
from . import E

NS = "ComposeMail"
MAX_RECIPIENTS = 5
MAX_BODY_CHARS = 10_000


def build_mime(*, to: list[str], subject: str, body: str, sender: str | None = None) -> bytes:
    if not to:
        raise UsageError("At least one --to recipient is required")
    if len(to) > MAX_RECIPIENTS:
        raise UsageError(f"At most {MAX_RECIPIENTS} recipients per message (no bulk sending)")
    for addr in to:
        if "@" not in addr or any(c in addr for c in "\r\n,;<>"):
            raise UsageError(f"Invalid recipient address {addr!r}")
    if len(body) > MAX_BODY_CHARS:
        raise UsageError(f"Body too long (max {MAX_BODY_CHARS} characters)")
    msg = EmailMessage()
    if sender:
        # Exchange replaces From with the authenticated user's primary address ([MS-ASCMD] 2.2.1.17).
        msg["From"] = sender
    msg["To"] = ", ".join(to)
    msg["Subject"] = subject
    msg["Date"] = formatdate(localtime=False, usegmt=True)
    msg["Message-ID"] = make_msgid(domain="eas-inspector.invalid")
    msg["X-Mailer"] = "EAS-Inspector"
    msg.set_content(body)
    return msg.as_bytes(policy=msg.policy.clone(linesep="\r\n"))


def new_client_id() -> str:
    return secrets.token_hex(16)


def build(mime: bytes, *, version: str, save_in_sent: bool = True, client_id: str | None = None) -> ET.Element:
    if version not in ("14.0", "14.1", "16.0", "16.1"):
        raise UsageError(f"SendMail for protocol version {version} (message/rfc822 body) is not implemented")
    root = E(NS, "SendMail", None, E(NS, "ClientId", client_id or new_client_id()))
    if save_in_sent:
        root.append(E(NS, "SaveInSentItems"))
    mime_elem = E(NS, "Mime", mime.decode("utf-8"))
    root.append(mime_elem)
    return root
