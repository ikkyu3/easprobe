"""Safety classification of outgoing EAS requests.

Read-only commands are allowed. Requests that change server state require an
explicit confirmation. Destructive operations (deleting items or folders,
emptying folders, acknowledging remote wipe directives) are out of scope for
this release and are always refused.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from .errors import SafetyError

#: POST commands this tool will send at all.
ALLOWED_COMMANDS = {
    "Provision",
    "FolderSync",
    "Sync",
    "Settings",
    "GetItemEstimate",
    "ItemOperations",
    "SendMail",
}

ALLOW = "allow"
CONFIRM = "confirm"
BLOCK = "block"


@dataclass
class SafetyVerdict:
    level: str
    reasons: list[str] = field(default_factory=list)


def _has(root: ET.Element, ns: str, local: str) -> bool:
    return root.find(f".//{{{ns}}}{local}") is not None or root.tag == f"{{{ns}}}{local}"


def classify(command: str, root: ET.Element | None) -> SafetyVerdict:
    if command not in ALLOWED_COMMANDS:
        return SafetyVerdict(
            BLOCK,
            [f"Command {command!r} is not supported by this release (allowed: {', '.join(sorted(ALLOWED_COMMANDS))})"],
        )
    v = SafetyVerdict(ALLOW)
    if root is None:
        if command == "SendMail":
            v.level = CONFIRM
            v.reasons.append("SendMail sends an e-mail message")
        return v

    if command == "Provision" and (
        _has(root, "Provision", "RemoteWipe") or _has(root, "Provision", "AccountOnlyRemoteWipe")
    ):
        return SafetyVerdict(BLOCK, ["Acknowledging a (account-only) remote wipe directive is out of scope"])
    if command == "Sync":
        commands = root.findall(".//{AirSync}Commands")
        for c in commands:
            if c.find("{AirSync}Delete") is not None:
                return SafetyVerdict(BLOCK, ["Sync request deletes items; deletion is out of scope"])
            if c.find("{AirSync}Add") is not None or c.find("{AirSync}Change") is not None:
                v.level = CONFIRM
                v.reasons.append("Sync request adds or changes items on the server")
    if command == "ItemOperations":
        if _has(root, "ItemOperations", "EmptyFolderContents"):
            return SafetyVerdict(BLOCK, ["ItemOperations EmptyFolderContents deletes items; out of scope"])
        if _has(root, "ItemOperations", "Move"):
            v.level = CONFIRM
            v.reasons.append("ItemOperations Move moves items on the server")
    if command == "Settings" and root.find(".//{Settings}Set") is not None:
        v.level = CONFIRM
        v.reasons.append("Settings request changes settings on the server (Set)")
    if command == "SendMail":
        v.level = CONFIRM
        v.reasons.append("SendMail sends an e-mail message")
    return v


def enforce(verdict: SafetyVerdict, *, confirmed: bool) -> None:
    if verdict.level == BLOCK:
        raise SafetyError("; ".join(verdict.reasons))
    if verdict.level == CONFIRM and not confirmed:
        raise SafetyError(
            "This request changes server state: " + "; ".join(verdict.reasons),
            hint="Re-run with --confirm (or answer the interactive prompt) to proceed.",
        )
