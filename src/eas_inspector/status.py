"""EAS Status code interpretation.

HTTP status and EAS command Status are reported separately: an HTTP 200
response can still carry a failing EAS Status element.

Sources:
* [MS-ASCMD] 2.2.2 Common Status Codes (values >= 101)
* [MS-ASCMD] 2.2.3.177.x per-command Status values
* [MS-ASPROV] 2.2.2.54.1 / 2.2.2.54.2 Provision/Policy Status
* [MS-ASHTTP] 2.2.2.1.1 HTTP status codes
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass

COMMON_STATUS: dict[int, tuple[str, str]] = {
    101: ("InvalidContent", "The body of the HTTP request sent by the client is invalid."),
    102: ("InvalidWBXML", "The request contains WBXML but it could not be decoded into XML."),
    103: ("InvalidXML", "The XML provided in the request does not follow the protocol requirements."),
    104: ("InvalidDateTime", "The request contains a timestamp that could not be parsed."),
    105: ("InvalidCombinationOfIDs", "The request contains a combination of parameters that is invalid."),
    106: ("InvalidIDs", "The request contains one or more IDs that could not be parsed into valid values."),
    107: ("InvalidMIME", "The request contains MIME that could not be parsed."),
    108: ("DeviceIdMissingOrInvalid", "The device ID is either missing or has an invalid format."),
    109: ("DeviceTypeMissingOrInvalid", "The device type is either missing or has an invalid format."),
    110: ("ServerError", "The server encountered an unknown error; the device SHOULD NOT retry later."),
    111: ("ServerErrorRetryLater", "The server encountered an unknown error; the device SHOULD retry later."),
    112: ("ActiveDirectoryAccessDenied", "The server does not have access to read/write an object in the directory."),
    113: ("MailboxQuotaExceeded", "The mailbox has reached its size quota."),
    114: ("MailboxServerOffline", "The mailbox server is offline."),
    115: ("SendQuotaExceeded", "The request would exceed the send quota."),
    116: ("MessageRecipientUnresolved", "One of the recipients could not be resolved to an email address."),
    117: ("MessageReplyNotAllowed", "The mailbox server will not allow a reply of this message."),
    118: ("MessagePreviouslySent", "The message was already sent (ClientId reused)."),
    119: ("MessageHasNoRecipient", "The message being sent contains no recipient."),
    120: ("MailSubmissionFailed", "The server failed to submit the message for delivery."),
    121: ("MessageReplyFailed", "The server failed to create a reply message."),
    122: ("AttachmentIsTooLarge", "The attachment is too large to be processed by this request."),
    123: ("UserHasNoMailbox", "A mailbox could not be found for the user."),
    124: ("UserCannotBeAnonymous", "The request was sent without credentials."),
    125: ("UserPrincipalCouldNotBeFound", "The user was not found in the directory service."),
    126: ("UserDisabledForSync", "The user is not allowed to use ActiveSync."),
    127: ("UserOnNewMailboxCannotSync", "The server is configured to prevent users from syncing."),
    128: ("UserOnLegacyMailboxCannotSync", "The server prevents users on legacy servers from syncing."),
    129: ("DeviceIsBlockedForThisUser", "The user is configured to allow only some devices to sync."),
    130: ("AccessDenied", "The user is not allowed to perform that request."),
    131: ("AccountDisabled", "The user's account is disabled."),
    132: ("SyncStateNotFound", "The server's sync state data for the client was missing."),
    133: ("SyncStateLocked", "The server's sync state data for the client is locked."),
    134: ("SyncStateCorrupt", "The server's sync state data for the client appears corrupt."),
    135: ("SyncStateAlreadyExists", "The server's sync state data already exists."),
    136: ("SyncStateVersionInvalid", "The version of the server's sync state data is invalid."),
    137: ("CommandNotSupported", "The command is not supported by this server."),
    138: ("VersionNotSupported", "The command is not supported in the protocol version specified."),
    139: ("DeviceNotFullyProvisionable", "The device cannot fully comply with the policy ([MS-ASPROV] 3.1.5.2)."),
    140: ("RemoteWipeRequested", "A remote wipe was requested."),
    141: ("LegacyDeviceOnStrictPolicy", "A policy is in place but the device is not provisionable."),
    142: ("DeviceNotProvisioned", "There is a policy in place; the device needs to provision."),
    143: ("PolicyRefresh", "The policy is configured to be refreshed; the device needs to re-provision."),
    144: ("InvalidPolicyKey", "The device's policy key is invalid; the device needs to re-provision."),
    145: ("ExternallyManagedDevicesNotAllowed", "Externally managed devices are not allowed to sync."),
    146: ("NoRecurrenceInCalendar", "Tried to forward an occurrence of a meeting that has no recurrence."),
    147: ("UnexpectedItemClass", "The request tried to operate on a type of item unknown to the server."),
    148: ("RemoteServerHasNoSSL", "The request needs to be proxied to a server without SSL."),
    149: ("InvalidStoredRequest", "The stored previous request could not be re-executed."),
    150: ("ItemNotFound", "The ItemId/InstanceId could not be found in the mailbox."),
    151: ("TooManyFolders", "The mailbox contains too many folders."),
    152: ("NoFoldersFound", "The mailbox contains no folders."),
    153: ("ItemsLostAfterMove", "Items could not be found after moving them."),
    154: ("FailureInMoveOperation", "The mailbox server returned an unknown error while moving items."),
    155: ("MoveCommandDisallowedForNonPersistentMoveAction", "ItemOperations Move is missing MoveAlways."),
    156: ("MoveCommandInvalidDestinationFolder", "The destination folder for the move is invalid."),
    160: ("AvailabilityTooManyRecipients", "Too many recipients for an availability request."),
    161: ("AvailabilityDLLimitReached", "Distribution list larger than the availability service limit."),
    162: ("AvailabilityTransientFailure", "Availability service request failed with a transient error."),
    163: ("AvailabilityFailure", "Availability service request failed."),
    164: ("BodyPartPreferenceTypeNotSupported", "The BodyPartPreference Type is not supported."),
    165: ("DeviceInformationRequired", "DeviceInformation is required in the Provision request."),
    166: ("InvalidAccountId", "The AccountId value is not valid."),
    167: ("AccountSendDisabled", "The AccountId does not support sending email."),
    168: ("IRM_FeatureDisabled", "Information Rights Management is disabled."),
    169: ("IRM_TransientError", "Information Rights Management transient error."),
    170: ("IRM_PermanentError", "Information Rights Management permanent error."),
    171: ("IRM_InvalidTemplateID", "The Template ID value is not valid."),
    172: ("IRM_OperationNotPermitted", "IRM does not support the specified operation."),
    173: ("NoPicture", "The user does not have a contact photo."),
    174: ("PictureTooLarge", "The contact photo exceeds the size limit."),
    175: ("PictureLimitReached", "The number of contact photos exceeds the limit."),
    176: ("BodyPart_ConversationTooLarge", "The conversation is too large to compute body parts."),
    177: ("MaximumDevicesReached", "The user's account has too many device partnerships."),
    178: ("InvalidMimeBodyCombination", "SmartForward combined disallowed elements."),
    179: ("InvalidSmartForwardParameters", "Forwardees or Body in SmartForward could not be parsed."),
    183: ("InvalidRecipients", "A draft email has no recipients or an invalid SMTP address."),
    184: ("OneOrMoreExceptionsFailed", "The server failed to save all calendar exceptions."),
}

#: Status codes that mean the client must (re-)provision.
PROVISIONING_STATUSES = {139, 140, 141, 142, 143, 144, 145}

# Per-namespace command status tables ([MS-ASCMD] 2.2.3.177.x).
_FOLDERSYNC = {
    1: "Success.",
    6: "An error occurred on the server.",
    9: "Synchronization key mismatch or invalid synchronization key.",
    10: "Incorrectly formatted request.",
    11: "An unknown error occurred.",
    12: "Code unknown.",
}
_SYNC = {
    1: "Success.",
    3: "Invalid synchronization key.",
    4: "Protocol error.",
    5: "Server error.",
    6: "Error in client/server conversion.",
    7: "Conflict matching the client and server object.",
    8: "Object not found.",
    9: "The Sync command cannot be completed.",
    12: "The folder hierarchy has changed.",
    13: "The Sync command request is not complete.",
    14: "Invalid Wait or HeartbeatInterval value.",
    15: "Invalid Sync command request.",
    16: "Retry.",
}
_GETITEMESTIMATE = {
    1: "Success.",
    2: "A collection was invalid or one of the specified collection IDs was invalid.",
    3: "The synchronization state has not been primed.",
    4: "The specified synchronization key was invalid.",
}
_ITEMOPERATIONS = {
    1: "Success.",
    2: "Protocol error - protocol violation/XML validation error.",
    3: "Server error.",
    4: "Document library access - The specified URI is bad.",
    5: "Document library - Access denied.",
    6: "Document library - The object was not found or access denied.",
    7: "Document library - Failed to connect to the server.",
    8: "The byte-range is invalid or too large.",
    9: "The store is unknown or unsupported.",
    10: "The file is empty.",
    11: "The requested data size is too large.",
    12: "Failed to download file because of input/output (I/O) failure.",
    14: "Mailbox fetch provider - The item failed conversion.",
    15: "Attachment fetch provider - Attachment or attachment ID is invalid.",
    16: "Access to the resource is denied.",
    17: "Partial success.",
    18: "Credentials required.",
    156: "Action not supported (destination folder must be IPF.Note).",
}
_SETTINGS = {
    1: "Success.",
    2: "Protocol error.",
    3: "Access denied.",
    4: "Server unavailable.",
    5: "Invalid arguments.",
    6: "Conflicting arguments.",
    7: "Denied by policy.",
}
_PROVISION = {1: "Success.", 2: "Protocol error.", 3: "General server error."}
_POLICY = {
    1: "Success.",
    2: "There is no policy for this client.",
    3: "Unknown PolicyType value.",
    4: "The policy data on the server is corrupted (possibly tampered with).",
    5: "The client is acknowledging the wrong policy key.",
}
_MOVE = {
    1: "Invalid source collection ID or invalid source Item ID.",
    2: "Invalid destination collection ID.",
    3: "Success.",
    4: "Source and destination collection IDs are the same.",
    5: "Item cannot be moved to more than one item at a time, or the item was locked.",
    7: "Source or destination item was locked.",
}
_PING = {
    1: "The heartbeat interval expired before any changes occurred.",
    2: "Changes occurred in at least one of the monitored folders.",
    3: "The Ping command request omitted required parameters.",
    4: "Syntax error in Ping command request.",
    5: "The specified heartbeat interval is outside the allowed range.",
    6: "The Ping command request exceeded the maximum number of folders to monitor.",
    7: "Folder hierarchy sync required.",
    8: "An error occurred on the server.",
}

# (namespace, parent local name or None) -> (table, success values, source section)
_TABLES: dict[tuple[str, str | None], tuple[dict[int, str], frozenset[int], str]] = {
    ("FolderHierarchy", None): (_FOLDERSYNC, frozenset({1}), "MS-ASCMD 2.2.3.177.5"),
    ("AirSync", None): (_SYNC, frozenset({1}), "MS-ASCMD 2.2.3.177.17"),
    ("GetItemEstimate", None): (_GETITEMESTIMATE, frozenset({1}), "MS-ASCMD 2.2.3.177.7"),
    ("ItemOperations", None): (_ITEMOPERATIONS, frozenset({1}), "MS-ASCMD 2.2.3.177.8"),
    ("Settings", None): (_SETTINGS, frozenset({1}), "MS-ASCMD 2.2.3.177.15"),
    ("Provision", "Provision"): (_PROVISION, frozenset({1}), "MS-ASPROV 2.2.2.54.2"),
    # Policy Status 2 ("no policy for this client") is not a failure: [MS-ASPROV] 3.1.5.2
    # tells the client to stop sending policy information.
    ("Provision", "Policy"): (_POLICY, frozenset({1, 2}), "MS-ASPROV 2.2.2.54.1"),
    ("Move", None): (_MOVE, frozenset({3}), "MS-ASCMD 2.2.3.177.10"),
    ("Ping", None): (_PING, frozenset({1, 2}), "MS-ASCMD 2.2.3.177.11"),
    ("ComposeMail", None): ({}, frozenset(), "MS-ASCMD 2.2.3.177.14"),
}

HTTP_STATUS_MEANINGS: dict[int, str] = {
    200: "OK - the HTTP request succeeded (check the EAS Status in the body separately).",
    400: "Bad Request - malformed request.",
    401: "Unauthorized - authentication required or refused.",
    403: "Forbidden - user not enabled for ActiveSync, or access blocked.",
    404: "Not Found - wrong URI or not an ActiveSync server.",
    449: "Retry after sending a Provision command (legacy, protocol versions before 14.0).",
    451: "Redirect - use the URL in X-MS-Location for subsequent requests.",
    456: "Blocked - the user's account is blocked.",
    457: "Expired Password - the user's password has expired.",
    500: "Internal Server Error.",
    501: "Not Implemented.",
    502: "Proxy Error - the specified server could not be found.",
    503: "Service Unavailable - server busy or client throttled.",
    507: "Insufficient Disk Space - the user's mailbox is full.",
}


@dataclass
class StatusFinding:
    path: str
    namespace: str
    value: int | None
    raw: str
    ok: bool
    name: str | None
    meaning: str
    source: str

    def as_dict(self) -> dict[str, object]:
        return dict(self.__dict__)


def _split(clark: str) -> tuple[str, str]:
    if clark.startswith("{"):
        ns, _, local = clark[1:].partition("}")
        return ns, local
    return "", clark


def interpret(namespace: str, parent: str | None, value: int) -> tuple[bool, str | None, str, str]:
    """Return (ok, symbolic name, meaning, source) for a Status value."""
    if value >= 100 and value in COMMON_STATUS:
        name, meaning = COMMON_STATUS[value]
        ok = False
        source = "MS-ASCMD 2.2.2"
        # ItemOperations uses 156 in its own table.
        if namespace == "ItemOperations" and value == 156:
            return False, name, _ITEMOPERATIONS[156], "MS-ASCMD 2.2.3.177.8"
        return ok, name, meaning, source
    entry = _TABLES.get((namespace, parent)) or _TABLES.get((namespace, None))
    if entry is None:
        return value == 1, None, "Success." if value == 1 else "Unknown status value for this namespace.", "-"
    table, success, source = entry
    meaning = table.get(value, "Status value not listed in the specification for this element.")
    return value in success, None, meaning, source


def analyze(root: ET.Element | None) -> list[StatusFinding]:
    """Collect and interpret every Status element in a decoded response."""
    findings: list[StatusFinding] = []
    if root is None:
        return findings

    def walk(elem: ET.Element, path: str, parent_local: str | None) -> None:
        ns, local = _split(elem.tag)
        here = f"{path}/{local}"
        if local == "Status":
            raw = (elem.text or "").strip()
            try:
                value: int | None = int(raw)
            except ValueError:
                value = None
            if value is None:
                findings.append(StatusFinding(here, ns, None, raw, False, None, "Non-numeric Status value", "-"))
            else:
                ok, name, meaning, source = interpret(ns, parent_local, value)
                findings.append(StatusFinding(here, ns, value, raw, ok, name, meaning, source))
        for child in elem:
            walk(child, here, local)

    walk(root, "", None)
    return findings


def needs_provisioning(findings: list[StatusFinding], http_status: int | None) -> bool:
    if http_status == 449:
        return True
    return any(f.value in PROVISIONING_STATUSES for f in findings)
