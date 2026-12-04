"""Provision command ([MS-ASPROV], [MS-ASCMD] 2.2.1.14).

This tool is not a mobile device and cannot enforce device policies
(device passwords, storage encryption, camera restrictions, ...). The
policy received from the server is therefore *assessed*, and the
acknowledgement Status sent back is chosen truthfully:

* ``1`` (Success) is sent **only** when the policy contains no requirement
  that this client fails to meet.
* otherwise ``3`` ("The client did not apply the policy at all",
  [MS-ASPROV] 2.2.2.54.1) is sent, and only if the user asked for an
  acknowledgement.

The tool never claims compliance it does not have, never claims third-party
management (Status 4) and never acknowledges remote wipe directives.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from . import E, child_text, local

POLICY_TYPE_WBXML = "MS-EAS-Provisioning-WBXML"

ACK_SUCCESS = 1
ACK_NOT_APPLIED = 3

UNMET = "unmet"
SATISFIED = "satisfied"
NOT_APPLICABLE = "not-applicable"
INFO = "informational"


def build_initial(version: str, device_info: dict[str, str] | None) -> ET.Element:
    """Initial request ([MS-ASPROV] 3.1.5.1.1).

    ``settings:DeviceInformation`` MUST be sent for 14.1/16.0/16.1 and MUST NOT
    be sent for 14.0 and earlier ([MS-ASPROV] 2.2.2.53).
    """
    root = E("Provision", "Provision")
    if version in ("14.1", "16.0", "16.1"):
        info = dict(device_info or {})
        info.setdefault("Model", "EAS Inspector")
        set_elem = E("Settings", "Set")
        for key in ("Model", "IMEI", "FriendlyName", "OS", "OSLanguage", "PhoneNumber", "MobileOperator", "UserAgent"):
            if info.get(key):
                set_elem.append(E("Settings", key, info[key]))
        root.append(E("Settings", "DeviceInformation", None, set_elem))
    root.append(
        E(
            "Provision",
            "Policies",
            None,
            E("Provision", "Policy", None, E("Provision", "PolicyType", POLICY_TYPE_WBXML)),
        )
    )
    return root


def build_acknowledgement(temporary_policy_key: str, status: int) -> ET.Element:
    """Acknowledgement request ([MS-ASPROV] 3.1.5.1.2.1)."""
    if status not in (ACK_SUCCESS, ACK_NOT_APPLIED):
        raise ValueError("Only acknowledgement status 1 or 3 is supported by this tool")
    return E(
        "Provision",
        "Provision",
        None,
        E(
            "Provision",
            "Policies",
            None,
            E(
                "Provision",
                "Policy",
                None,
                E("Provision", "PolicyType", POLICY_TYPE_WBXML),
                E("Provision", "PolicyKey", temporary_policy_key),
                E("Provision", "Status", str(status)),
            ),
        ),
    )


@dataclass
class PolicyInfo:
    policy_type: str | None
    status: int | None
    policy_key: str | None
    settings: dict[str, object] = field(default_factory=dict)


@dataclass
class ProvisionResponse:
    status: int | None
    device_information_status: int | None
    policies: list[PolicyInfo]
    remote_wipe: bool
    account_only_remote_wipe: bool


def _int(text: str | None) -> int | None:
    try:
        return int(text) if text is not None and text.strip() != "" else None
    except ValueError:
        return None


def parse_response(root: ET.Element | None) -> ProvisionResponse:
    if root is None:
        return ProvisionResponse(None, None, [], False, False)
    status = _int(child_text(root, "Provision", "Status"))
    di = root.find("{Settings}DeviceInformation")
    di_status = _int(child_text(di, "Settings", "Status")) if di is not None else None
    policies = []
    for pol in root.findall("{Provision}Policies/{Provision}Policy"):
        info = PolicyInfo(
            policy_type=(child_text(pol, "Provision", "PolicyType") or "").strip() or None,
            status=_int(child_text(pol, "Provision", "Status")),
            policy_key=(child_text(pol, "Provision", "PolicyKey") or "").strip() or None,
        )
        doc = pol.find("{Provision}Data/{Provision}EASProvisionDoc")
        if doc is not None:
            for item in doc:
                name = local(item)
                if len(item):
                    info.settings[name] = [(c.text or "").strip() for c in item.iter() if c is not item and not len(c)]
                else:
                    info.settings[name] = (item.text or "").strip()
        policies.append(info)
    return ProvisionResponse(
        status=status,
        device_information_status=di_status,
        policies=policies,
        remote_wipe=root.find("{Provision}RemoteWipe") is not None,
        account_only_remote_wipe=root.find("{Provision}AccountOnlyRemoteWipe") is not None,
    )


# ---------------------------------------------------------------------------
# Policy assessment
# ---------------------------------------------------------------------------


@dataclass
class Assessment:
    name: str
    value: object
    verdict: str
    reason: str


# Device-level restrictions: a value of 0 ("not allowed") must be enforced on the device.
_DEVICE_ALLOW_FLAGS = {
    "AllowStorageCard": "removable storage restriction",
    "AllowCamera": "camera restriction",
    "AllowUnsignedApplications": "application signing restriction",
    "AllowUnsignedInstallationPackages": "installation package restriction",
    "AllowWiFi": "Wi-Fi restriction",
    "AllowTextMessaging": "SMS restriction",
    "AllowPOPIMAPEmail": "POP/IMAP restriction",
    "AllowIrDA": "IrDA restriction",
    "AllowDesktopSync": "desktop sync restriction",
    "AllowBrowser": "browser restriction",
    "AllowConsumerEmail": "consumer e-mail restriction",
    "AllowRemoteDesktop": "remote desktop restriction",
    "AllowInternetSharing": "Internet sharing restriction",
}
_PASSWORD_DEPENDENT = {
    "AlphanumericDevicePasswordRequired",
    "MinDevicePasswordLength",
    "MinDevicePasswordComplexCharacters",
    "DevicePasswordExpiration",
    "DevicePasswordHistory",
    "MaxDevicePasswordFailedAttempts",
    "AllowSimpleDevicePassword",
    "PasswordRecoveryEnabled",
    "MaxInactivityTimeDeviceLock",
}
_CONTENT_LIMITS = {
    "MaxAttachmentSize": "attachment size limit",
    "MaxCalendarAgeFilter": "calendar age filter",
    "MaxEmailAgeFilter": "e-mail age filter",
    "MaxEmailBodyTruncationSize": "plain text body truncation limit",
    "MaxEmailHTMLBodyTruncationSize": "HTML body truncation limit",
}
_NOT_APPLICABLE = {
    "RequireSignedSMIMEAlgorithm": "S/MIME algorithm choice; this tool does not use S/MIME",
    "RequireEncryptionSMIMEAlgorithm": "S/MIME algorithm choice; this tool does not use S/MIME",
    "AllowSMIMEEncryptionAlgorithmNegotiation": "S/MIME negotiation; this tool does not use S/MIME",
    "AllowSMIMESoftCerts": "S/MIME soft certificates; this tool does not use S/MIME",
}


def _flag(value: object) -> int | None:
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return int(value)
    return None


def assess_policy(settings: dict[str, object]) -> list[Assessment]:
    """Classify each policy setting from this tool's point of view."""
    out: list[Assessment] = []
    pw_enabled = _flag(settings.get("DevicePasswordEnabled")) == 1
    for name, value in settings.items():
        v = _flag(value)
        if name == "DevicePasswordEnabled":
            if v == 1:
                out.append(
                    Assessment(
                        name, value, UNMET, "Device password required; this tool cannot enforce a device password"
                    )
                )
            else:
                out.append(Assessment(name, value, SATISFIED, "No device password required"))
        elif name in _PASSWORD_DEPENDENT:
            if pw_enabled and value not in ("", None):
                out.append(Assessment(name, value, UNMET, "Password/lock requirement; cannot be enforced by this tool"))
            else:
                out.append(Assessment(name, value, NOT_APPLICABLE, "Only relevant when a device password is required"))
        elif name in ("RequireDeviceEncryption", "RequireStorageCardEncryption"):
            if v == 1:
                out.append(
                    Assessment(name, value, UNMET, "Storage encryption required; this tool does not encrypt local data")
                )
            else:
                out.append(Assessment(name, value, SATISFIED, "Not required"))
        elif name in ("RequireSignedSMIMEMessages", "RequireEncryptedSMIMEMessages"):
            if v == 1:
                out.append(
                    Assessment(
                        name,
                        value,
                        UNMET,
                        "S/MIME required for outgoing mail; this tool sends unsigned/unencrypted MIME",
                    )
                )
            else:
                out.append(Assessment(name, value, SATISFIED, "Not required"))
        elif name == "AllowBluetooth":
            if v is not None and v < 2:
                out.append(Assessment(name, value, UNMET, "Bluetooth restriction must be enforced on the device"))
            else:
                out.append(Assessment(name, value, SATISFIED, "Bluetooth allowed"))
        elif name in _DEVICE_ALLOW_FLAGS:
            if v == 0:
                out.append(
                    Assessment(
                        name,
                        value,
                        UNMET,
                        f"Device-level {_DEVICE_ALLOW_FLAGS[name]}; cannot be enforced on the host running this tool",
                    )
                )
            else:
                out.append(Assessment(name, value, SATISFIED, "Allowed"))
        elif name == "AllowHTMLEmail":
            if v == 0:
                out.append(
                    Assessment(name, value, UNMET, "HTML e-mail disallowed; this tool does not filter HTML bodies")
                )
            else:
                out.append(Assessment(name, value, SATISFIED, "Allowed"))
        elif name == "AttachmentsEnabled":
            if v == 0:
                out.append(
                    Assessment(
                        name,
                        value,
                        UNMET,
                        "Attachments disallowed; this tool does not block attachment download requests",
                    )
                )
            else:
                out.append(Assessment(name, value, SATISFIED, "Allowed"))
        elif name in _CONTENT_LIMITS:
            if value in ("", None) or v in (0, -1):
                out.append(Assessment(name, value, SATISFIED, "No limit set"))
            else:
                out.append(
                    Assessment(
                        name, value, UNMET, f"{_CONTENT_LIMITS[name]} is not enforced automatically by this tool"
                    )
                )
        elif name == "RequireManualSyncWhenRoaming":
            out.append(Assessment(name, value, SATISFIED, "This tool never synchronises automatically"))
        elif name in ("ApprovedApplicationList", "UnapprovedInROMApplicationList"):
            if value:
                out.append(
                    Assessment(name, value, UNMET, "Application allow/deny lists cannot be enforced by this tool")
                )
            else:
                out.append(Assessment(name, value, SATISFIED, "Empty list"))
        elif name in _NOT_APPLICABLE:
            out.append(Assessment(name, value, NOT_APPLICABLE, _NOT_APPLICABLE[name]))
        else:
            out.append(Assessment(name, value, UNMET, "Unknown policy setting; compliance cannot be assessed"))
    return out


def honest_ack_status(assessments: list[Assessment]) -> int:
    return ACK_NOT_APPLIED if any(a.verdict == UNMET for a in assessments) else ACK_SUCCESS
