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

#: Child order of settings:DeviceInformation/Set in the Settings request schema ([MS-ASCMD] 6.39).
DEVICE_INFORMATION_FIELDS = (
    "Model",
    "IMEI",
    "FriendlyName",
    "OS",
    "OSLanguage",
    "PhoneNumber",
    "UserAgent",
    "MobileOperator",
)


def build_initial(version: str, device_info: dict[str, str] | None) -> ET.Element:
    """Initial request ([MS-ASPROV] 3.1.5.1.1).

    ``settings:DeviceInformation`` is optional but only defined for 14.1, 16.0
    and 16.1 ([MS-ASPROV] 2.2.2.53); servers can insist on it (Status 165).
    """
    root = E("Provision", "Provision")
    if version in ("14.1", "16.0", "16.1"):
        info = dict(device_info or {})
        info.setdefault("Model", "EASProbe")
        set_elem = E("Settings", "Set")
        for key in DEVICE_INFORMATION_FIELDS:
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


def _int(value: object) -> int | None:
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return int(value)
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


#: Meaning of each EASProvisionDoc setting, with its [MS-ASPROV] section.
POLICY_INFO: dict[str, tuple[str, str]] = {
    "AllowBluetooth": ("2.2.2.2", "Bluetooth: 0 disabled, 1 hands-free only, 2 allowed"),
    "AllowBrowser": ("2.2.2.3", "Web browser allowed (0 no, 1 yes)"),
    "AllowCamera": ("2.2.2.4", "Camera allowed (0 no, 1 yes)"),
    "AllowConsumerEmail": ("2.2.2.5", "Personal e-mail accounts allowed (0 no, 1 yes)"),
    "AllowDesktopSync": ("2.2.2.6", "Desktop ActiveSync allowed (0 no, 1 yes)"),
    "AllowHTMLEmail": ("2.2.2.7", "HTML e-mail allowed (0 no, 1 yes)"),
    "AllowInternetSharing": ("2.2.2.8", "Internet sharing allowed (0 no, 1 yes)"),
    "AllowIrDA": ("2.2.2.9", "IrDA allowed (0 no, 1 yes)"),
    "AllowPOPIMAPEmail": ("2.2.2.10", "POP/IMAP e-mail allowed (0 no, 1 yes)"),
    "AllowRemoteDesktop": ("2.2.2.11", "Remote Desktop allowed (0 no, 1 yes)"),
    "AllowSimpleDevicePassword": ("2.2.2.12", "Simple passwords such as 1111 allowed (0 no, 1 yes)"),
    "AllowSMIMEEncryptionAlgorithmNegotiation": ("2.2.2.13", "S/MIME algorithm negotiation (0 none, 1 strong, 2 any)"),
    "AllowSMIMESoftCerts": ("2.2.2.14", "S/MIME soft certificates allowed (0 no, 1 yes)"),
    "AllowStorageCard": ("2.2.2.15", "Storage card allowed (0 no, 1 yes)"),
    "AllowTextMessaging": ("2.2.2.16", "Text messaging allowed (0 no, 1 yes)"),
    "AllowUnsignedApplications": ("2.2.2.17", "Unsigned applications allowed (0 no, 1 yes)"),
    "AllowUnsignedInstallationPackages": ("2.2.2.18", "Unsigned install packages allowed (0 no, 1 yes)"),
    "AllowWiFi": ("2.2.2.19", "Wi-Fi allowed (0 no, 1 yes)"),
    "AlphanumericDevicePasswordRequired": ("2.2.2.20", "Alphanumeric password required (0 no, 1 yes)"),
    "ApprovedApplicationList": ("2.2.2.22", "Allow-list of in-memory applications"),
    "AttachmentsEnabled": ("2.2.2.23", "Attachment download allowed (0 no, 1 yes)"),
    "DevicePasswordEnabled": ("2.2.2.25", "Device password required (0 no, 1 yes)"),
    "DevicePasswordExpiration": ("2.2.2.26", "Password expiry in days (empty or 0: none)"),
    "DevicePasswordHistory": ("2.2.2.27", "Previous passwords that cannot be reused (0: none)"),
    "MaxAttachmentSize": ("2.2.2.30", "Maximum attachment size in bytes (empty: no limit)"),
    "MaxCalendarAgeFilter": ("2.2.2.31", "Calendar sync window (0 all, 4 2 weeks ... 7 6 months)"),
    "MaxDevicePasswordFailedAttempts": ("2.2.2.32", "Failed unlocks before wipe or lockout (empty: none)"),
    "MaxEmailAgeFilter": ("2.2.2.33", "E-mail sync window (0 all, 1 1 day ... 5 1 month)"),
    "MaxEmailBodyTruncationSize": ("2.2.2.34", "Plain text body truncation (-1 none, 0 headers only)"),
    "MaxEmailHTMLBodyTruncationSize": ("2.2.2.35", "HTML body truncation (-1 none, 0 headers only)"),
    "MaxInactivityTimeDeviceLock": ("2.2.2.36", "Seconds of inactivity before the device locks (>=9999: none)"),
    "MinDevicePasswordComplexCharacters": ("2.2.2.37", "Character groups required in the password (1-4)"),
    "MinDevicePasswordLength": ("2.2.2.38", "Minimum password length (empty or 1: none)"),
    "PasswordRecoveryEnabled": ("2.2.2.39", "Server can store a recovery password (0 no, 1 yes)"),
    "RequireDeviceEncryption": ("2.2.2.46", "Device encryption required (0 no, 1 yes)"),
    "RequireEncryptedSMIMEMessages": ("2.2.2.47", "S/MIME encryption required (0 no, 1 yes)"),
    "RequireEncryptionSMIMEAlgorithm": ("2.2.2.48", "S/MIME encryption algorithm (0 3DES, 1 DES, 2-4 RC2)"),
    "RequireManualSyncWhenRoaming": ("2.2.2.49", "Manual sync while roaming required (0 no, 1 yes)"),
    "RequireSignedSMIMEAlgorithm": ("2.2.2.50", "S/MIME signing algorithm (0 SHA1, 1 MD5)"),
    "RequireSignedSMIMEMessages": ("2.2.2.51", "S/MIME signing required (0 no, 1 yes)"),
    "RequireStorageCardEncryption": ("2.2.2.52", "Storage card encryption required (0 no, 1 yes)"),
    "UnapprovedInROMApplicationList": ("2.2.2.55", "Deny-list of in-ROM applications"),
}


@dataclass
class Assessment:
    name: str
    value: object
    verdict: str
    reason: str

    @property
    def meaning(self) -> str:
        return POLICY_INFO.get(self.name, ("", "Unknown setting"))[1]

    @property
    def section(self) -> str | None:
        info = POLICY_INFO.get(self.name)
        return f"[MS-ASPROV] {info[0]}" if info else None

    def as_dict(self) -> dict[str, object]:
        return {**self.__dict__, "meaning": self.meaning, "section": self.section}


# Restrictions a mobile device enforces on itself. [MS-ASPROV] lets a client ignore a
# setting for a capability it does not have, but the host running this tool may have
# that capability and nothing restricts it, so a value of 0 is reported as unmet.
_DEVICE_ALLOW_FLAGS = {
    "AllowStorageCard",
    "AllowCamera",
    "AllowUnsignedApplications",
    "AllowUnsignedInstallationPackages",
    "AllowWiFi",
    "AllowTextMessaging",
    "AllowPOPIMAPEmail",
    "AllowIrDA",
    "AllowDesktopSync",
    "AllowBrowser",
    "AllowConsumerEmail",
    "AllowRemoteDesktop",
    "AllowInternetSharing",
}
# Password requirements, ignored when DevicePasswordEnabled is 0 or absent ([MS-ASPROV] 3.1.5.1.1.1).
_PASSWORD_REQUIREMENTS = {
    "AllowSimpleDevicePassword",
    "AlphanumericDevicePasswordRequired",
    "DevicePasswordExpiration",
    "DevicePasswordHistory",
    "MaxDevicePasswordFailedAttempts",
    "MinDevicePasswordComplexCharacters",
    "MinDevicePasswordLength",
}
_SMIME_OPTIONS = {
    "RequireSignedSMIMEAlgorithm",
    "RequireEncryptionSMIMEAlgorithm",
    "AllowSMIMEEncryptionAlgorithmNegotiation",
    "AllowSMIMESoftCerts",
}


def _password_setting_active(name: str, value: object) -> bool:
    v = _int(value)
    if value in ("", None):
        return False
    if name == "AllowSimpleDevicePassword":
        return v == 0
    if name == "AlphanumericDevicePasswordRequired":
        return v == 1
    if name == "MinDevicePasswordLength":
        return v is not None and v > 1
    return v is not None and v > 0


def assess_one(name: str, value: object, *, password_required: bool) -> Assessment:
    v = _int(value)
    empty = value in ("", None) or value == []
    if name == "DevicePasswordEnabled":
        if v == 1:
            return Assessment(name, value, UNMET, "EASProbe cannot require a device or application password")
        return Assessment(name, value, SATISFIED, "No device password required")
    if name in _PASSWORD_REQUIREMENTS:
        if not password_required:
            return Assessment(name, value, NOT_APPLICABLE, "Ignored: DevicePasswordEnabled is not 1 (3.1.5.1.1.1)")
        if not _password_setting_active(name, value):
            return Assessment(name, value, SATISFIED, "No requirement set")
        return Assessment(name, value, UNMET, "Password requirement; EASProbe has no device password")
    if name == "PasswordRecoveryEnabled":
        return Assessment(name, value, INFO, "Server capability, not a client requirement")
    if name == "MaxInactivityTimeDeviceLock":
        if empty or (v is not None and v >= 9999):
            return Assessment(name, value, SATISFIED, "No inactivity lock required")
        return Assessment(name, value, UNMET, "EASProbe cannot lock the device after inactivity")
    if name in ("RequireDeviceEncryption", "RequireStorageCardEncryption"):
        if v == 1:
            return Assessment(name, value, UNMET, "EASProbe does not encrypt data it stores (state, evidence)")
        return Assessment(name, value, SATISFIED, "Not required")
    if name in ("RequireSignedSMIMEMessages", "RequireEncryptedSMIMEMessages"):
        if v == 1:
            return Assessment(name, value, UNMET, "EASProbe sends unsigned, unencrypted MIME")
        return Assessment(name, value, SATISFIED, "Not required")
    if name in _SMIME_OPTIONS:
        return Assessment(name, value, NOT_APPLICABLE, "S/MIME option; EASProbe does not use S/MIME")
    if name == "AllowBluetooth":
        if v is not None and v < 2:
            return Assessment(name, value, UNMET, "Bluetooth restriction is not enforced on this host")
        return Assessment(name, value, SATISFIED, "Allowed")
    if name in _DEVICE_ALLOW_FLAGS:
        if v == 0:
            return Assessment(name, value, UNMET, "Device restriction is not enforced on this host")
        return Assessment(name, value, SATISFIED, "Allowed")
    if name == "AllowHTMLEmail":
        if v == 0:
            return Assessment(name, value, UNMET, "EASProbe can request HTML bodies (--body-type html)")
        return Assessment(name, value, SATISFIED, "Allowed")
    if name == "AttachmentsEnabled":
        if v == 0:
            return Assessment(name, value, UNMET, "EASProbe does not block attachment downloads")
        return Assessment(name, value, SATISFIED, "Allowed")
    if name == "MaxAttachmentSize":
        if empty:
            return Assessment(name, value, SATISFIED, "No limit")
        return Assessment(name, value, UNMET, "Attachment size limit is not enforced")
    if name in ("MaxCalendarAgeFilter", "MaxEmailAgeFilter"):
        if empty or v == 0:
            return Assessment(name, value, SATISFIED, "No limit")
        return Assessment(name, value, UNMET, "Sync window limit is not enforced automatically")
    if name in ("MaxEmailBodyTruncationSize", "MaxEmailHTMLBodyTruncationSize"):
        if empty or v == -1:
            return Assessment(name, value, SATISFIED, "No truncation required")
        return Assessment(name, value, UNMET, "Body truncation limit is not enforced automatically")
    if name == "RequireManualSyncWhenRoaming":
        return Assessment(name, value, SATISFIED, "EASProbe only synchronises when run manually")
    if name in ("ApprovedApplicationList", "UnapprovedInROMApplicationList"):
        if empty:
            return Assessment(name, value, SATISFIED, "Empty list")
        return Assessment(name, value, UNMET, "Application allow/deny lists cannot be enforced")
    return Assessment(name, value, UNMET, "Unknown setting; compliance cannot be assessed")


def assess_policy(settings: dict[str, object]) -> list[Assessment]:
    password_required = _int(settings.get("DevicePasswordEnabled")) == 1
    return [assess_one(name, value, password_required=password_required) for name, value in settings.items()]


def honest_ack_status(assessments: list[Assessment]) -> int:
    return ACK_NOT_APPLIED if any(a.verdict == UNMET for a in assessments) else ACK_SUCCESS


@dataclass
class AcknowledgementReview:
    observed: list[str]
    server_behaviour: str
    possible_configuration: list[str]
    administrator_checks: list[str]
    next_step: str

    def as_dict(self) -> dict[str, object]:
        return dict(self.__dict__)


def not_applied_but_accepted() -> AcknowledgementReview:
    """Describe a final PolicyKey issued after a Status 3 (policy not applied) acknowledgement.

    This is not by itself a misconfiguration: Exchange's AllowNonProvisionableDevices
    policy setting defaults to $true and admits devices that cannot apply the policy.
    """
    return AcknowledgementReview(
        observed=[
            "Acknowledgement sent with Policy Status 3 (the client did not apply the policy, [MS-ASPROV] 2.2.2.54.1)",
            "Response: Provision Status 1 with a final PolicyKey",
        ],
        server_behaviour="The server completed provisioning for a client that reported it did not apply the policy. "
        "Whether mailbox commands are accepted with this key has not been tested.",
        possible_configuration=[
            "The mobile device mailbox policy allows non-provisionable devices "
            "(AllowNonProvisionableDevices, $true by default)",
            "Access for this device is decided by another rule or a separate device management system",
        ],
        administrator_checks=[
            "Which policy applies to the user: Get-CASMailbox <user> | Format-List ActiveSyncMailboxPolicy",
            "Its setting: Get-MobileDeviceMailboxPolicy <policy> | Format-List AllowNonProvisionableDevices",
            "Whether admitting devices that cannot apply the policy is intended",
        ],
        next_step="Run 'easprobe folders' to see whether mailbox commands are accepted",
    )
