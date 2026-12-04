"""Query encoding ([MS-ASHTTP]), status interpretation ([MS-ASCMD]/[MS-ASPROV]), command builders."""

from __future__ import annotations

import base64
import email
import xml.etree.ElementTree as ET
from urllib.parse import unquote

import pytest

from eas_inspector.client import choose_version, parse_csv_header
from eas_inspector.commands import folders, misc, provision, sendmail, sync
from eas_inspector.errors import ProtocolError, UsageError
from eas_inspector.query import EASQuery, build_base64, build_plain, build_query, parse_query
from eas_inspector.session import DeviceState
from eas_inspector.status import analyze, interpret, needs_provisioning
from eas_inspector.wbxml import decode, encode

# [MS-ASHTTP] 4.2 example: base64 encoded query value.
SPEC_B64 = "jAAJBAp2MTQwRGV2aWNlAApTbWFydFBob25l"


def test_base64_spec_vector_parses() -> None:
    q = parse_query(SPEC_B64)
    assert q.encoding == "base64"
    assert q.command == "Sync"
    assert q.protocol_version == "14.0"
    assert q.locale == 0x0409
    assert q.device_id == "v140Device"
    assert q.policy_key is None
    assert q.device_type == "SmartPhone"


def test_base64_spec_vector_rebuilds() -> None:
    q = EASQuery(
        command="Sync",
        user=None,
        device_id="v140Device",
        device_type="SmartPhone",
        protocol_version="14.0",
        encoding="base64",
    )
    assert build_query(q) == SPEC_B64


def test_base64_policy_key_and_user_round_trip() -> None:
    q = EASQuery(
        command="FolderSync",
        user="user@example.test",
        device_id="ABC123",
        device_type="T",
        protocol_version="16.1",
        policy_key=3_000_000_001,
        encoding="base64",
    )
    raw = base64.b64decode(unquote(build_base64(q)))
    assert raw[0] == 161 and raw[1] == 9  # version byte, FolderSync command code ([MS-ASHTTP] 2.2.1.1.1.1.2)
    back = parse_query(build_base64(q))
    assert back.policy_key == 3_000_000_001
    assert back.parameters.get("User") == "user@example.test" or back.user == "user@example.test"
    assert back.command == "FolderSync" and back.protocol_version == "16.1"


def test_base64_rejects_unknown_parameter() -> None:
    q = EASQuery(
        command="Sync",
        user="u",
        device_id="D",
        device_type="T",
        protocol_version="14.1",
        parameters={"SaveInSent": "T"},
        encoding="base64",
    )
    with pytest.raises(ProtocolError):
        build_base64(q)


def test_plain_query_order_and_escaping() -> None:
    q = EASQuery(
        command="SendMail", user="DOMAIN\\user name", device_id="D1", device_type="T", parameters={"SaveInSent": "T"}
    )
    s = build_plain(q)
    assert s == "Cmd=SendMail&User=DOMAIN%5Cuser%20name&DeviceId=D1&DeviceType=T&SaveInSent=T"
    back = parse_query(s)
    assert back.encoding == "plain" and back.user == "DOMAIN\\user name"


def test_plain_query_requires_user() -> None:
    with pytest.raises(ProtocolError):
        build_plain(EASQuery(command="Sync", user=None, device_id="D", device_type="T"))


@pytest.mark.parametrize("query", ["", "!!!notbase64", base64.b64encode(b"\x8c\x00").decode()])
def test_bad_base64_query(query: str) -> None:
    with pytest.raises(ProtocolError):
        parse_query(query)


# --- OPTIONS header parsing / version selection --------------------------------


def test_parse_csv_header_strips_whitespace_and_zero_width() -> None:
    assert parse_csv_header("2.5,12.0, 14.0,​16.1 ") == ["2.5", "12.0", "14.0", "16.1"]
    assert parse_csv_header(None) == []


@pytest.mark.parametrize(
    ("server", "chosen"),
    [
        (["2.5", "12.0", "12.1", "14.0", "14.1", "16.0", "16.1"], "16.1"),
        (["2.5", "12.0", "12.1", "14.0", "14.1"], "14.1"),
        (["14.0"], "14.0"),
        (["2.5", "12.1"], None),
        ([], None),
    ],
)
def test_choose_version(server: list[str], chosen: str | None) -> None:
    assert choose_version(server) == chosen


# --- status ------------------------------------------------------------------


def test_common_status_142() -> None:
    ok, name, meaning, source = interpret("FolderHierarchy", "FolderSync", 142)
    assert not ok and name == "DeviceNotProvisioned" and "provision" in meaning.lower()
    assert source == "MS-ASCMD 2.2.2"


def test_command_specific_status_tables() -> None:
    assert interpret("FolderHierarchy", "FolderSync", 1)[0] is True
    ok, _, meaning, _ = interpret("FolderHierarchy", "FolderSync", 9)
    assert not ok and "synchronization key" in meaning.lower()
    ok, _, meaning, _ = interpret("AirSync", "Collection", 3)
    assert not ok and "synchronization key" in meaning.lower()


def test_analyze_and_provisioning_detection() -> None:
    root = ET.fromstring("<FolderSync xmlns='FolderHierarchy'><Status>142</Status></FolderSync>")
    findings = analyze(root)
    assert len(findings) == 1 and findings[0].path == "/FolderSync/Status" and not findings[0].ok
    assert needs_provisioning(findings, 200)
    assert needs_provisioning([], 449)
    assert not needs_provisioning([], 200)


def test_analyze_non_numeric_status() -> None:
    root = ET.fromstring("<FolderSync xmlns='FolderHierarchy'><Status>abc</Status></FolderSync>")
    f = analyze(root)[0]
    assert f.value is None and not f.ok


def test_provision_policy_status_table() -> None:
    ok, _, meaning, source = interpret("Provision", "Policy", 5)
    assert not ok and "policy key" in meaning.lower() and "MS-ASPROV" in source
    # [MS-ASPROV] 3.1.5.2: Status 2 means "no policy defined"; the client stops sending policy information.
    assert interpret("Provision", "Policy", 2)[0] is True


def test_base64_query_is_percent_encoded() -> None:
    # Binary fields such as the PolicyKey can produce '+', '/' and '=' in base64.
    q = EASQuery(
        command="Sync",
        user=None,
        device_id="ABC123",
        device_type="T",
        protocol_version="14.1",
        policy_key=0xFFFFFFFF,
        encoding="base64",
    )
    encoded = build_base64(q)
    assert "/" in unquote(encoded)
    assert "+" not in encoded and "/" not in encoded and "=" not in encoded
    back = parse_query(encoded)
    assert back.policy_key == 0xFFFFFFFF and back.device_id == "ABC123"


# --- Provision builders / assessment -------------------------------------------


def test_provision_initial_14_0_has_no_device_information() -> None:
    root = provision.build_initial("14.0", {"Model": "X"})
    assert root.find("{Settings}DeviceInformation") is None
    assert root.findtext("{Provision}Policies/{Provision}Policy/{Provision}PolicyType") == "MS-EAS-Provisioning-WBXML"


@pytest.mark.parametrize("version", ["14.1", "16.0", "16.1"])
def test_provision_initial_14_1_plus_has_device_information(version: str) -> None:
    root = provision.build_initial(version, {"Model": "Lab model", "OS": "Linux"})
    s = root.find("{Settings}DeviceInformation/{Settings}Set")
    assert s is not None
    assert s.findtext("{Settings}Model") == "Lab model"
    assert s.findtext("{Settings}OS") == "Linux"
    encode(root)  # must be encodable


@pytest.mark.parametrize("status", [1, 3])
def test_provision_ack(status: int) -> None:
    root = provision.build_acknowledgement("1234", status)
    pol = root.find("{Provision}Policies/{Provision}Policy")
    assert pol is not None
    assert pol.findtext("{Provision}PolicyKey") == "1234"
    assert pol.findtext("{Provision}Status") == str(status)
    assert decode(encode(root)).root is not None


@pytest.mark.parametrize("status", [0, 2, 4, 5])
def test_provision_ack_refuses_other_statuses(status: int) -> None:
    # Status 4 ("third-party") and 2 ("partially applied") would misrepresent this tool.
    with pytest.raises(ValueError):
        provision.build_acknowledgement("1234", status)


def test_provision_parse_response() -> None:
    xml = (
        "<Provision xmlns='Provision' xmlns:s='Settings'><s:DeviceInformation><s:Status>1</s:Status>"
        "</s:DeviceInformation><Status>1</Status><Policies><Policy><PolicyType>MS-EAS-Provisioning-WBXML"
        "</PolicyType><Status>1</Status><PolicyKey>987</PolicyKey><Data><EASProvisionDoc>"
        "<DevicePasswordEnabled>1</DevicePasswordEnabled><MinDevicePasswordLength>6</MinDevicePasswordLength>"
        "<ApprovedApplicationList><Hash>AAA</Hash></ApprovedApplicationList>"
        "</EASProvisionDoc></Data></Policy></Policies><RemoteWipe/></Provision>"
    )
    res = provision.parse_response(ET.fromstring(xml))
    assert res.status == 1 and res.device_information_status == 1
    assert res.remote_wipe and not res.account_only_remote_wipe
    pol = res.policies[0]
    assert pol.policy_key == "987" and pol.status == 1
    assert pol.settings["DevicePasswordEnabled"] == "1"
    assert pol.settings["ApprovedApplicationList"] == ["AAA"]


def test_policy_assessment_permissive_policy_is_satisfied() -> None:
    a = provision.assess_policy(
        {
            "DevicePasswordEnabled": "0",
            "AllowCamera": "1",
            "RequireDeviceEncryption": "0",
            "MaxAttachmentSize": "",
            "RequireManualSyncWhenRoaming": "1",
        }
    )
    assert all(x.verdict != provision.UNMET for x in a)
    assert provision.honest_ack_status(a) == 1


@pytest.mark.parametrize(
    "policy",
    [
        {"DevicePasswordEnabled": "1"},
        {"RequireDeviceEncryption": "1"},
        {"AllowCamera": "0"},
        {"RequireSignedSMIMEMessages": "1"},
        {"AttachmentsEnabled": "0"},
        {"MaxAttachmentSize": "1024"},
        {"SomeFutureSetting": "1"},
    ],
)
def test_policy_assessment_unmet_requirements_force_status_3(policy: dict[str, object]) -> None:
    a = provision.assess_policy(policy)
    assert any(x.verdict == provision.UNMET for x in a)
    assert provision.honest_ack_status(a) == 3


def test_password_dependent_settings_not_applicable_without_password() -> None:
    a = provision.assess_policy({"DevicePasswordEnabled": "0", "MinDevicePasswordLength": "8"})
    assert {x.name: x.verdict for x in a}["MinDevicePasswordLength"] == provision.NOT_APPLICABLE
    a = provision.assess_policy({"DevicePasswordEnabled": "1", "MinDevicePasswordLength": "8"})
    assert {x.name: x.verdict for x in a}["MinDevicePasswordLength"] == provision.UNMET


# --- other commands -------------------------------------------------------------


def test_foldersync_parse_and_apply() -> None:
    xml = (
        "<FolderSync xmlns='FolderHierarchy'><Status>1</Status><SyncKey>5</SyncKey><Changes><Count>2</Count>"
        "<Add><ServerId>1</ServerId><ParentId>0</ParentId><DisplayName>Inbox</DisplayName><Type>2</Type></Add>"
        "<Add><ServerId>2</ServerId><ParentId>0</ParentId><DisplayName>Notes</DisplayName><Type>10</Type></Add>"
        "</Changes></FolderSync>"
    )
    res = folders.parse(ET.fromstring(xml))
    assert res.status == 1 and res.sync_key == "5" and len(res.added) == 2
    st = DeviceState(endpoint="https://x", username="u", device_id="D", device_type="T")
    folders.apply(st, res, initial=True)
    assert st.folder_sync_key == "5"
    assert st.find_folder("inbox") is not None and st.find_folder("2") is not None
    upd = folders.parse(
        ET.fromstring(
            "<FolderSync xmlns='FolderHierarchy'><Status>1</Status><SyncKey>6</SyncKey><Changes>"
            "<Delete><ServerId>2</ServerId></Delete></Changes></FolderSync>"
        )
    )
    folders.apply(st, upd, initial=False)
    assert "2" not in st.folders and st.folder_sync_key == "6"


def test_sync_builders() -> None:
    r = sync.build_initial("7")
    assert r.findtext("{AirSync}Collections/{AirSync}Collection/{AirSync}SyncKey") == "0"
    r = sync.build_get_changes(
        "7", "55", window_size=10, filter_type=3, body_type="plain", truncation_size=100, eas_class=None, version="16.1"
    )
    col = r.find("{AirSync}Collections/{AirSync}Collection")
    assert col is not None
    assert col.find("{AirSync}GetChanges") is not None
    assert col.findtext("{AirSync}WindowSize") == "10"
    assert col.findtext("{AirSync}Options/{AirSync}FilterType") == "3"
    assert col.findtext("{AirSync}Options/{AirSyncBase}BodyPreference/{AirSyncBase}TruncationSize") == "100"
    encode(r)
    with pytest.raises(ValueError):
        sync.build_get_changes(
            "7",
            "55",
            window_size=1000,
            filter_type=None,
            body_type="plain",
            truncation_size=100,
            eas_class=None,
            version="16.1",
        )


def test_estimate_requires_14() -> None:
    r = misc.build_estimate("1", "5", filter_type=None, eas_class="Email", version="14.1")
    assert r.find(".//{AirSync}Options/{AirSync}Class") is not None
    with pytest.raises(ValueError):
        misc.build_estimate("1", "5", filter_type=None, eas_class="Email", version="12.1")


def test_sendmail_mime_and_request() -> None:
    mime = sendmail.build_mime(to=["a@example.test"], subject="Hi", body="Body")
    msg = email.message_from_bytes(mime)
    assert msg["To"] == "a@example.test" and msg["Subject"] == "Hi"
    root = sendmail.build(mime, version="16.1")
    assert root.find("{ComposeMail}SaveInSentItems") is not None
    assert root.findtext("{ComposeMail}ClientId")
    data = encode(root)
    assert bytes([0xC3]) in data  # Mime as OPAQUE ([MS-ASCMD] 2.2.3.109)
    with pytest.raises(UsageError):
        sendmail.build_mime(to=[f"u{i}@example.test" for i in range(6)], subject="x", body="y")
    with pytest.raises(UsageError):
        sendmail.build(mime, version="12.1")
    with pytest.raises(ValueError):  # header injection via Subject is refused by the email package
        sendmail.build_mime(to=["a@example.test"], subject="x\r\nBcc: y@example.test", body="y")
    with pytest.raises((UsageError, ValueError)):
        sendmail.build_mime(to=["a@example.test\r\nBcc: x@example.test"], subject="x", body="y")


@pytest.mark.parametrize(
    ("name", "value", "verdict"),
    [
        # [MS-ASPROV] 2.2.2.34/35: -1 no truncation, 0 headers only.
        ("MaxEmailBodyTruncationSize", "-1", provision.SATISFIED),
        ("MaxEmailBodyTruncationSize", "0", provision.UNMET),
        ("MaxEmailHTMLBodyTruncationSize", "", provision.SATISFIED),
        # 2.2.2.36: empty or >= 9999 means no inactivity lock.
        ("MaxInactivityTimeDeviceLock", "9999", provision.SATISFIED),
        ("MaxInactivityTimeDeviceLock", "", provision.SATISFIED),
        ("MaxInactivityTimeDeviceLock", "900", provision.UNMET),
        # 2.2.2.31/33: 0 means all items.
        ("MaxEmailAgeFilter", "0", provision.SATISFIED),
        ("MaxCalendarAgeFilter", "4", provision.UNMET),
        # 2.2.2.39: server capability.
        ("PasswordRecoveryEnabled", "1", provision.INFO),
        ("AllowBluetooth", "2", provision.SATISFIED),
        ("AllowBluetooth", "1", provision.UNMET),
        ("AllowWiFi", "0", provision.UNMET),
    ],
)
def test_policy_values_follow_asprov_definitions(name: str, value: str, verdict: str) -> None:
    assert provision.assess_one(name, value, password_required=False).verdict == verdict


@pytest.mark.parametrize(
    ("name", "value", "verdict"),
    [
        ("MinDevicePasswordLength", "", provision.SATISFIED),  # 2.2.2.38: empty or 1 = no minimum
        ("MinDevicePasswordLength", "1", provision.SATISFIED),
        ("MinDevicePasswordLength", "6", provision.UNMET),
        ("AllowSimpleDevicePassword", "1", provision.SATISFIED),
        ("AllowSimpleDevicePassword", "0", provision.UNMET),
        ("DevicePasswordHistory", "0", provision.SATISFIED),
    ],
)
def test_password_settings_when_a_password_is_required(name: str, value: str, verdict: str) -> None:
    assert provision.assess_one(name, value, password_required=True).verdict == verdict
    # 3.1.5.1.1.1: ignored when no password is required.
    assert provision.assess_one(name, value, password_required=False).verdict == provision.NOT_APPLICABLE


def test_every_policy_setting_has_a_description() -> None:
    from eas_inspector.wbxml.codepages import page_for_namespace

    page = page_for_namespace("Provision")
    assert page is not None
    structural = {
        "Provision",
        "Policies",
        "Policy",
        "PolicyType",
        "PolicyKey",
        "Data",
        "Status",
        "RemoteWipe",
        "EASProvisionDoc",
        "AccountOnlyRemoteWipe",
        "Hash",
        "ApplicationName",
    }
    missing = [
        t.name for t in page.by_token.values() if t.name not in structural and t.name not in provision.POLICY_INFO
    ]
    assert missing == []
