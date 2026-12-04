"""Checks against examples published in the Microsoft Open Specifications.

These examples are independent of the mock server: they show what Microsoft
documents as valid requests and responses. Each excerpt names its source section.
"""

from __future__ import annotations

import pytest

from eas_inspector.client import EASClient
from eas_inspector.commands import autodiscover, folders, misc, provision, sync
from eas_inspector.diagnose import diagnose_result
from eas_inspector.query import parse_query
from eas_inspector.safety import ALLOW, BLOCK, CONFIRM, classify
from eas_inspector.status import analyze, needs_provisioning
from eas_inspector.transport import HttpExchange
from eas_inspector.wbxml import encode, parse_xml


def same_wbxml(ours: object, spec_xml: str) -> bool:
    return encode(ours) == encode(parse_xml(spec_xml))  # type: ignore[arg-type]


# --- [MS-ASHTTP] ------------------------------------------------------------------


def test_ashttp_plain_and_base64_request_lines_are_equivalent() -> None:
    # [MS-ASHTTP] 2.2.1.1.1: "The following two examples are equivalent."
    plain = parse_query("Cmd=Sync&User=rmjones&DeviceId=v140Device&DeviceType=SmartPhone")
    b64 = parse_query("jAAJBAp2MTQwRGV2aWNlAApTbWFydFBob25l")
    for attr in ("command", "device_id", "device_type"):
        assert getattr(plain, attr) == getattr(b64, attr)


# --- [MS-ASCMD] section 4 requests built by EAS Inspector ---------------------------------


def test_foldersync_initial_request_matches_ascmd_4_4_1() -> None:
    spec = '<FolderSync xmlns="FolderHierarchy"><SyncKey>0</SyncKey></FolderSync>'
    assert same_wbxml(folders.build("0"), spec)


def test_sync_initial_request_matches_ascmd_4_24_1() -> None:
    spec = (
        '<Sync xmlns="AirSync"><Collections><Collection><SyncKey>0</SyncKey><CollectionId>2</CollectionId>'
        "</Collection></Collections></Sync>"
    )
    assert same_wbxml(sync.build_initial("2"), spec)


def test_getitemestimate_request_matches_ascmd_4_9_1() -> None:
    spec = (
        '<GetItemEstimate xmlns="GetItemEstimate" xmlns:airsync="AirSync"><Collections><Collection>'
        "<airsync:SyncKey>785971245</airsync:SyncKey><CollectionId>5</CollectionId><airsync:Options>"
        "<airsync:FilterType>0</airsync:FilterType><airsync:Class>Email</airsync:Class></airsync:Options>"
        "</Collection></Collections></GetItemEstimate>"
    )
    ours = misc.build_estimate("5", "785971245", version="14.1", eas_class="Email", filter_type=0)
    assert same_wbxml(ours, spec)


def test_itemoperations_fetch_matches_ascmd_4_10_1_1() -> None:
    # The spec example also sends airsyncbase:AllOrNone=0, which is the default; EAS Inspector omits it.
    spec = (
        '<ItemOperations xmlns:airsync="AirSync" xmlns:airsyncbase="AirSyncBase" xmlns="ItemOperations"><Fetch>'
        "<Store>Mailbox</Store><airsync:CollectionId>7</airsync:CollectionId><airsync:ServerId>7:1</airsync:ServerId>"
        "<Options><airsyncbase:BodyPreference><airsyncbase:Type>1</airsyncbase:Type>"
        "<airsyncbase:TruncationSize>5120</airsyncbase:TruncationSize></airsyncbase:BodyPreference></Options>"
        "</Fetch></ItemOperations>"
    )
    assert same_wbxml(misc.build_fetch("7", "7:1", body_type="plain", truncation_size=5120), spec)


def test_settings_oof_get_matches_ascmd_4_19_1_1() -> None:
    spec = '<Settings xmlns="Settings"><Oof><Get><BodyType>Text</BodyType></Get></Oof></Settings>'
    assert same_wbxml(misc.build_settings_get_oof(), spec)


def test_get_changes_request_follows_the_sync_request_schema_order() -> None:
    # [MS-ASCMD] 6.45: SyncKey, CollectionId, Supported, DeletesAsMoves, GetChanges, WindowSize,
    # ConversationMode, Options, Commands.
    order = [
        "SyncKey",
        "CollectionId",
        "Supported",
        "DeletesAsMoves",
        "GetChanges",
        "WindowSize",
        "ConversationMode",
        "Options",
        "Commands",
    ]
    root = sync.build_get_changes(
        "1", "5", window_size=5, filter_type=3, body_type="plain", truncation_size=100, eas_class=None, version="16.1"
    )
    col = root.find("{AirSync}Collections/{AirSync}Collection")
    assert col is not None
    names = [c.tag.split("}")[1] for c in col]
    assert names == sorted(names, key=order.index)
    assert col.find("{AirSync}Commands") is None  # read-only


def test_device_information_follows_the_settings_request_schema_order() -> None:
    # [MS-ASCMD] 6.39: Model, IMEI, FriendlyName, OS, OSLanguage, PhoneNumber, UserAgent,
    # EnableOutboundSMS, MobileOperator.
    info = dict.fromkeys(provision.DEVICE_INFORMATION_FIELDS, "x")
    for root in (provision.build_initial("16.1", info), misc.build_settings_set_device_information(info)):
        s = root.find(".//{Settings}Set")
        assert s is not None
        assert [c.tag.split("}")[1] for c in s] == list(provision.DEVICE_INFORMATION_FIELDS)
        assert s[-1].tag == "{Settings}MobileOperator"


# --- [MS-ASPROV] section 4 ------------------------------------------------------------------

ASPROV_4_1_2_RESPONSE = """
<Provision xmlns="Provision:" xmlns:settings="Settings:">
  <settings:DeviceInformation><settings:Status>1</settings:Status></settings:DeviceInformation>
  <Policies><Policy>
    <PolicyType>MS-EAS-Provisioning-WBXML</PolicyType><Status>1</Status><PolicyKey>1307199584</PolicyKey>
    <Data><EASProvisionDoc>
      <DevicePasswordEnabled>1</DevicePasswordEnabled>
      <AlphanumericDevicePasswordRequired>1</AlphanumericDevicePasswordRequired>
      <PasswordRecoveryEnabled>1</PasswordRecoveryEnabled>
      <RequireStorageCardEncryption>1</RequireStorageCardEncryption>
      <AttachmentsEnabled>1</AttachmentsEnabled>
      <MinDevicePasswordLength/>
      <MaxInactivityTimeDeviceLock>333</MaxInactivityTimeDeviceLock>
      <MaxDevicePasswordFailedAttempts>8</MaxDevicePasswordFailedAttempts>
      <MaxAttachmentSize/>
      <AllowSimpleDevicePassword>0</AllowSimpleDevicePassword>
      <DevicePasswordExpiration/>
      <DevicePasswordHistory>0</DevicePasswordHistory>
    </EASProvisionDoc></Data>
  </Policy></Policies>
</Provision>"""


def test_asprov_4_1_2_policy_is_parsed_and_assessed() -> None:
    res = provision.parse_response(parse_xml(ASPROV_4_1_2_RESPONSE))
    assert res.status is None  # the example has no top-level Status
    assert res.device_information_status == 1
    pol = res.policies[0]
    assert (pol.policy_type, pol.status, pol.policy_key) == ("MS-EAS-Provisioning-WBXML", 1, "1307199584")
    verdicts = {a.name: a.verdict for a in provision.assess_policy(pol.settings)}
    assert verdicts["DevicePasswordEnabled"] == provision.UNMET
    assert verdicts["RequireStorageCardEncryption"] == provision.UNMET
    assert verdicts["MaxInactivityTimeDeviceLock"] == provision.UNMET
    assert verdicts["AlphanumericDevicePasswordRequired"] == provision.UNMET
    assert verdicts["AllowSimpleDevicePassword"] == provision.UNMET
    assert verdicts["MinDevicePasswordLength"] == provision.SATISFIED  # empty: no minimum (2.2.2.38)
    assert verdicts["DevicePasswordExpiration"] == provision.SATISFIED  # empty: no expiration (2.2.2.26)
    assert verdicts["DevicePasswordHistory"] == provision.SATISFIED
    assert verdicts["MaxAttachmentSize"] == provision.SATISFIED  # empty: no maximum (2.2.2.30)
    assert verdicts["PasswordRecoveryEnabled"] == provision.INFO
    assert provision.honest_ack_status(provision.assess_policy(pol.settings)) == 3


def test_acknowledgement_matches_asprov_4_1_3_and_schema() -> None:
    # [MS-ASPROV] 4.1.3 request and 6.2 schema order: PolicyType, PolicyKey, Status.
    spec = (
        '<Provision xmlns="Provision:"><Policies><Policy><PolicyType>MS-EAS-Provisioning-WBXML</PolicyType>'
        "<PolicyKey>1307199584</PolicyKey><Status>1</Status></Policy></Policies></Provision>"
    )
    assert same_wbxml(provision.build_acknowledgement("1307199584", 1), spec)


def test_asprov_4_1_3_final_key_response() -> None:
    spec = (
        '<Provision xmlns="Provision:"><Status>1</Status><Policies><Policy><PolicyType> MS-EAS-Provisioning-WBXML '
        "</PolicyType><Status>1</Status><PolicyKey>3942919513</PolicyKey></Policy></Policies></Provision>"
    )
    res = provision.parse_response(parse_xml(spec))
    assert res.status == 1
    assert res.policies[0].policy_type == provision.POLICY_TYPE_WBXML  # surrounding spaces in the example
    assert res.policies[0].policy_key == "3942919513"


def test_asprov_4_1_1_status_142_is_a_policy_refusal_not_an_auth_failure() -> None:
    root = parse_xml('<FolderSync xmlns="FolderHierarchy:"><Status>142</Status></FolderSync>')
    findings = analyze(root)
    assert needs_provisioning(findings, 200)
    ex = HttpExchange(
        started_at="",
        method="POST",
        url="https://h/x",
        request_headers=[],
        request_body=b"",
        status_code=200,
        response_headers=[("Content-Type", "application/vnd.ms-sync.wbxml")],
        response_body=encode(root),
    )
    res = EASClient.interpret("FolderSync", "14.0", ex, None)
    assert res.outcome == "eas-error" and res.needs_provisioning
    diag = diagnose_result(res)
    assert diag is not None and "not an authentication failure" in " ".join(diag.possible_causes)


def test_asprov_4_2_4_remote_wipe_is_detected_and_never_acknowledged() -> None:
    res = provision.parse_response(
        parse_xml('<Provision xmlns="Provision"><Status>1</Status><RemoteWipe/></Provision>')
    )
    assert res.remote_wipe
    # [MS-ASPROV] 3.1.5.1.2.2 acknowledgement format - refused by the safety policy.
    ack = parse_xml('<Provision xmlns="Provision"><RemoteWipe><Status>1</Status></RemoteWipe></Provision>')
    assert classify("Provision", ack).level == BLOCK


# --- safety classification of [MS-ASCMD] examples -------------------------------------------------


@pytest.mark.parametrize(
    ("command", "xml", "level"),
    [
        # 4.5.5.1 Sync with Delete
        (
            "Sync",
            '<Sync xmlns="AirSync"><Collections><Collection><SyncKey>1537401391</SyncKey><CollectionId>5'
            "</CollectionId><DeletesAsMoves>1</DeletesAsMoves><GetChanges>1</GetChanges><WindowSize>512"
            "</WindowSize><Commands><Delete><ServerId>5:1</ServerId></Delete></Commands></Collection>"
            "</Collections></Sync>",
            BLOCK,
        ),
        # 4.14.4.1 ItemOperations EmptyFolderContents
        (
            "ItemOperations",
            '<ItemOperations xmlns:airsync="AirSync" xmlns="ItemOperations"><EmptyFolderContents>'
            "<airsync:CollectionId>15</airsync:CollectionId></EmptyFolderContents></ItemOperations>",
            BLOCK,
        ),
        # 4.14.1.1 FolderCreate (not in the allow-list)
        (
            "FolderCreate",
            '<FolderCreate xmlns="FolderHierarchy"><SyncKey>1</SyncKey><ParentId>5</ParentId>'
            "<DisplayName>NewFolder</DisplayName><Type>12</Type></FolderCreate>",
            BLOCK,
        ),
        # 4.25.1 ItemOperations Move
        (
            "ItemOperations",
            '<ItemOperations xmlns="ItemOperations"><Move><DstFldId>15</DstFldId><ConversationId>'
            "AAAA</ConversationId><Options><MoveAlways/></Options></Move></ItemOperations>",
            CONFIRM,
        ),
        # 4.19.1.1 Settings Oof Get
        ("Settings", '<Settings xmlns="Settings"><Oof><Get><BodyType>Text</BodyType></Get></Oof></Settings>', ALLOW),
        # 4.10.4.1 read-only Sync
        (
            "Sync",
            '<Sync xmlns="AirSync"><Collections><Collection><SyncKey>1</SyncKey><CollectionId>7</CollectionId>'
            "<DeletesAsMoves/><GetChanges/></Collection></Collections></Sync>",
            ALLOW,
        ),
    ],
)
def test_safety_classification_of_spec_examples(command: str, xml: str, level: str) -> None:
    assert classify(command, parse_xml(xml)).level == level


# --- Autodiscover ([MS-ASCMD] 4.2.2 - 4.2.5) ------------------------------------------------------

_RS = "http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006"
_MS = "http://schemas.microsoft.com/exchange/autodiscover/mobilesync/responseschema/2006"


def _ad(action: str) -> str:
    return (
        f'<Autodiscover xmlns="{_RS}"><Response xmlns="{_MS}"><Culture>en:us</Culture><User>'
        "<DisplayName>Chris Gray</DisplayName><EMailAddress>chris@woodgrovebank.com</EMailAddress></User>"
        f"<Action>{action}</Action></Response></Autodiscover>"
    )


def test_autodiscover_error_case_4_2_2() -> None:
    r = autodiscover.parse_response(
        parse_xml(
            _ad(
                "<Error><Status>2</Status><Message>The directory service could not be reached</Message>"
                "<DebugData>MailUser</DebugData></Error>"
            )
        )
    )
    assert r.kind == "error" and r.error_status == 2 and r.debug_data == "MailUser"


def test_autodiscover_redirect_case_4_2_3() -> None:
    r = autodiscover.parse_response(parse_xml(_ad("<Redirect>chris@loandept.woodgrovebank.com </Redirect>")))
    assert r.kind == "redirect" and r.redirect == "chris@loandept.woodgrovebank.com"


def test_autodiscover_settings_case_4_2_4() -> None:
    r = autodiscover.parse_response(
        parse_xml(
            _ad(
                "<Settings><Server><Type>MobileSync</Type><Url>\n  https://loandept.woodgrovebank.com/Microsoft-Server-"
                "ActiveSync\n</Url><Name>https://loandept.woodgrovebank.com/Microsoft-Server-ActiveSync</Name></Server>"
                "<Server><Type>CertEnroll</Type><Url>https://cert.woodgrovebank.com/CertEnroll</Url><Name />"
                "<ServerData>CertEnrollTemplate</ServerData></Server></Settings>"
            )
        )
    )
    assert r.kind == "settings"
    assert r.mobilesync_urls == ["https://loandept.woodgrovebank.com/Microsoft-Server-ActiveSync"]
    assert r.servers[1].server_data == "CertEnrollTemplate"


def test_autodiscover_framework_error_4_2_5() -> None:
    xml = (
        f'<Autodiscover xmlns="{_RS}"><Response><Error Time="16:56:32.6164027" Id="1054084152">'
        "<ErrorCode>601</ErrorCode><Message>Provider is not available</Message><DebugData /></Error>"
        "</Response></Autodiscover>"
    )
    r = autodiscover.parse_response(parse_xml(xml))
    assert r.kind == "framework-error" and r.error_code == 601


def test_autodiscover_request_matches_ascmd_4_2_1() -> None:
    root = parse_xml(autodiscover.request_body(autodiscover.build_request("chris@woodgrovebank.com")))
    ns = autodiscover.REQUEST_NS
    assert root.tag == f"{{{ns}}}Autodiscover"
    assert root.findtext(f"{{{ns}}}Request/{{{ns}}}EMailAddress") == "chris@woodgrovebank.com"
    assert root.findtext(f"{{{ns}}}Request/{{{ns}}}AcceptableResponseSchema") == autodiscover.MOBILESYNC_RESPONSE_NS
    assert autodiscover.candidate_urls("kim@contoso.com") == [
        "https://contoso.com/autodiscover/autodiscover.xml",
        "https://autodiscover.contoso.com/autodiscover/autodiscover.xml",
    ]
