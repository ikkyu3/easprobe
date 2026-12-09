"""End-to-end CLI tests against the local mock EAS server (tests/mock_eas.py).

These tests exercise the real transport, TLS, authentication, WBXML and state
code paths, but the *server* is a minimal mock written for this project. A pass
here does NOT mean the tool has been verified against Microsoft Exchange; see
tests/integration/test_live_exchange.py for the opt-in real-server test.
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Any

import pytest

from conftest import base_args
from easprobe.cli import main
from easprobe.wbxml import decode
from mock_eas import PKI, MockConfig, MockServer
from proxy_server import ConnectProxy


def run(capsys: pytest.CaptureFixture[str], argv: list[str]) -> tuple[int, str, str]:
    rc = main(argv)
    out, err = capsys.readouterr()
    return rc, out, err


def run_json(capsys: pytest.CaptureFixture[str], argv: list[str]) -> tuple[int, dict[str, Any]]:
    rc, out, _err = run(capsys, [*argv, "--json"])
    return rc, json.loads(out)


def posts(srv: MockServer, cmd: str | None = None) -> list[dict[str, Any]]:
    return [r for r in srv.mock.requests if r["method"] == "POST" and (cmd is None or f"Cmd={cmd}" in r["path"])]


# --- connection / OPTIONS / auth -----------------------------------------------------


def test_connect_reports_tls_and_unauthenticated_options(capsys, mock_server, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    rc, data = run_json(capsys, ["connect", *base_args(mock_server, pki, tmp_path)])
    assert rc == 0
    tls = data["tls"]
    assert tls["tls_version"] in ("TLSv1.2", "TLSv1.3")
    assert tls["verified"] is True
    assert tls["client_cert_requested"] == "no"
    assert tls["server_certificate"]["subject"] == "CN=localhost"
    assert data["http"]["http_status"] == 401
    assert "Basic" in data["auth_schemes"]
    assert all(r["headers"].get("Authorization") is None for r in mock_server.mock.requests)


def test_options_lists_versions_and_warns(capsys, mock_server, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    rc, out, _ = run(capsys, ["options", *base_args(mock_server, pki, tmp_path)])
    assert rc == 0
    assert "14.0, 14.1, 16.0, 16.1" in out
    assert "does not prove" in out


def test_wrong_password_is_auth_failure(capsys, mock_server, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    args = base_args(mock_server, pki, tmp_path, password="wrong")
    rc, out, _ = run(capsys, ["auth", *args])
    assert rc == 4
    assert "401" in out
    rc, _, err = run(capsys, ["folders", *args])
    assert rc == 4 and "authentication" in err
    # Exactly one authenticated attempt per run: no password guessing/retry loops.
    auth_attempts = [r for r in mock_server.mock.requests if r["headers"].get("Authorization")]
    assert len(auth_attempts) == 2


def test_password_never_in_output(capsys, mock_server, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    ev = tmp_path / "ev"
    args = base_args(mock_server, pki, tmp_path, "-vv", "--show-xml", "--evidence-dir", str(ev))
    rc, out, err = run(capsys, ["auth", "--mailbox-check", *args])
    assert rc == 0
    for blob in (out, err, *(p.read_text("latin-1") for p in ev.rglob("*") if p.is_file())):
        assert "Passw0rd!" not in blob
        assert "dGVzdHVzZXI6UGFzc3cwcmQh" not in blob  # base64("testuser:Passw0rd!")
    for p in (tmp_path / "state").rglob("*.json"):
        assert "Passw0rd!" not in p.read_text()


def test_ntlm_authentication(capsys, pki, tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    pytest.importorskip("spnego")
    users = tmp_path / "ntlm-users"
    users.write_text("LAB:testuser:Passw0rd!\n")
    monkeypatch.setenv("NTLM_USER_FILE", str(users))
    with MockServer(MockConfig(auth="ntlm"), pki) as srv:
        args = base_args(srv, pki, tmp_path, "--auth", "ntlm", "--domain", "LAB")
        rc, out, _ = run(capsys, ["auth", *args])
        assert rc == 0, out
        assert "NTLM" in out
        bad = base_args(srv, pki, tmp_path, "--auth", "ntlm", "--domain", "LAB", password="nope")
        rc, _, _ = run(capsys, ["auth", *bad])
        assert rc == 4


# --- provisioning ----------------------------------------------------------------------


def test_provision_phase1_only_by_default(capsys, mock_server, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    rc, data = run_json(capsys, ["provision", *base_args(mock_server, pki, tmp_path)])
    assert rc == 0
    assert data["policy"]["acknowledgement_status"] == 1
    assert len(posts(mock_server, "Provision")) == 1


def test_full_flow_with_persisted_state(capsys, mock_server, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    args = base_args(mock_server, pki, tmp_path)
    assert run(capsys, ["provision", "--acknowledge", *args])[0] == 0
    prov = posts(mock_server, "Provision")
    assert len(prov) == 2
    initial = decode(prov[0]["body"]).root
    assert initial.find("{Settings}DeviceInformation") is not None  # 16.1 negotiated
    assert prov[0]["headers"]["X-MS-PolicyKey"] == "0"
    ack = decode(prov[1]["body"]).root
    assert ack.findtext("{Provision}Policies/{Provision}Policy/{Provision}Status") == "1"

    rc, data = run_json(capsys, ["folders", *args])
    assert rc == 0
    assert {f["display_name"] for f in data["folders"]} == {"Inbox", "Sent Items", "Calendar"}
    assert posts(mock_server, "FolderSync")[-1]["headers"]["X-MS-PolicyKey"] == "2222222222"

    rc, out, _ = run(capsys, ["sync", "--folder", "Inbox", *args])
    assert rc == 0
    assert "Confidential subject" in out and "alice@example.test" in out  # shown for analysis by default
    assert "Secret body text" not in out  # bodies only with --show-body
    assert run(capsys, ["estimate", "--folder", "Inbox", *args])[0] == 0
    rc, out, _ = run(capsys, ["settings", *args])
    assert rc == 0 and "testuser@example.test" in out
    rc, out, _ = run(capsys, ["settings", "--mask", *args])
    assert rc == 0 and "testuser@example.test" not in out and "[REDACTED:pii:" in out
    assert run(capsys, ["fetch", "--folder", "Inbox", "--server-id", "1:1", *args])[0] == 0

    # Device identity is stable across runs and is a generated test identifier.
    dev_ids = {r["path"].split("DeviceId=")[1].split("&")[0] for r in posts(mock_server)}
    assert len(dev_ids) == 1 and next(iter(dev_ids)).startswith("EASP")

    rc, out, _ = run(capsys, ["state", "list", "--state-dir", str(tmp_path / "state")])
    assert rc == 0 and mock_server.url in out


def test_provision_non_compliant_policy_is_not_falsely_acknowledged(capsys, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    cfg = MockConfig(
        policy={"DevicePasswordEnabled": "1", "MinDevicePasswordLength": "6", "RequireDeviceEncryption": "1"}
    )
    with MockServer(cfg, pki) as srv:
        rc, data = run_json(capsys, ["provision", "--acknowledge", *base_args(srv, pki, tmp_path)])
        assert rc == 10
        assert data["policy"]["acknowledgement_status"] == 3
        prov = posts(srv, "Provision")
        assert len(prov) == 2
        ack = decode(prov[1]["body"]).root
        assert ack.findtext("{Provision}Policies/{Provision}Policy/{Provision}Status") == "3"
        # Never claims success / third-party compliance.
        assert all(
            decode(r["body"]).root.findtext("{Provision}Policies/{Provision}Policy/{Provision}Status") in (None, "3")
            for r in prov
        )
        rc, _, _ = run(capsys, ["folders", *base_args(srv, pki, tmp_path)])
        assert rc == 10  # still not provisioned -> EAS 142 reported


def test_provision_14_0_omits_device_information(capsys, mock_server, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    args = base_args(mock_server, pki, tmp_path, "--protocol-version", "14.0")
    assert run(capsys, ["provision", *args])[0] == 0
    req = posts(mock_server, "Provision")[0]
    assert req["headers"]["MS-ASProtocolVersion"] == "14.0"
    assert decode(req["body"]).root.find("{Settings}DeviceInformation") is None


def test_http_200_with_eas_error_is_reported_as_failure(capsys, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    with MockServer(MockConfig(status_override=110, require_provisioning=False), pki) as srv:
        rc, data = run_json(capsys, ["folders", *base_args(srv, pki, tmp_path)])
    assert rc == 6
    res = data["results"][0]
    assert res["http"]["http_status"] == 200
    assert res["outcome"] == "eas-error"
    assert res["eas_statuses"][0]["value"] == 110


def test_base64_query_format(capsys, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    with MockServer(MockConfig(require_provisioning=False), pki) as srv:
        args = base_args(srv, pki, tmp_path, "--query-format", "base64", "--protocol-version", "14.1")
        assert run(capsys, ["folders", *args])[0] == 0
        req = posts(srv)[0]
        assert "Cmd=" not in req["path"]
        assert "MS-ASProtocolVersion" not in req["headers"]


def test_cookies_are_returned(capsys, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    with MockServer(MockConfig(set_cookie=True, require_provisioning=False), pki) as srv:
        assert run(capsys, ["folders", *base_args(srv, pki, tmp_path)])[0] == 0
        assert "X-MockCookie=abc123" in posts(srv)[0]["headers"].get("Cookie", "")


# --- state-changing commands ---------------------------------------------------------------


def test_send_mail_requires_confirmation(capsys, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    with MockServer(MockConfig(require_provisioning=False), pki) as srv:
        args = base_args(srv, pki, tmp_path, "--protocol-version", "16.1")
        rc, _, err = run(capsys, ["send-mail", "--to", "rcpt@example.test", *args])
        assert rc == 8 and "confirm" in err.lower()
        assert posts(srv) == []
        rc, _, _ = run(capsys, ["send-mail", "--to", "rcpt@example.test", "--subject", "lab", "--confirm", *args])
        assert rc == 0
        assert len(srv.mock.sent_mime) == 1 and b"Subject: lab" in srv.mock.sent_mime[0]
        rc, _, _ = run(
            capsys, ["send-mail", *[a for i in range(6) for a in ("--to", f"r{i}@example.test")], "--confirm", *args]
        )
        assert rc == 2
        assert len(srv.mock.sent_mime) == 1


def test_raw_request_blocks_destructive_commands(capsys, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    xml = tmp_path / "del.xml"
    xml.write_text(
        "<Sync xmlns='AirSync'><Collections><Collection><SyncKey>1</SyncKey><CollectionId>1</CollectionId>"
        "<Commands><Delete><ServerId>1:1</ServerId></Delete></Commands></Collection></Collections></Sync>"
    )
    with MockServer(MockConfig(require_provisioning=False), pki) as srv:
        args = base_args(srv, pki, tmp_path, "--protocol-version", "16.1")
        rc, _, err = run(capsys, ["request", "--cmd", "Sync", "--xml", str(xml), "--confirm", *args])
        assert rc == 8 and "delet" in err.lower()
        rc, _, _ = run(capsys, ["request", "--cmd", "MoveItems", "--empty", "--confirm", *args])
        assert rc == 8
        assert posts(srv) == []


# --- safety limits -----------------------------------------------------------------------------


def test_request_budget(capsys, mock_server, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    rc, _, err = run(
        capsys, ["provision", "--acknowledge", *base_args(mock_server, pki, tmp_path, "--max-requests", "1")]
    )
    assert rc == 9 and "request limit reached" in err.lower()
    assert len(mock_server.mock.requests) == 1


def test_read_timeout(capsys, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    with MockServer(MockConfig(slow_seconds=1.5, require_provisioning=False), pki) as srv:
        rc, _, err = run(
            capsys, ["folders", *base_args(srv, pki, tmp_path, "--protocol-version", "16.1", "--read-timeout", "0.3")]
        )
    assert rc == 3 and "timeout" in err.lower()


def test_redirect_451_is_reported_not_followed(capsys, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    target = "https://other.example.test/Microsoft-Server-ActiveSync"
    with MockServer(MockConfig(redirect_to=target, require_provisioning=False), pki) as srv:
        rc, out, _ = run(capsys, ["folders", *base_args(srv, pki, tmp_path, "--protocol-version", "16.1")])
        assert rc == 5
        assert "451" in out and "other.example.test" in out
        assert len(srv.mock.requests) == 1


def test_profile_cannot_hold_password(capsys, mock_server, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    prof = tmp_path / "p.toml"
    prof.write_text('password = "x"\n')
    rc, _, err = run(capsys, ["options", "--config", str(prof), *base_args(mock_server, pki, tmp_path)])
    assert rc == 2 and "secret" in err


# --- TLS / client certificates / proxy ------------------------------------------------------------


def test_untrusted_server_certificate_fails_by_default(capsys, mock_server, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    args = base_args(mock_server, pki, tmp_path)
    i = args.index("--ca-bundle")
    del args[i : i + 2]
    rc, _, err = run(capsys, ["options", *args])
    assert rc == 3 and "verif" in err.lower()
    rc, data = run_json(capsys, ["connect", *args])
    assert data["tls"]["verified"] is False
    assert mock_server.mock.requests == [] or all(
        not r["headers"].get("Authorization") for r in mock_server.mock.requests
    )


def test_insecure_mode_warns(capsys, mock_server, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    args = base_args(mock_server, pki, tmp_path)
    i = args.index("--ca-bundle")
    del args[i : i + 2]
    rc, _, err = run(capsys, ["options", "--insecure", *args])
    assert rc == 0 and "insecure" in err.lower()


@pytest.fixture
def mtls_server(pki: PKI) -> Any:
    with MockServer(MockConfig(require_provisioning=False), pki, require_client_cert=True) as srv:
        yield srv


def test_client_cert_required_without_cert_fails(capsys, mtls_server, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    rc, _, err = run(capsys, ["options", *base_args(mtls_server, pki, tmp_path)])
    assert rc == 3
    assert "certificate" in err.lower()


def test_client_cert_pem(capsys, mtls_server, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    args = base_args(mtls_server, pki, tmp_path, "--client-cert", str(pki.client_pem_combined))
    rc, data = run_json(capsys, ["connect", *args])
    assert rc == 0
    assert data["tls"]["client_cert_requested"] == "yes"
    assert data["tls"]["client_cert_sent"] is True
    assert run(capsys, ["options", *args])[0] == 0
    assert run(capsys, ["folders", "--protocol-version", "16.1", *args])[0] == 0


def test_client_cert_pkcs12_and_separate_key(capsys, mtls_server, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    pw = tmp_path / "p12pw"
    pw.write_text("p12pass\n")
    pw.chmod(0o600)
    args = base_args(mtls_server, pki, tmp_path, "--client-cert", str(pki.client_p12), "--cert-password-file", str(pw))
    assert run(capsys, ["options", *args])[0] == 0
    kpw = tmp_path / "kpw"
    kpw.write_text("keypass\n")
    kpw.chmod(0o600)
    args = base_args(
        mtls_server,
        pki,
        tmp_path,
        "--client-cert",
        str(pki.client_crt),
        "--client-key",
        str(pki.client_key_encrypted),
        "--cert-password-file",
        str(kpw),
    )
    assert run(capsys, ["options", *args])[0] == 0


def test_client_cert_from_untrusted_ca_is_rejected(capsys, mtls_server, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    args = base_args(mtls_server, pki, tmp_path, "--client-cert", str(pki.other_ca_client_pem))
    rc, _, _ = run(capsys, ["options", *args])
    assert rc == 3


def test_certificate_only_auth_sends_no_authorization(capsys, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    with MockServer(MockConfig(auth="none", require_provisioning=False), pki, require_client_cert=True) as srv:
        args = base_args(srv, pki, tmp_path, "--auth", "none", "--client-cert", str(pki.client_pem_combined))
        assert run(capsys, ["folders", "--protocol-version", "16.1", *args])[0] == 0
        assert all("Authorization" not in r["headers"] for r in srv.mock.requests)


def test_via_connect_proxy(capsys, mock_server, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    with ConnectProxy() as proxy:
        args = base_args(mock_server, pki, tmp_path, "--proxy", proxy.url)
        rc, data = run_json(capsys, ["connect", *args])
        assert rc == 0 and data["tls"]["via_proxy"] == proxy.url
        assert run(capsys, ["options", *args])[0] == 0
        assert len(proxy.tunnels) >= 2
        assert all(t.endswith(f":{mock_server.port}") for t in proxy.tunnels)


def test_environment_proxy_is_ignored(capsys, mock_server, pki, tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")  # would fail if honoured
    assert run(capsys, ["options", *base_args(mock_server, pki, tmp_path)])[0] == 0


# --- offline commands ---------------------------------------------------------------------------------


def test_offline_encode_decode_inspect(capsys, tmp_path) -> None:  # type: ignore[no-untyped-def]
    xml = tmp_path / "fs.xml"
    xml.write_text("<FolderSync xmlns='FolderHierarchy'><SyncKey>0</SyncKey></FolderSync>")
    out_wbxml = tmp_path / "fs.wbxml"
    assert run(capsys, ["encode", str(xml), "-o", str(out_wbxml)])[0] == 0
    assert out_wbxml.read_bytes() == bytes.fromhex("03016A00 00 07 56 52 03 3000 01 01")
    rc, out, _ = run(capsys, ["decode", str(out_wbxml), "--annotate"])
    assert rc == 0 and "<SyncKey>0</SyncKey>" in out and "SWITCH_PAGE" in out
    hexfile = tmp_path / "x.hex"
    hexfile.write_text("03 01 6a 00 00 07 56 4c 03 31 34 32 00 01 01")
    rc, out, _ = run(capsys, ["decode", "--from-hex", str(hexfile), "--status"])
    assert rc == 0 and "DeviceNotProvisioned" in out
    raw = tmp_path / "resp.http"
    raw.write_bytes(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/vnd.ms-sync.wbxml\r\n\r\n"
        + bytes.fromhex("03016A00 00 07 56 4c 03 31 34 32 00 01 01")
    )
    rc, out, _ = run(capsys, ["inspect", str(raw)])
    assert rc == 0 and "142" in out and "DeviceNotProvisioned" in out
    bad = tmp_path / "bad.wbxml"
    bad.write_bytes(b"\x03\x01\x6a\x00\x45")
    rc, _, err = run(capsys, ["decode", str(bad)])
    assert rc == 7 and "wbxml" in err.lower()


def test_offline_codepages_and_cert_info(capsys, pki) -> None:  # type: ignore[no-untyped-def]
    rc, out, _ = run(capsys, ["codepages", "--namespace", "Provision"])
    assert rc == 0 and "PolicyKey" in out
    rc, out, _ = run(capsys, ["cert-info", "--client-cert", str(pki.client_pem_combined), "--no-prompt"])
    assert rc == 0 and "test-device" in out


def test_proxy_credentials_are_not_displayed(capsys, mock_server, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    with ConnectProxy() as proxy:
        url = proxy.url.replace("http://", "http://alice:pr0xyPw@")
        ev = tmp_path / "ev"
        args = base_args(mock_server, pki, tmp_path, "--proxy", url, "--evidence-dir", str(ev), "-vv")
        rc, out, err = run(capsys, ["connect", *args])
        assert rc == 0
        rc2, out2, err2 = run(capsys, ["options", *args])
        assert rc2 == 0
        blobs = [out, err, out2, err2, *(p.read_text("latin-1") for p in ev.rglob("*") if p.is_file())]
        assert all("pr0xyPw" not in b for b in blobs)


# --- responses from gateways and error pages ----------------------------------------------------------


@pytest.mark.parametrize(
    ("gateway", "rc", "fragment"),
    [
        ("html-200", 5, "Secure Logon"),
        ("iis-403.7", 4, "client certificate required"),
        ("challenge-less-401", 4, "No authentication challenge"),
        ("empty-200", 5, "UNEXPECTED EMPTY RESPONSE"),
    ],
)
def test_gateway_responses_are_failures_with_diagnosis(capsys, pki, tmp_path, gateway, rc, fragment) -> None:  # type: ignore[no-untyped-def]
    with MockServer(MockConfig(gateway=gateway, require_provisioning=False), pki) as srv:
        code, out, _ = run(capsys, ["folders", "--protocol-version", "16.1", *base_args(srv, pki, tmp_path)])
    assert code == rc
    assert fragment in out
    assert "Possible causes (not verified)" in out


# --- provisioning variants ------------------------------------------------------------------------------


def test_policy_status_2_means_no_policy(capsys, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    with MockServer(MockConfig(no_policy=True), pki) as srv:
        rc, out, _ = run(capsys, ["provision", "--acknowledge", *base_args(srv, pki, tmp_path)])
        assert rc == 0 and "no policy is defined" in out
        assert len(posts(srv, "Provision")) == 1  # nothing to acknowledge


def test_server_accepting_status_3_is_described_without_judgement(capsys, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    cfg = MockConfig(policy={"DevicePasswordEnabled": "1"}, accept_not_applied_ack=True)
    with MockServer(cfg, pki) as srv:
        rc, data = run_json(capsys, ["provision", "--acknowledge", *base_args(srv, pki, tmp_path)])
        assert rc == 0
        assert data["policy"]["acknowledgement_status"] == 3
        review = data["acknowledgement_review"]
        assert any("AllowNonProvisionableDevices" in c for c in review["possible_configuration"])
        assert "not been tested" in review["server_behaviour"]
        assert "policy_enforced" not in data
        _, text, _ = run(capsys, ["provision", "--acknowledge", *base_args(srv, pki, tmp_path)])
        assert "Possible configuration (not verified)" in text
        assert "To confirm with the administrator" in text
        assert "vulnerab" not in text.lower() and "not enforced" not in text.lower()
        assert (
            decode(posts(srv, "Provision")[1]["body"]).root.findtext(
                "{Provision}Policies/{Provision}Policy/{Provision}Status"
            )
            == "3"
        )
        assert run(capsys, ["folders", *base_args(srv, pki, tmp_path)])[0] == 0


def test_policy_table_explains_settings(capsys, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    cfg = MockConfig(
        policy={"DevicePasswordEnabled": "1", "MinDevicePasswordLength": "8", "MaxEmailBodyTruncationSize": "0"}
    )
    with MockServer(cfg, pki) as srv:
        rc, out, _ = run(capsys, ["provision", *base_args(srv, pki, tmp_path)])
    assert rc == 0
    assert "Device password required" in out
    assert "Requirements EASProbe does not meet" in out
    assert "[MS-ASPROV] 2.2.2.34" in out


def test_initial_provision_resets_the_stored_policy_key(capsys, mock_server, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    args = base_args(mock_server, pki, tmp_path)
    assert run(capsys, ["provision", "--acknowledge", *args])[0] == 0
    assert run(capsys, ["provision", *args])[0] == 0  # phase 1 only
    _, out, _ = run(capsys, ["state", "list", "--state-dir", str(tmp_path / "state")])
    assert "no" in out.splitlines()[-1].split()  # PolicyKey column


def test_sync_get_changes_without_priming_is_rejected_by_mock(capsys, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    # Guards the mock against drifting from [MS-ASCMD] 2.2.3.84 (GetChanges with SyncKey 0 -> Status 4).
    from easprobe.commands import sync as sync_cmd
    from easprobe.wbxml import to_xml

    xml = tmp_path / "s.xml"
    xml.write_text(to_xml(sync_cmd.build_get_changes("1", "0", version="16.1")))
    with MockServer(MockConfig(require_provisioning=False), pki) as srv:
        args = base_args(srv, pki, tmp_path, "--protocol-version", "16.1")
        rc, out, _ = run(capsys, ["request", "--cmd", "Sync", "--xml", str(xml), *args])
    assert rc == 6 and "= 4" in out


# --- Autodiscover -------------------------------------------------------------------------------------------


def _ad_args(srv: MockServer, pki: PKI, tmp_path: Path, *extra: str) -> list[str]:
    args = base_args(srv, pki, tmp_path, *extra)
    i = args.index("--url")
    args[i + 1] = srv.url.replace("/Microsoft-Server-ActiveSync", "/autodiscover/autodiscover.xml")
    return [*args, "--email", "testuser@example.test"]


def test_autodiscover_settings(capsys, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    with MockServer(MockConfig(), pki) as srv:
        rc, out, _ = run(capsys, ["autodiscover", *_ad_args(srv, pki, tmp_path)])
        assert rc == 0
        assert f"https://localhost:{srv.port}/Microsoft-Server-ActiveSync" in out
        assert "cert.example.test/CertEnroll  (different host; not contacted)" in out
        assert "Test User" in out and "testuser@example.test" in out  # shown by default
        req = srv.mock.requests[-1]
        assert req["headers"]["Content-Type"] == "text/xml"
        assert b"mobilesync/responseschema/2006" in req["body"]
        assert len(srv.mock.requests) == 1
        rc, out, _ = run(capsys, ["autodiscover", "--mask", *_ad_args(srv, pki, tmp_path)])
        assert rc == 0 and "Test User" not in out and "[REDACTED:pii:" in out


@pytest.mark.parametrize(
    ("kind", "rc", "fragment"),
    [("redirect", 0, "not followed"), ("error", 6, "directory service"), ("framework-error", 6, "601")],
)
def test_autodiscover_other_results(capsys, pki, tmp_path, kind, rc, fragment) -> None:  # type: ignore[no-untyped-def]
    with MockServer(MockConfig(autodiscover=kind), pki) as srv:
        code, out, _ = run(capsys, ["autodiscover", *_ad_args(srv, pki, tmp_path)])
        assert code == rc and fragment in out
        assert len(srv.mock.requests) == 1  # nothing followed


def test_autodiscover_wrong_password(capsys, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    with MockServer(MockConfig(), pki) as srv:
        args = _ad_args(srv, pki, tmp_path)
        args[args.index("--password-file") + 1] = str(_pw(tmp_path, "wrong"))
        rc, out, _ = run(capsys, ["autodiscover", *args])
    assert rc == 4 and "Possible causes" in out


def _pw(tmp_path: Path, value: str) -> Path:
    f = tmp_path / "other-pw"
    f.write_text(value + "\n")
    f.chmod(0o600)
    return f


# --- Burp-style capture: extract, edit, re-encode ---------------------------------------------------------


def test_extract_edit_reencode_round_trip(capsys, tmp_path) -> None:  # type: ignore[no-untyped-def]
    import base64 as b64

    body = b"\x03\x01\x6a\x00\x00\x07\x56\x52\x03" + b"0" + b"\x00\x01\x01"  # FolderSync SyncKey 0
    req = (
        b"POST /Microsoft-Server-ActiveSync?Cmd=FolderSync&User=u&DeviceId=D1&DeviceType=T HTTP/1.1\r\n"
        b"Host: h\r\nContent-Type: application/vnd.ms-sync.wbxml\r\n\r\n" + body
    )
    xml = (
        f'<?xml version="1.0"?><items><item><url>https://h/x</url><request base64="true">'
        f"{b64.b64encode(req).decode()}</request></item></items>"
    )
    cap = tmp_path / "items.xml"
    cap.write_text(xml)
    out_dir = tmp_path / "x"
    rc, _, err = run(capsys, ["inspect", str(cap), "--extract", str(out_dir), "--unmask"])
    assert rc == 0 and "not masked" in err
    wb = out_dir / "001-FolderSync-request.wbxml"
    assert wb.read_bytes() == body
    edited = (out_dir / "001-FolderSync-request.xml").read_text().replace("<SyncKey>0<", "<SyncKey>5<")
    (out_dir / "edited.xml").write_text(edited)
    rc, _, _ = run(capsys, ["encode", str(out_dir / "edited.xml"), "-o", str(out_dir / "edited.wbxml")])
    assert rc == 0
    rc, out, _ = run(capsys, ["decode", str(out_dir / "edited.wbxml")])
    assert "<SyncKey>5</SyncKey>" in out


def test_encode_warns_about_version_specific_tags(capsys, tmp_path) -> None:  # type: ignore[no-untyped-def]
    xml = tmp_path / "s.xml"
    xml.write_text(
        "<Sync xmlns='AirSync'><Collections><Collection><SyncKey>1</SyncKey><CollectionId>1</CollectionId>"
        "<Options><Truncation>1</Truncation></Options></Collection></Collections></Sync>"
    )
    rc, _, err = run(capsys, ["encode", str(xml), "--protocol-version", "16.1"])
    assert rc == 0 and "Truncation" in err


def test_ntlm_combined_with_client_certificate(capsys, pki, tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    pytest.importorskip("spnego")
    users = tmp_path / "ntlm-users"
    users.write_text("LAB:testuser:Passw0rd!\n")
    monkeypatch.setenv("NTLM_USER_FILE", str(users))
    with MockServer(MockConfig(auth="ntlm", require_provisioning=False), pki, require_client_cert=True) as srv:
        args = base_args(
            srv,
            pki,
            tmp_path,
            "--auth",
            "ntlm",
            "--domain",
            "LAB",
            "--client-cert",
            str(pki.client_pem_combined),
            "--protocol-version",
            "16.1",
        )
        assert run(capsys, ["folders", *args])[0] == 0
        # Without the certificate the TLS handshake fails before NTLM starts.
        no_cert = base_args(srv, pki, tmp_path, "--auth", "ntlm", "--domain", "LAB", "--protocol-version", "16.1")
        assert run(capsys, ["folders", *no_cert])[0] == 3


def test_client_certificate_through_connect_proxy(capsys, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    # A CONNECT proxy that does not intercept passes the client certificate handshake through unchanged.
    with (
        MockServer(MockConfig(require_provisioning=False), pki, require_client_cert=True) as srv,
        ConnectProxy() as proxy,
    ):
        args = base_args(srv, pki, tmp_path, "--proxy", proxy.url, "--client-cert", str(pki.client_pem_combined))
        rc, data = run_json(capsys, ["connect", *args])
        assert rc == 0 and data["tls"]["client_cert_requested"] == "yes"
        assert run(capsys, ["folders", "--protocol-version", "16.1", *args])[0] == 0
        assert proxy.tunnels


def test_profile_can_point_to_password_file(capsys, mock_server, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    pw = _pw(tmp_path, "Passw0rd!")
    prof = tmp_path / "lab.toml"
    # TOML literal strings ('...'), so Windows backslashes are not read as escapes.
    prof.write_text(
        f"url = '{mock_server.url}'\nusername = 'testuser'\npassword_file = '{pw}'\nca_bundle = '{pki.ca_pem}'\n"
        f"state_dir = '{tmp_path / 'state'}'\nrequest_delay = 0\n"
    )
    rc, out, _ = run(capsys, ["options", "--config", str(prof), "--no-prompt"])
    assert rc == 0 and "16.1" in out


def test_plain_http_requires_explicit_permission(capsys, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    with MockServer(MockConfig(require_provisioning=False), None, tls=False) as srv:
        assert srv.url.startswith("http://")
        args = base_args(srv, pki, tmp_path)
        rc, _, err = run(capsys, ["options", *args])
        assert rc == 2 and "--allow-http" in err
        assert srv.mock.requests == []  # nothing was sent
        rc, _, err = run(capsys, ["options", "--allow-http", *args])
        assert rc == 0 and "unencrypted" in err


# --- evidence must not keep secrets at the minimal and redacted levels ----------------------------------

SECRET_VALUES = [
    "Passw0rd!",
    "dGVzdHVzZXI6UGFzc3cwcmQh",  # base64 of testuser:Passw0rd!
    "testuser",  # user name (URL User=, run.json, Settings SMTPAddress)
    "1111111111",  # temporary PolicyKey
    "2222222222",  # final PolicyKey
    "abc123",  # cookie value
    "Confidential subject",
    "Secret body text",
    "alice@example.test",
    "Test User",  # Autodiscover DisplayName
    "Please sign in",  # HTML body of a gateway page
    "test-device",  # client certificate subject
]


@pytest.mark.parametrize("level", ["minimal", "redacted"])
@pytest.mark.parametrize("query_format", ["plain", "base64"])
def test_evidence_keeps_no_secrets(capsys, pki, tmp_path, level, query_format) -> None:  # type: ignore[no-untyped-def]
    ev = tmp_path / "ev"
    with MockServer(MockConfig(set_cookie=True), pki, require_client_cert=True) as srv:
        extra = [
            "--evidence-dir",
            str(ev),
            "--evidence-level",
            level,
            "--query-format",
            query_format,
            "--protocol-version",
            "16.1",
            "--client-cert",
            str(pki.client_pem_combined),
        ]
        args = base_args(srv, pki, tmp_path, *extra)
        for cmd in (
            ["options"],
            ["provision", "--acknowledge"],
            ["folders"],
            ["sync", "--folder", "Inbox"],
            ["settings"],
            ["fetch", "--folder", "Inbox", "--server-id", "1:1"],
        ):
            assert run(capsys, [*cmd, *args])[0] == 0, cmd
        assert (
            run(
                capsys,
                [
                    "autodiscover",
                    *_ad_args(srv, pki, tmp_path, *extra[:4], "--client-cert", str(pki.client_pem_combined)),
                ],
            )[0]
            == 0
        )
    with MockServer(MockConfig(gateway="html-200", require_provisioning=False), pki) as srv:
        run(
            capsys,
            [
                "folders",
                *base_args(
                    srv,
                    pki,
                    tmp_path,
                    "--evidence-dir",
                    str(ev),
                    "--evidence-level",
                    level,
                    "--protocol-version",
                    "16.1",
                ),
            ],
        )
    files = [p for p in ev.rglob("*") if p.is_file()]
    assert files
    blob = "\n".join(p.read_bytes().decode("latin-1") for p in files)
    leaked = [s for s in SECRET_VALUES if s in blob]
    assert leaked == []
    # What must stay readable for analysis.
    # Protocol data needed for analysis stays readable: the generated test DeviceId and, in XML, SyncKeys.
    assert "EASP" in blob
    if level == "redacted":
        assert "<SyncKey>" in blob
    if os.name == "posix":
        assert all(stat.S_IMODE(p.stat().st_mode) == 0o600 for p in files)


def test_full_evidence_keeps_raw_data(capsys, mock_server, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    ev = tmp_path / "ev"
    args = base_args(mock_server, pki, tmp_path, "--evidence-dir", str(ev), "--evidence-level", "full")
    assert run(capsys, ["provision", "--acknowledge", *args])[0] == 0
    blob = "\n".join(p.read_bytes().decode("latin-1") for p in ev.rglob("*") if p.is_file())
    assert "2222222222" in blob and "testuser" in blob


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_overwritten_output_file_becomes_owner_only(capsys, tmp_path) -> None:  # type: ignore[no-untyped-def]
    xml = tmp_path / "in.xml"
    xml.write_text("<FolderSync xmlns='FolderHierarchy'><SyncKey>0</SyncKey></FolderSync>")
    out = tmp_path / "out.wbxml"
    out.write_bytes(b"old")
    out.chmod(0o644)
    assert run(capsys, ["encode", str(xml), "-o", str(out)])[0] == 0
    assert stat.S_IMODE(out.stat().st_mode) == 0o600


def test_request_limit_counts_ntlm_round_trips(capsys, pki, tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    pytest.importorskip("spnego")
    users = tmp_path / "ntlm-users"
    users.write_text("LAB:testuser:Passw0rd!\n")
    monkeypatch.setenv("NTLM_USER_FILE", str(users))
    with MockServer(MockConfig(auth="ntlm"), pki) as srv:
        # One NTLM-authenticated request can take 3 HTTP requests; a limit of 2 must refuse it up front.
        rc, _, err = run(
            capsys,
            ["options", *base_args(srv, pki, tmp_path, "--auth", "ntlm", "--domain", "LAB", "--max-requests", "2")],
        )
        assert rc == 9 and "could need 3" in err
        assert srv.mock.requests == []
        n = len(srv.mock.requests)
        rc, _, _ = run(
            capsys,
            ["options", *base_args(srv, pki, tmp_path, "--auth", "ntlm", "--domain", "LAB", "--max-requests", "3")],
        )
        assert rc == 0
        assert len(srv.mock.requests) - n <= 3  # never more HTTP requests than the limit


# --- OPTIONS: HTTP 200 alone is not an ActiveSync response ---------------------------------------------


def test_options_200_without_activesync_headers_fails(capsys, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    with MockServer(MockConfig(options_mode="bare-200"), pki) as srv:
        rc, out, _ = run(capsys, ["options", *base_args(srv, pki, tmp_path)])
        assert rc == 5
        assert "not an ActiveSync OPTIONS response" in out
        assert "Possible causes (not verified)" in out
        rc, data = run_json(capsys, ["options", *base_args(srv, pki, tmp_path)])
        assert rc == 5 and data["options"]["activesync_response"] is False


def test_options_200_through_proxy_mentions_proxy(capsys, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    with MockServer(MockConfig(options_mode="bare-200"), pki) as srv, ConnectProxy() as proxy:
        rc, out, _ = run(capsys, ["options", "--proxy", proxy.url, *base_args(srv, pki, tmp_path)])
    assert rc == 5 and "proxy generated this response" in out


def test_auth_is_not_confirmed_by_bare_200(capsys, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    with MockServer(MockConfig(options_mode="bare-200"), pki) as srv:
        rc, out, _ = run(capsys, ["auth", "--mailbox-check", *base_args(srv, pki, tmp_path)])
        assert rc == 5 and "authentication is not confirmed" in out
        assert posts(srv) == []  # no mailbox check against a non-ActiveSync endpoint


def test_version_negotiation_rejects_bare_200(capsys, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    with MockServer(MockConfig(options_mode="bare-200"), pki) as srv:
        rc, _, err = run(capsys, ["folders", *base_args(srv, pki, tmp_path)])
        assert rc == 6 and "MS-ASProtocolVersions" in err and "possible cause" in err
        assert posts(srv) == []


@pytest.mark.parametrize(
    ("mode", "warning"), [("no-server-header", None), ("no-commands", "MS-ASProtocolCommands is missing")]
)
def test_optional_headers_do_not_fail_options(capsys, pki, tmp_path, mode, warning) -> None:  # type: ignore[no-untyped-def]
    # MS-Server-ActiveSync is optional ([MS-ASHTTP] 2.2.2.1.2.5); only MS-ASProtocolVersions is required here.
    with MockServer(MockConfig(options_mode=mode), pki) as srv:
        rc, out, _ = run(capsys, ["options", *base_args(srv, pki, tmp_path)])
    assert rc == 0
    if warning:
        assert warning in out


# --- console and JSON output: analysis (default), --mask and --unmask ---------------------------------

CREDENTIALS = ("Passw0rd!", "dGVzdHVzZXI6UGFzc3cwcmQh", "abc123")  # password, Basic blob, cookie value


def _console_blob(capsys: pytest.CaptureFixture[str], args: list[str]) -> str:
    seen = []
    for cmd in (["provision", "--acknowledge"], ["folders"], ["sync", "--folder", "Inbox"], ["options"]):
        rc, out, err = run(capsys, [*cmd, *args])
        assert rc == 0, cmd
        seen += [out, err]
        rc, data = run_json(capsys, [*cmd, *args])
        seen.append(json.dumps(data))
    return "\n".join(seen)


@pytest.mark.parametrize("query_format", ["plain", "base64"])
def test_default_output_shows_protocol_values_but_no_credentials(capsys, pki, tmp_path, query_format) -> None:  # type: ignore[no-untyped-def]
    with MockServer(MockConfig(set_cookie=True), pki) as srv:
        args = base_args(srv, pki, tmp_path, "-vv", "--show-xml", "--query-format", query_format)
        blob = _console_blob(capsys, [*args, "--protocol-version", "16.1"])
    for value in ("2222222222", "Confidential subject", "alice@example.test"):
        assert value in blob, value
    if query_format == "plain":
        assert "User=testuser" in blob
    for secret in CREDENTIALS:
        assert secret not in blob, secret
    assert "Authorization: Basic [REDACTED]" in blob and "X-MockCookie=[REDACTED]" in blob
    assert "Secret body text" not in blob and "[REDACTED content," in blob  # message content
    assert "[REDACTED:pii:" not in blob and "[REDACTED:policykey:" not in blob


@pytest.mark.parametrize("query_format", ["plain", "base64"])
def test_mask_option_masks_user_and_policy_key(capsys, pki, tmp_path, query_format) -> None:  # type: ignore[no-untyped-def]
    with MockServer(MockConfig(set_cookie=True), pki) as srv:
        args = base_args(srv, pki, tmp_path, "-vv", "--show-xml", "--query-format", query_format, "--mask")
        blob = _console_blob(capsys, [*args, "--protocol-version", "16.1"])
    for secret in ("User=testuser", "testuser", "1111111111", "2222222222", "Confidential subject", *CREDENTIALS):
        assert secret not in blob, secret
    assert "[REDACTED:user:" in blob or query_format == "base64"
    assert "[REDACTED:policykey:" in blob


def test_unmask_shows_content_but_not_credentials(capsys, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    with MockServer(MockConfig(set_cookie=True), pki) as srv:
        args = base_args(srv, pki, tmp_path, "-vv", "--show-xml", "--protocol-version", "16.1", "--unmask")
        blob = _console_blob(capsys, args)
    assert "User=testuser" in blob and "Secret body text" in blob
    for secret in CREDENTIALS:
        assert secret not in blob, secret


def test_mask_and_unmask_are_exclusive(capsys, mock_server, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(SystemExit) as exc:
        main(["folders", *base_args(mock_server, pki, tmp_path), "--mask", "--unmask"])
    assert exc.value.code == 2
    assert "not allowed with" in capsys.readouterr().err


def test_error_messages_show_the_url_but_mask_with_option(capsys, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    with MockServer(MockConfig(require_provisioning=False), pki) as srv:
        port = srv.port
    url = f"https://localhost:{port}/Microsoft-Server-ActiveSync"  # server stopped: connection refused
    args = [a if a != srv.url else url for a in base_args(srv, pki, tmp_path, "--protocol-version", "16.1")]
    rc, out, err = run(capsys, ["folders", *args])
    assert rc == 3
    assert "Passw0rd!" not in err + out
    rc, out, err = run(capsys, ["folders", "--mask", *args])
    assert rc == 3
    assert "testuser" not in err and "testuser" not in out


def test_inspect_shows_query_user_and_policy_key(capsys, tmp_path) -> None:  # type: ignore[no-untyped-def]
    raw = (
        b"POST /Microsoft-Server-ActiveSync?Cmd=FolderSync&User=alice&DeviceId=D1&DeviceType=T HTTP/1.1\r\n"
        b"Host: h\r\nAuthorization: Basic YWxpY2U6c2VjcmV0\r\nCookie: s=c00kieval\r\n"
        b"X-MS-PolicyKey: 3942919513\r\nMS-ASProtocolVersion: 16.1\r\n\r\n"
    )
    f = tmp_path / "req.http"
    f.write_bytes(raw)
    for mode in ([], ["--unmask"]):
        rc, out, _ = run(capsys, ["inspect", str(f), *mode])
        assert rc == 0 and "alice" in out and "3942919513" in out
        rc, data = run_json(capsys, ["inspect", str(f), *mode])
        blob = json.dumps(data)
        assert "alice" in blob and "3942919513" in blob
        assert "YWxpY2U6c2VjcmV0" not in out + blob and "c00kieval" not in out + blob
    rc, out, _ = run(capsys, ["inspect", str(f), "--mask"])
    assert rc == 0 and "alice" not in out and "3942919513" not in out and "YWxpY2U6c2VjcmV0" not in out
    rc, data = run_json(capsys, ["inspect", str(f), "--mask"])
    assert "alice" not in json.dumps(data) and "3942919513" not in json.dumps(data)


def _inspect_capture(tmp_path: Path) -> Path:
    """A Burp 'Save items' export whose URLs, queries, headers and bodies all carry the user name."""
    import base64 as b64

    from easprobe.query import EASQuery, build_base64
    from easprobe.wbxml import encode, parse_xml

    req_body = encode(parse_xml("<Settings xmlns='Settings'><UserInformation><Get/></UserInformation></Settings>"))
    resp_body = encode(
        parse_xml(
            "<Settings xmlns='Settings'><Status>1</Status><UserInformation><Status>1</Status><Get>"
            "<UserDisplayName>Test User</UserDisplayName><Accounts><Account><AccountName>testuser</AccountName>"
            "<EmailAddresses><SMTPAddress>testuser@example.test</SMTPAddress></EmailAddresses>"
            "</Account></Accounts></Get></UserInformation></Settings>"
        )
    )
    plain = "Cmd=Settings&User=testuser&DeviceId=D1&DeviceType=T"
    b64q = build_base64(EASQuery("Settings", "testuser", "D1", "T", "14.1", policy_key=3942919513))
    items = []
    for query in (plain, b64q):
        url = f"https://mail.example.test/Microsoft-Server-ActiveSync?{query}"
        req = (
            f"POST /Microsoft-Server-ActiveSync?{query} HTTP/1.1\r\nHost: mail.example.test\r\n"
            "Authorization: Basic dGVzdHVzZXI6UGFzc3cwcmQh\r\nCookie: s=abc123\r\n"
            "X-MS-PolicyKey: 3942919513\r\nMS-ASProtocolVersion: 14.1\r\n"
            "Content-Type: application/vnd.ms-sync.wbxml\r\n\r\n"
        ).encode() + req_body
        resp = (
            "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.ms-sync.wbxml\r\n"
            f"Set-Cookie: s=abc123; path=/\r\nLocation: {url}\r\n\r\n"
        ).encode() + resp_body
        items.append(
            f"<item><url>{url.replace('&', '&amp;')}</url>"
            f'<request base64="true">{b64.b64encode(req).decode()}</request>'
            f'<response base64="true">{b64.b64encode(resp).decode()}</response></item>'
        )
    cap = tmp_path / "items.xml"
    cap.write_text('<?xml version="1.0"?><items>' + "".join(items) + "</items>")
    return cap


def test_inspect_mask_leaves_no_user_name_anywhere(capsys, tmp_path) -> None:  # type: ignore[no-untyped-def]
    cap = _inspect_capture(tmp_path)
    rc, out, err = run(capsys, ["inspect", str(cap), "--mask"])
    assert rc == 0
    rc, data = run_json(capsys, ["inspect", str(cap), "--mask"])
    assert rc == 0
    blob = "\n".join([out, err, json.dumps(data, ensure_ascii=False)])
    for secret in ("testuser", "Test User", "3942919513", "dGVzdHVzZXI6UGFzc3cwcmQh", "abc123"):
        assert secret not in blob, secret
    assert data["items"][0]["url"].startswith("https://mail.example.test/Microsoft-Server-ActiveSync?")
    assert "[REDACTED:user:" in data["items"][0]["url"]
    assert data["items"][1]["url"].endswith("]")  # base64 query summarised


def test_inspect_item_url_follows_the_mode(capsys, tmp_path) -> None:  # type: ignore[no-untyped-def]
    cap = _inspect_capture(tmp_path)
    for mode in ([], ["--unmask"]):
        rc, out, _ = run(capsys, ["inspect", str(cap), *mode])
        assert rc == 0 and "burp-item-1  https://mail.example.test/" in out and "User=testuser" in out
        rc, data = run_json(capsys, ["inspect", str(cap), *mode])
        assert "User=testuser" in data["items"][0]["url"]
        assert "dGVzdHVzZXI6UGFzc3cwcmQh" not in out + json.dumps(data)


def test_show_body_is_explicit_also_with_mask(capsys, mock_server, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    # --show-body is an explicit request for message bodies: it prints them in every mode, while
    # --mask still tokenises subjects, senders and the user name, and --show-xml keeps <Data> masked.
    args = base_args(mock_server, pki, tmp_path, "--protocol-version", "16.1", "--mask")
    assert run(capsys, ["provision", "--acknowledge", *args])[0] == 0
    assert run(capsys, ["folders", *args])[0] == 0
    rc, out, _ = run(capsys, ["sync", "--folder", "Inbox", "--show-body", "--show-xml", *args])
    assert rc == 0
    assert "Secret body text number 1" in out.split("--- body of 1:1")[1]
    assert "<airsyncbase:Data>[REDACTED content," in out
    assert "Confidential subject" not in out and "alice@example.test" not in out and "testuser" not in out
    rc, out, _ = run(capsys, ["fetch", "--folder", "Inbox", "--server-id", "1:1", "--show-body", *args])
    assert rc == 0 and "--- body" in out and "testuser" not in out
    rc, out, _ = run(capsys, ["fetch", "--folder", "Inbox", "--server-id", "1:1", *args])
    assert rc == 0 and "--- body" not in out
