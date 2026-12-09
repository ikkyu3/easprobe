"""Masking, safety policy, state handling, secrets, certificates, capture parsing."""

from __future__ import annotations

import base64
import gzip
import json
import os
import ssl
import stat
import sys
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path

import pytest

from easprobe import masking
from easprobe.auth import AuthConfig, BearerAuth, build_auth, parse_www_authenticate
from easprobe.certificates import load_client_certificate
from easprobe.config import Settings, apply_mapping, load_profile, validate_device_id
from easprobe.credentials import Secret, SecretSources, get_password
from easprobe.errors import (
    CertificateError,
    ConfigError,
    CredentialError,
    ProtocolError,
    SafetyError,
    StateError,
)
from easprobe.evidence import EvidenceRecord, EvidenceRecorder
from easprobe.httpmsg import load_capture, parse_burp_xml, parse_http
from easprobe.safety import ALLOW, BLOCK, CONFIRM, classify, enforce
from easprobe.session import StateStore, generate_device_id
from easprobe.tlsutil import classify_ssl_error, make_ssl_context
from easprobe.transport import HttpExchange
from easprobe.wbxml import decode, parse_xml

posix_only = pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")


# --- masking -----------------------------------------------------------------


def test_mask_headers() -> None:
    assert masking.mask_header("Authorization", "Basic dXNlcjpwYXNz") == "Basic [REDACTED]"
    assert masking.mask_header("Proxy-Authorization", "Basic abc") == "Basic [REDACTED]"
    assert masking.mask_header("Cookie", "a=1; b=2") == "a=[REDACTED]; b=[REDACTED]"
    assert masking.mask_header("Set-Cookie", "s=xyz; path=/; HttpOnly") == "s=[REDACTED]; path=/; HttpOnly"
    blob = "NTLM " + "T" * 60
    assert "TTTT" not in masking.mask_header("WWW-Authenticate", blob)
    assert masking.mask_header("WWW-Authenticate", 'Basic realm="x"') == 'Basic realm="x"'
    assert masking.mask_header("Content-Type", "text/plain") == "text/plain"


def test_mask_text() -> None:
    t = "POST / HTTP/1.1\r\nAuthorization: Basic dXNlcjpwYXNz\r\nCookie: a=b\r\n\r\nmail alice@example.test"
    out = masking.mask_text(t)
    assert "dXNlcjpwYXNz" not in out and "a=b" not in out and "alice@example.test" not in out
    assert "Authorization: Basic [REDACTED]" in out


def test_mask_xml_content_and_pii() -> None:
    root = parse_xml(
        "<Sync xmlns='AirSync' xmlns:e='Email' xmlns:b='AirSyncBase'><e:Subject>Secret plan</e:Subject>"
        "<e:From>Bob &lt;bob@example.test&gt;</e:From><b:Body><b:Data>body text</b:Data></b:Body>"
        "<SyncKey>5</SyncKey></Sync>"
    )
    masked = masking.mask_xml(root)
    xml = ET.tostring(masked, encoding="unicode")
    assert "Secret plan" not in xml and "bob@example.test" not in xml and "body text" not in xml
    assert "[REDACTED content, 9 chars]" in xml
    assert masked.findtext("{AirSync}SyncKey") == "5"  # protocol data stays visible
    # Original tree untouched.
    assert root.findtext("{Email}Subject") == "Secret plan"


def test_mask_tokens_are_stable_within_a_run() -> None:
    assert masking.token("x") == masking.token("x") != masking.token("y")


def test_mask_contacts_namespace() -> None:
    root = parse_xml(
        "<ApplicationData xmlns='AirSync' xmlns:c='Contacts'><c:FirstName>Don</c:FirstName></ApplicationData>"
    )
    assert "Don" not in ET.tostring(masking.mask_xml(root), encoding="unicode")


def test_mask_secret_header_keeps_protocol_values() -> None:
    assert masking.mask_secret_header("Authorization", "Basic dXNlcjpwYXNz") == "Basic [REDACTED]"
    assert masking.mask_secret_header("Proxy-Authorization", "NTLM TlRMTVNTUAAB") == "NTLM [REDACTED]"
    assert masking.mask_secret_header("Cookie", "a=1; b=2") == "a=[REDACTED]; b=[REDACTED]"
    assert masking.mask_secret_header("Set-Cookie", "s=xyz; path=/") == "s=[REDACTED]; path=/"
    assert "TTTT" not in masking.mask_secret_header("WWW-Authenticate", "Negotiate " + "T" * 60)
    assert masking.mask_secret_header("X-MS-PolicyKey", "3942919513") == "3942919513"
    loc = "https://mail.example.test/Microsoft-Server-ActiveSync?Cmd=Sync&User=alice"
    assert masking.mask_secret_header("Location", loc) == loc
    assert masking.mask_secret_header("Location", "https://u:pw@h/x") == "https://[REDACTED]@h/x"


def test_mask_secret_text_keeps_addresses_and_user() -> None:
    t = "Authorization: Basic dXNlcjpwYXNz\nCookie: a=b\nproxy http://bob:pw@proxy:8080 ?User=alice alice@example.test"
    out = masking.mask_secret_text(t)
    assert "dXNlcjpwYXNz" not in out and "a=b" not in out and "bob:pw" not in out
    assert "http://[REDACTED]@proxy:8080" in out
    assert "User=alice" in out and "alice@example.test" in out
    assert "bob:pw" not in masking.mask_text(t)


def test_mask_content_xml_keeps_protocol_and_personal_values() -> None:
    root = parse_xml(
        "<Sync xmlns='AirSync' xmlns:e='Email' xmlns:b='AirSyncBase' xmlns:p='Provision'>"
        "<e:Subject>Secret plan</e:Subject><b:Body><b:Data>body text</b:Data></b:Body>"
        "<p:PolicyKey>3942919513</p:PolicyKey><SyncKey>5</SyncKey></Sync>"
    )
    xml = ET.tostring(masking.mask_content_xml(root), encoding="unicode")
    assert "Secret plan" in xml and "3942919513" in xml and ">5<" in xml
    assert "body text" not in xml and "[REDACTED content, 9 chars]" in xml
    assert root.findtext("{AirSyncBase}Body/{AirSyncBase}Data") == "body text"


def test_console_modes() -> None:
    root = parse_xml(
        "<Settings xmlns='Settings'><Password>pw</Password><UserDisplayName>A</UserDisplayName></Settings>"
    )
    url = "https://h/Microsoft-Server-ActiveSync?Cmd=Sync&User=alice"
    assert masking.console_url(url, "analysis") == url
    assert "alice" not in (masking.console_url(url, "mask") or "")
    assert masking.console_value("alice", "analysis") == "alice"
    assert masking.console_value("alice", "mask") != "alice"
    assert masking.console_value(None, "mask") is None
    analysis = ET.tostring(masking.console_xml(root, "analysis"), encoding="unicode")
    assert ">pw<" not in analysis and ">A<" in analysis
    assert ">A<" not in ET.tostring(masking.console_xml(root, "mask"), encoding="unicode")
    assert masking.console_xml(root, "unmask") is root
    for mode in ("analysis", "mask", "unmask"):
        headers = dict(masking.console_headers([("Authorization", "Basic abc"), ("Cookie", "c=1")], mode))
        assert headers == {"Authorization": "Basic [REDACTED]", "Cookie": "c=[REDACTED]"}


# --- safety ---------------------------------------------------------------------


def _x(s: str) -> ET.Element:
    return parse_xml(s)


def test_safety_allowlist() -> None:
    for cmd in ("MoveItems", "FolderDelete", "Search", "Ping", "SmartForward", "Unknown"):
        assert classify(cmd, None).level == BLOCK
    assert classify("FolderSync", None).level == ALLOW


def test_safety_blocks_remote_wipe_ack_and_deletes() -> None:
    wipe = _x("<Provision xmlns='Provision'><RemoteWipe><Status>1</Status></RemoteWipe></Provision>")
    assert classify("Provision", wipe).level == BLOCK
    wipe2 = _x(
        "<Provision xmlns='Provision'><AccountOnlyRemoteWipe><Status>1</Status></AccountOnlyRemoteWipe></Provision>"
    )
    assert classify("Provision", wipe2).level == BLOCK
    delete = _x(
        "<Sync xmlns='AirSync'><Collections><Collection><SyncKey>1</SyncKey><CollectionId>1</CollectionId>"
        "<Commands><Delete><ServerId>1:1</ServerId></Delete></Commands></Collection></Collections></Sync>"
    )
    assert classify("Sync", delete).level == BLOCK
    empty = _x(
        "<ItemOperations xmlns='ItemOperations' xmlns:a='AirSync'><EmptyFolderContents>"
        "<a:CollectionId>1</a:CollectionId></EmptyFolderContents></ItemOperations>"
    )
    assert classify("ItemOperations", empty).level == BLOCK
    with pytest.raises(SafetyError):
        enforce(classify("Sync", delete), confirmed=True)  # confirmation cannot override a block


def test_safety_confirm_required_for_state_changes() -> None:
    add = _x(
        "<Sync xmlns='AirSync'><Collections><Collection><SyncKey>1</SyncKey><CollectionId>1</CollectionId>"
        "<Commands><Change><ServerId>1:1</ServerId></Change></Commands></Collection></Collections></Sync>"
    )
    v = classify("Sync", add)
    assert v.level == CONFIRM
    with pytest.raises(SafetyError):
        enforce(v, confirmed=False)
    enforce(v, confirmed=True)
    assert classify("SendMail", None).level == CONFIRM
    sset = _x("<Settings xmlns='Settings'><Oof><Set><OofState>1</OofState></Set></Oof></Settings>")
    assert classify("Settings", sset).level == CONFIRM
    sget = _x("<Settings xmlns='Settings'><Oof><Get><BodyType>Text</BodyType></Get></Oof></Settings>")
    assert classify("Settings", sget).level == ALLOW


# --- state ----------------------------------------------------------------------


def test_device_id_validation() -> None:
    validate_device_id("ABC123")
    validate_device_id(generate_device_id())
    assert len(generate_device_id()) == 32 and generate_device_id().startswith("EASP")
    for bad in ("", "a" * 33, "has-dash", "ümlaut", "a b"):
        with pytest.raises(ConfigError):
            validate_device_id(bad)


@posix_only
def test_state_store_permissions_and_separation(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "st")
    a = store.load("https://a.example.test/eas", "user", None, "T")
    b = store.load("https://b.example.test/eas", "user", None, "T")
    assert a.device_id != b.device_id
    a.policy_key = "123"
    p = store.save(a, requested_device_id=None)
    store.save(b, requested_device_id=None)
    assert stat.S_IMODE(p.stat().st_mode) == 0o600
    assert stat.S_IMODE(p.parent.stat().st_mode) == 0o700
    again = store.load("https://a.example.test/eas", "user", None, "T")
    assert again.device_id == a.device_id and again.policy_key == "123"
    other_user = store.load("https://a.example.test/eas", "user2", None, "T")
    assert other_user.policy_key is None
    data = json.loads(p.read_text())
    assert not ({"password", "cookie", "cookies", "authorization"} & {k.lower() for k in data})
    assert len(store.list()) == 2
    assert store.reset("https://a.example.test/eas", "user", None)
    assert not store.reset("https://a.example.test/eas", "user", None)


def test_state_explicit_device_id_mismatch(tmp_path: Path) -> None:
    store = StateStore(tmp_path)
    s = store.load("https://a.example.test/eas", "u", "DEV1", "T")
    path = store.save(s, requested_device_id="DEV1")
    data = json.loads(path.read_text())
    data["device_id"] = "OTHER"
    path.write_text(json.dumps(data))
    with pytest.raises(StateError):
        store.load("https://a.example.test/eas", "u", "DEV1", "T")


def test_state_corrupt(tmp_path: Path) -> None:
    store = StateStore(tmp_path)
    store.path_for("https://x/eas", "u", None).write_text("{not json")
    with pytest.raises(StateError):
        store.load("https://x/eas", "u", None, "T")


# --- secrets / config -------------------------------------------------------------


def test_secret_repr_hides_value() -> None:
    s = Secret("hunter2")
    assert "hunter2" not in repr(s) and "hunter2" not in str(s) and "hunter2" not in f"{s}"
    assert s.reveal() == "hunter2"
    cfg = AuthConfig("basic", "u", None, s)
    assert "hunter2" not in repr(cfg)
    assert "hunter2" not in repr(BearerAuth(Secret("tok")))


def test_password_file_and_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    f = tmp_path / "pw"
    f.write_text("from-file\nignored\n")
    f.chmod(0o600)
    assert get_password(SecretSources(password_file=str(f)), username="u").reveal() == "from-file"
    monkeypatch.setenv("EASPROBE_PASSWORD", "from-env")
    assert get_password(SecretSources(interactive=False), username="u").reveal() == "from-env"
    monkeypatch.delenv("EASPROBE_PASSWORD")
    with pytest.raises(CredentialError):
        get_password(SecretSources(interactive=False), username="u")
    assert get_password(SecretSources(interactive=False), username="u", required=False) is None
    with pytest.raises(CredentialError):
        get_password(SecretSources(password_file=str(tmp_path / "missing")), username="u")


@posix_only
def test_password_file_world_readable_warns(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    f = tmp_path / "pw"
    f.write_text("x\n")
    f.chmod(0o644)
    get_password(SecretSources(password_file=str(f)), username="u")
    assert "chmod 600" in capsys.readouterr().err


def test_password_stdin(monkeypatch: pytest.MonkeyPatch) -> None:
    import io

    monkeypatch.setattr(sys, "stdin", io.StringIO("piped\n"))
    assert get_password(SecretSources(password_stdin=True), username="u").reveal() == "piped"


def test_profile_rejects_secrets(tmp_path: Path) -> None:
    p = tmp_path / "p.toml"
    p.write_text('url = "https://x"\npassword = "nope"\n')
    with pytest.raises(ConfigError, match="secret"):
        load_profile(p)
    p.write_text('url = "https://x"\nunknown_key = 1\n')
    data = load_profile(p)
    with pytest.raises(ConfigError, match="Unknown setting"):
        apply_mapping(Settings(), data, source=str(p))


def test_settings_defaults_are_safe() -> None:
    s = Settings()
    assert s.verify_tls is True
    assert s.max_requests == 20 and s.max_retries == 0 and s.request_delay > 0
    assert s.evidence_level == "redacted"


@pytest.mark.parametrize(
    "changes",
    [
        {"url": "ftp://x/"},
        {"url": "https://x/", "max_requests": 501},
        {"url": "https://x/", "max_retries": 4},
        {"url": "https://x/", "request_delay": -1},
        {"url": "https://x/", "connect_timeout": 0},
        {"url": "https://user:pw@x/"},
    ],
)
def test_settings_validation(changes: dict[str, object]) -> None:
    s = Settings()
    for k, v in changes.items():
        setattr(s, k, v)
    with pytest.raises(ConfigError):
        s.validate()


def test_auth_builders() -> None:
    with pytest.raises(ConfigError):
        build_auth(AuthConfig("basic", None, None, Secret("x")))
    with pytest.raises(ConfigError):
        build_auth(AuthConfig("basic", "u", None, None))
    with pytest.raises(ConfigError):
        build_auth(AuthConfig("bearer"))
    with pytest.raises(ConfigError):
        build_auth(AuthConfig("kerberos", "u", None, Secret("x")))  # not implemented -> refused
    assert build_auth(AuthConfig("none")) is None
    assert AuthConfig("ntlm", "user", "CORP").principal() == "CORP\\user"
    assert AuthConfig("ntlm", "user@corp.example", "CORP").principal() == "user@corp.example"
    assert parse_www_authenticate(["Negotiate, NTLM", 'Basic realm="x"']) == ["Negotiate", "NTLM", "Basic"]


# --- certificates -------------------------------------------------------------------


def test_load_combined_pem(pki) -> None:  # type: ignore[no-untyped-def]
    cc = load_client_certificate(str(pki.client_pem_combined))
    assert cc.info.subject == "CN=test-device"
    assert cc.warnings() == []


def test_load_der_cert_with_encrypted_key(pki) -> None:  # type: ignore[no-untyped-def]
    calls: list[str] = []

    def provider(label: str) -> Secret:
        calls.append(label)
        return Secret("keypass")

    cc = load_client_certificate(str(pki.client_crt), str(pki.client_key_encrypted), password_provider=provider)
    assert cc.info.subject == "CN=test-device" and calls


def test_load_pkcs12(pki) -> None:  # type: ignore[no-untyped-def]
    cc = load_client_certificate(str(pki.client_p12), password_provider=lambda _l: Secret("p12pass"))
    assert cc.info.subject == "CN=test-device"
    assert len(cc.chain) == 1


def test_wrong_passwords(pki) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(CertificateError):
        load_client_certificate(str(pki.client_p12), password_provider=lambda _l: Secret("wrong"))
    with pytest.raises(CertificateError):
        load_client_certificate(
            str(pki.client_crt), str(pki.client_key_encrypted), password_provider=lambda _l: Secret("wrong")
        )
    with pytest.raises(CertificateError):
        load_client_certificate(str(pki.client_crt), str(pki.client_key_encrypted))


def test_key_mismatch_and_missing_key(pki, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(CertificateError):
        load_client_certificate(str(pki.client_crt), str(pki.other_ca_client_pem))
    with pytest.raises(CertificateError, match="no private key"):
        load_client_certificate(str(pki.ca_pem))
    with pytest.raises(CertificateError):
        load_client_certificate(str(tmp_path / "missing.pem"))
    with pytest.raises(CertificateError):
        load_client_certificate(str(pki.client_p12), str(pki.client_key_encrypted))


def test_client_cert_loads_into_context_without_leaving_files(
    pki,
    tmp_path: Path,  # type: ignore[no-untyped-def]
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    import tempfile

    monkeypatch.setattr(tempfile, "tempdir", None)
    cc = load_client_certificate(str(pki.client_pem_combined))
    ctx = make_ssl_context(verify=True, ca_bundle=str(pki.ca_pem), min_version="default", client_cert=cc)
    assert isinstance(ctx, ssl.SSLContext)
    assert list(tmp_path.iterdir()) == []


def test_ssl_context_defaults() -> None:
    ctx = make_ssl_context(verify=True, ca_bundle=None, min_version="default", client_cert=None)
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
    ctx = make_ssl_context(verify=True, ca_bundle=None, min_version="1.2", client_cert=None)
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2


@pytest.mark.parametrize(
    ("msg", "fragment"),
    [
        ("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self-signed certificate", "untrusted"),
        ("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: Hostname mismatch", "host name"),
        ("[SSL: TLSV13_ALERT_CERTIFICATE_REQUIRED] tlsv13 alert certificate required", "client certificate"),
        ("[SSL: WRONG_VERSION_NUMBER] wrong version number", "did not answer with TLS"),
        ("something odd", "TLS error"),
    ],
)
def test_classify_ssl_error(msg: str, fragment: str) -> None:
    assert fragment.lower() in classify_ssl_error(msg)[0].lower()


# --- evidence -------------------------------------------------------------------------


def _exchange() -> HttpExchange:
    return HttpExchange(
        started_at="2026-01-01T00:00:00Z",
        method="POST",
        url="https://h.example.test/x?Cmd=Sync",
        request_headers=[("Authorization", "Basic dXNlcjpzM2NyZXQ="), ("Cookie", "sess=abc")],
        request_body=b"",
        status_code=200,
        reason="OK",
        response_headers=[("Set-Cookie", "sess=def; path=/")],
        response_body=b"",
    )


@posix_only
@pytest.mark.parametrize("level", ["minimal", "redacted", "full"])
def test_evidence_levels(tmp_path: Path, level: str) -> None:
    rec = EvidenceRecorder(tmp_path, level)
    root = parse_xml("<Sync xmlns='AirSync' xmlns:e='Email'><e:Subject>Top secret</e:Subject></Sync>")
    path = rec.record(EvidenceRecord(exchange=_exchange(), label="sync/../x", request_root=root, response_root=root))
    assert path.parent == rec.directory  # label cannot escape the run directory
    assert stat.S_IMODE(rec.directory.stat().st_mode) == 0o700
    blob = "".join(p.read_bytes().decode("latin-1") for p in rec.directory.iterdir())
    for p in rec.directory.iterdir():
        assert stat.S_IMODE(p.stat().st_mode) == 0o600
    if level == "full":
        assert "dXNlcjpzM2NyZXQ=" in blob and "Top secret" in blob
    else:
        assert (
            "dXNlcjpzM2NyZXQ=" not in blob and "sess=abc" not in blob and "def" not in blob.split("Set-Cookie")[1][:30]
        )
        assert "Top secret" not in blob
    if level == "redacted":
        red = next(p for p in rec.directory.iterdir() if p.name.endswith(".redacted.wbxml"))
        assert decode(red.read_bytes()).root.tag == "{AirSync}Sync"


# --- capture parsing -------------------------------------------------------------------


def test_parse_http_request_and_chunked_gzip_response() -> None:
    req = b"POST /Microsoft-Server-ActiveSync?Cmd=Sync&User=u&DeviceId=D&DeviceType=T HTTP/1.1\r\nHost: h\r\n\r\nX"
    m = parse_http(req)
    assert m.kind == "request" and m.method == "POST" and "Cmd=Sync" in m.query
    body = gzip.compress(b"\x03\x01\x6a\x00\x45\x01")
    chunked = f"{len(body):x}\r\n".encode() + body + b"\r\n0\r\n\r\n"
    resp = (
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n"
        b"Content-Type: application/vnd.ms-sync.wbxml\r\n\r\n" + chunked
    )
    m = parse_http(resp)
    assert m.status_code == 200 and m.body == b"\x03\x01\x6a\x00\x45\x01"


def test_parse_http_deflate_and_bomb() -> None:
    raw = zlib.compress(b"abc")
    m = parse_http(b"HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\n\r\n" + raw)
    assert m.body == b"abc"
    bomb = gzip.compress(b"\x00" * (65 * 1024 * 1024))
    m = parse_http(b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n" + bomb)
    assert any("exceeds" in n for n in m.notes)
    assert len(m.body) == len(bomb)


def test_parse_http_malformed() -> None:
    with pytest.raises(ProtocolError):
        parse_http(b"garbage")
    with pytest.raises(ProtocolError):
        parse_http(b"HTTP/1.1 abc\r\n\r\n")


def test_burp_xml_export() -> None:
    req = base64.b64encode(b"POST /Microsoft-Server-ActiveSync?Cmd=FolderSync HTTP/1.1\r\nHost: h\r\n\r\n").decode()
    resp = base64.b64encode(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").decode()
    xml = (
        f'<?xml version="1.0"?><!DOCTYPE items [<!ELEMENT items (item*)>]><items burpVersion="x"><item>'
        f'<url><![CDATA[https://h/x]]></url><request base64="true">{req}</request>'
        f'<response base64="true">{resp}</response></item></items>'
    ).encode()
    items = load_capture(xml)
    assert len(items) == 1 and items[0].request is not None and items[0].response is not None
    assert items[0].response.status_code == 200


def test_burp_xml_rejects_entities() -> None:
    evil = b'<?xml version="1.0"?><!DOCTYPE items [<!ENTITY x SYSTEM "file:///etc/passwd">]><items>&x;</items>'
    with pytest.raises(ProtocolError):
        parse_burp_xml(evil)


def test_redact_url() -> None:
    assert masking.redact_url("http://alice:s3cret@127.0.0.1:8080") == "http://[REDACTED]@127.0.0.1:8080"
    assert masking.redact_url("http://127.0.0.1:8080") == "http://127.0.0.1:8080"
    assert masking.redact_url(None) is None


@posix_only
def test_cli_output_files_are_owner_only(tmp_path: Path) -> None:
    from easprobe.cli import main

    xml = tmp_path / "in.xml"
    xml.write_text("<FolderSync xmlns='FolderHierarchy'><SyncKey>0</SyncKey></FolderSync>")
    out = tmp_path / "out.wbxml"
    assert main(["encode", str(xml), "-o", str(out)]) == 0
    assert stat.S_IMODE(out.stat().st_mode) == 0o600


@pytest.mark.parametrize("legacy", [True, False])
def test_pkcs12_encryption_variants(tmp_path: Path, pki, legacy: bool) -> None:  # type: ignore[no-untyped-def]
    # Older Windows/OpenSSL exports use PBE-SHA1-3DES; current ones use PBES2/AES.
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.serialization import pkcs12

    cc = load_client_certificate(str(pki.client_pem_combined))
    builder = serialization.PrivateFormat.PKCS12.encryption_builder()
    if legacy:
        builder = builder.key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC).hmac_hash(hashes.SHA1())  # noqa: S303 - legacy format under test
    else:
        builder = builder.key_cert_algorithm(pkcs12.PBES.PBESv2SHA256AndAES256CBC)
    blob = pkcs12.serialize_key_and_certificates(b"x", cc.private_key, cc.certificate, None, builder.build(b"pw"))
    path = tmp_path / "c.pfx"
    path.write_bytes(blob)
    loaded = load_client_certificate(str(path), password_provider=lambda _l: Secret("pw"))
    assert loaded.info.sha256 == cc.info.sha256
