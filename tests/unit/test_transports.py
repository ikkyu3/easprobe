"""Unit tests for transport selection, the curl transport helpers and Windows-related text handling."""

from __future__ import annotations

import io
import os
import sys
from pathlib import Path

import pytest

from easprobe import credentials, winstore
from easprobe.auth import AuthConfig
from easprobe.config import Settings, load_profile
from easprobe.credentials import Secret, SecretSources, get_password
from easprobe.curl import (
    CurlInfo,
    CurlTLS,
    CurlTransport,
    classify_curl_error,
    curl_environment,
    parse_version_output,
    quote,
    split_response,
)
from easprobe.errors import (
    CertificateError,
    ConfigError,
    CredentialError,
    NetworkError,
    ProxyError,
    SafetyError,
    TLSError,
)
from easprobe.evidence import write_private
from easprobe.runtime import select_transport
from easprobe.textfiles import decode_text
from easprobe.transport import TransportOptions

LINUX_V = """curl 8.5.0 (x86_64-pc-linux-gnu) libcurl/8.5.0 OpenSSL/3.0.13 zlib/1.3 brotli/1.1.0 nghttp2/1.59.0
Release-Date: 2023-12-06
Protocols: dict file ftp ftps gopher gophers http https imap imaps
Features: alt-svc AsynchDNS brotli GSS-API HSTS HTTP2 HTTPS-proxy IDN IPv6 Kerberos Largefile libz NTLM SSL
"""
WINDOWS_V = """curl 8.9.1 (Windows) libcurl/8.9.1 Schannel zlib/1.3.1 WinIDN
Release-Date: 2024-07-31
Protocols: dict file ftp ftps http https imap imaps ldap ldaps mqtt pop3 pop3s smb smbs smtp smtps telnet tftp
Features: AsynchDNS HSTS HTTPS-proxy IDN IPv6 Kerberos Largefile libz NTLM SPNEGO SSL SSPI threadsafe Unicode
"""
MULTISSL_V = """curl 8.10.0 (x86_64-w64-mingw32) libcurl/8.10.0 OpenSSL/3.2.1 (Schannel) zlib/1.3.1 libssh2/1.11.0
Features: AsynchDNS HTTPS-proxy IPv6 Largefile libz MultiSSL NTLM SSL SSPI
"""


def _curl(text: str = WINDOWS_V) -> CurlInfo:
    return parse_version_output("curl", text)


def _transport(curl: CurlInfo | None = None, **opts: object) -> CurlTransport:
    options = TransportOptions(base_url="https://mail.example.test/Microsoft-Server-ActiveSync", **opts)  # type: ignore[arg-type]
    return CurlTransport(options, curl or _curl(LINUX_V))


# --- curl -V parsing --------------------------------------------------------------------------


def test_parse_version_detects_the_active_tls_backend() -> None:
    linux = _curl(LINUX_V)
    assert linux.version == "8.5.0" and linux.ssl_backend == "OpenSSL/3.0.13" and not linux.schannel
    assert linux.has("ntlm") and not linux.has("SSPI")
    win = _curl(WINDOWS_V)
    assert win.ssl_backend == "Schannel" and win.schannel and win.has("SSPI")
    # A MultiSSL build lists inactive backends in parentheses: the default here is OpenSSL.
    multi = _curl(MULTISSL_V)
    assert multi.ssl_backend == "OpenSSL/3.2.1" and not multi.schannel


def test_parse_version_rejects_other_programs() -> None:
    with pytest.raises(ConfigError):
        parse_version_output("x", "Usage: something else\n")


# --- config file quoting ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("plain", '"plain"'),
        ('a"b', '"a\\"b"'),
        ("C:\\path\\x", '"C:\\\\path\\\\x"'),
        ("tab\there", '"tab\there"'),
        ("$(id) `id` ; | & --insecure", '"$(id) `id` ; | & --insecure"'),
    ],
)
def test_quote_escapes_quotes_and_backslashes(value: str, expected: str) -> None:
    assert quote(value) == expected


@pytest.mark.parametrize("value", ["a\nb", "a\rinsecure", "nul\x00", "esc\x1b", "del\x7f"])
def test_quote_refuses_line_breaks_and_control_characters(value: str) -> None:
    with pytest.raises(SafetyError):
        quote(value)


def test_config_holds_credentials_and_one_option_per_line() -> None:
    t = CurlTransport(
        TransportOptions(base_url="https://mail.example.test/Microsoft-Server-ActiveSync"),
        _curl(LINUX_V),
        auth=AuthConfig("basic", username="user", password=Secret('p"w\\d --insecure')),
    )
    cfg = t.config("POST", t.url_for("Cmd=Sync"), [("Content-Type", "application/vnd.ms-sync.wbxml")], b"x", True)
    lines = cfg.splitlines()
    assert "insecure" not in lines and "url = " in cfg
    assert 'proto = "=https"' in lines and 'noproxy = "*"' in lines
    assert 'data-binary = "@body.bin"' in lines
    auth = [ln for ln in lines if ln.startswith('header = "Authorization: Basic ')]
    assert len(auth) == 1
    # Without credentials requested, none are written.
    assert "Authorization" not in t.config("OPTIONS", t.url_for(), [], None, False)


def test_config_ntlm_uses_curl_and_header_injection_is_refused() -> None:
    t = CurlTransport(
        TransportOptions(base_url="https://mail.example.test/Microsoft-Server-ActiveSync"),
        _curl(LINUX_V),
        auth=AuthConfig("ntlm", username="user", domain="LAB", password=Secret("pw")),
    )
    cfg = t.config("OPTIONS", t.url_for(), [], None, True)
    assert "ntlm" in cfg.splitlines() and 'user = "LAB\\\\user:pw"' in cfg
    with pytest.raises(SafetyError):
        t.config("OPTIONS", t.url_for(), [("X-Test", "a\r\nX-Injected: 1")], None, True)


def test_config_tls_options() -> None:
    t = CurlTransport(
        TransportOptions(
            base_url="https://mail.example.test/eas", verify=False, ca_bundle="ca.pem", proxy="http://127.0.0.1:8080"
        ),
        _curl(WINDOWS_V),
        tls=CurlTLS(client_cert="CurrentUser\\MY\\" + "AB" * 20, min_version="1.2", revoke_best_effort=True),
    )
    lines = t.config("OPTIONS", t.url_for(), [], None, False).splitlines()
    for expected in (
        "insecure",
        "tlsv1.2",
        "ssl-revoke-best-effort",
        'cacert = "ca.pem"',
        f'cert = "CurrentUser\\\\MY\\\\{"AB" * 20}"',
        'proxy = "http://127.0.0.1:8080"',
    ):
        assert expected in lines


def test_curl_transport_refuses_unsupported_combinations() -> None:
    opts = TransportOptions(base_url="https://mail.example.test/eas")
    with pytest.raises(ConfigError, match="Schannel"):
        CurlTransport(opts, _curl(LINUX_V), tls=CurlTLS(revoke_best_effort=True))
    with pytest.raises(ConfigError, match="no-ntlm-cbt"):
        CurlTransport(
            opts,
            _curl(LINUX_V),
            auth=AuthConfig("ntlm", username="u", password=Secret("p"), ntlm_channel_binding=False),
        )
    no_ntlm = _curl(LINUX_V.replace(" NTLM", ""))
    with pytest.raises(ConfigError, match="NTLM"):
        CurlTransport(opts, no_ntlm, auth=AuthConfig("ntlm", username="u", password=Secret("p")))
    with pytest.raises(ConfigError):
        CurlTransport(opts, _curl(LINUX_V), auth=AuthConfig("basic", username="u"))


def test_curl_environment_drops_proxy_and_trust_overrides(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example.test:3128")
    monkeypatch.setenv("CURL_CA_BUNDLE", "/tmp/evil.pem")
    monkeypatch.setenv("CURL_SSL_BACKEND", "openssl")
    env = curl_environment()
    assert not {"HTTPS_PROXY", "CURL_CA_BUNDLE", "CURL_SSL_BACKEND"} & {k.upper() for k in env}


# --- response parsing -------------------------------------------------------------------------

OK = b"HTTP/1.1 200 OK\r\nContent-Type: application/vnd.ms-sync.wbxml\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\n"
CHALLENGE = b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM abc\r\nContent-Length: 0\r\n\r\n"


def test_split_response_with_auth_round_trip_and_binary_body() -> None:
    body = b"\x03\x01j\x00\r\n\r\nHTTP/1.1 200 OK\r\n\x1a\x00"
    blocks, payload = split_response(CHALLENGE + OK + body, len(body))
    assert [b.status for b in blocks] == [401, 200]
    assert payload == body
    assert blocks[-1].headers.count(("Set-Cookie", "a=1")) == 1 and ("Set-Cookie", "b=2") in blocks[-1].headers
    assert blocks[-1].version == "HTTP/1.1" and blocks[-1].reason == "OK"


def test_split_response_without_size_skips_interim_responses() -> None:
    cont = b"HTTP/1.1 100 Continue\r\n\r\n"
    blocks, payload = split_response(cont + CHALLENGE + OK + b"data", None)
    assert [b.status for b in blocks] == [100, 401, 200]
    assert payload == b"data"


def test_split_response_empty_output() -> None:
    assert split_response(b"", 0) == ([], b"")


# --- error classification ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("code", "message", "cls", "fragment"),
    [
        (
            60,
            "schannel: SEC_E_UNTRUSTED_ROOT (0x80090325) - The certificate chain was issued by an untrusted authority.",
            TLSError,
            "untrusted issuer",
        ),
        (60, "schannel: SEC_E_WRONG_PRINCIPAL (0x80090322)", TLSError, "host name"),
        (
            35,
            "schannel: CRYPT_E_NO_REVOCATION_CHECK (0x80092012) - The revocation function was unable to check",
            TLSError,
            "Revocation",
        ),
        (35, "schannel: CRYPT_E_REVOKED (0x80092010)", TLSError, "revoked"),
        (35, "schannel: next InitializeSecurityContext failed: SEC_E_ILLEGAL_MESSAGE (0x80090326)", TLSError, "alert"),
        (58, "schannel: Failed to find certificate in store", CertificateError, "client certificate"),
        (
            35,
            "schannel: AcquireCredentialsHandle failed: SEC_E_NO_CREDENTIALS (0x8009030e)",
            CertificateError,
            "private key",
        ),
        (60, "SSL certificate problem: self-signed certificate in certificate chain", TLSError, "untrusted"),
        (6, "Could not resolve host: mail.example.test", NetworkError, "DNS"),
        (7, "Failed to connect to 127.0.0.1 port 9 after 0 ms: Connection refused", NetworkError, "refused"),
        (28, "Connection timed out after 10001 milliseconds", NetworkError, "TCP connection"),
        (56, "Recv failure: Connection reset by peer", NetworkError, "reset"),
        (5, "Could not resolve proxy: proxy.example.test", ProxyError, "Proxy"),
    ],
)
def test_classify_curl_error(code: int, message: str, cls: type, fragment: str) -> None:
    err = classify_curl_error(code, message, TransportOptions(base_url="https://x.example.test/"))
    assert isinstance(err, cls)
    assert fragment.lower() in err.message.lower()


def test_connect_failure_with_proxy_is_a_proxy_error() -> None:
    opts = TransportOptions(base_url="https://x.example.test/", proxy="http://127.0.0.1:9")
    assert isinstance(classify_curl_error(7, "Failed to connect to 127.0.0.1 port 9", opts), ProxyError)


# --- transport selection ----------------------------------------------------------------------

THUMB = "0123456789ABCDEF0123456789ABCDEF01234567"


def test_auto_selects_curl_only_for_store_certificates(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(winstore, "available", lambda: True)
    assert select_transport(Settings()) == "requests"
    assert select_transport(Settings(client_cert="c.pem")) == "requests"
    assert select_transport(Settings(cert_thumbprint=THUMB)) == "curl"
    assert select_transport(Settings(transport="curl")) == "curl"


@pytest.mark.parametrize(
    ("settings", "fragment"),
    [
        (Settings(transport="requests", cert_thumbprint=THUMB), "curl transport"),
        (Settings(transport="curl", client_cert="c.pem"), "requests transport"),
        (Settings(revocation_best_effort=True), "Schannel"),
        (Settings(cert_thumbprint=THUMB, revocation_best_effort=True, verify_tls=False), "no effect with --insecure"),
    ],
)
def test_unsupported_combinations_are_config_errors(
    monkeypatch: pytest.MonkeyPatch, settings: Settings, fragment: str
) -> None:
    monkeypatch.setattr(winstore, "available", lambda: True)
    with pytest.raises(ConfigError, match=fragment):
        select_transport(settings)


def test_store_certificate_needs_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(winstore, "available", lambda: False)
    with pytest.raises(ConfigError, match="only available on Windows"):
        select_transport(Settings(cert_thumbprint=THUMB))


def test_file_and_store_certificate_are_exclusive() -> None:
    with pytest.raises(ConfigError, match="either"):
        Settings(url="https://x.example.test/", client_cert=__file__, cert_thumbprint=THUMB).validate()
    with pytest.raises(ConfigError, match="transport"):
        Settings(url="https://x.example.test/", transport="winhttp").validate()


# --- thumbprints ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        THUMB,
        THUMB.lower(),
        "\u200e" + " ".join(THUMB[i : i + 2] for i in range(0, 40, 2)),  # copied from the certificate dialog
        ":".join(THUMB[i : i + 2] for i in range(0, 40, 2)),
    ],
)
def test_normalize_thumbprint(value: str) -> None:
    assert winstore.normalize_thumbprint(value) == THUMB


@pytest.mark.parametrize("value", ["", "XYZ", THUMB[:-1], THUMB + "00", "CurrentUser\\MY\\" + THUMB])
def test_invalid_thumbprints(value: str) -> None:
    with pytest.raises(ConfigError, match="40 hexadecimal"):
        winstore.normalize_thumbprint(value)


@pytest.mark.skipif(sys.platform == "win32", reason="checks the behaviour on other systems")
def test_store_is_unavailable_outside_windows() -> None:
    assert not winstore.available()
    with pytest.raises(ConfigError, match="only available on Windows"):
        winstore.list_certificates()


def test_store_certificate_details(pki) -> None:  # type: ignore[no-untyped-def]
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization

    cert = x509.load_pem_x509_certificate(pki.client_pem_combined.read_bytes())
    der = cert.public_bytes(serialization.Encoding.DER)
    sc = winstore.StoreCertificate(der, has_private_key=False)
    assert sc.thumbprint == cert.fingerprint(hashes.SHA1()).hex().upper()  # noqa: S303
    assert sc.curl_spec == f"CurrentUser\\MY\\{sc.thumbprint}"
    assert sc.as_dict()["store"] == "CurrentUser\\MY"
    assert sc.warnings()[0].startswith("no private key")


# --- text files and console (code pages, BOMs, binary output) -------------------------------


@pytest.mark.parametrize(
    "data",
    [
        "pässwörd\n".encode(),
        b"\xef\xbb\xbf" + "pässwörd\r\n".encode(),
        "pässwörd\r\n".encode("utf-16"),  # PowerShell 5.1 Out-File default
        "pässwörd\n".encode("utf-16-be").join([b"\xfe\xff", b""]),
    ],
)
def test_secret_files_written_by_windows_tools(tmp_path: Path, data: bytes) -> None:
    f = tmp_path / "pw.txt"
    f.write_bytes(data)
    assert get_password(SecretSources(password_file=str(f)), username="u").reveal() == "pässwörd"  # type: ignore[union-attr]
    assert decode_text(data).strip() == "pässwörd"


def test_secret_file_in_a_legacy_code_page_is_rejected(tmp_path: Path) -> None:
    f = tmp_path / "pw.txt"
    f.write_bytes("pässwörd".encode("cp1252"))
    with pytest.raises(CredentialError, match="UTF-8 or UTF-16"):
        get_password(SecretSources(password_file=str(f)), username="u")


def test_password_stdin_is_read_as_utf8(monkeypatch: pytest.MonkeyPatch) -> None:
    raw = io.TextIOWrapper(io.BytesIO(b"\xef\xbb\xbfp\xc3\xa4ss\r\nignored\n"), encoding="cp1252")
    monkeypatch.setattr(credentials.sys, "stdin", raw)
    assert get_password(SecretSources(password_stdin=True), username="u").reveal() == "päss"  # type: ignore[union-attr]


def test_profile_with_bom(tmp_path: Path) -> None:
    f = tmp_path / "profile.toml"
    f.write_bytes(b'\xef\xbb\xbfurl = "https://mail.example.test/Microsoft-Server-ActiveSync"\n')
    assert load_profile(f)["url"].startswith("https://")
    f.write_bytes('url = "https://mail.example.test/eas"\r\n'.encode("utf-16"))
    assert load_profile(f)["url"] == "https://mail.example.test/eas"


def test_private_files_are_written_in_binary_mode(tmp_path: Path) -> None:
    data = bytes(range(256)) + b"\r\n\n\x1a"
    f = tmp_path / "out.wbxml"
    write_private(f, data)
    assert f.read_bytes() == data
    if os.name == "posix":
        assert f.stat().st_mode & 0o077 == 0


def test_closed_handshake_mentions_a_missing_client_certificate() -> None:
    from easprobe.tlsutil import classify_ssl_error

    summary, hint, causes = classify_ssl_error(
        "[SSL: UNEXPECTED_EOF_WHILE_READING] EOF occurred in violation of protocol"
    )
    assert "closed" in summary and hint and any("client certificate" in c for c in causes)


# --- masking of shared output -----------------------------------------------------------------


def test_mask_mode_hides_thumbprints_and_the_home_directory() -> None:
    from easprobe.masking import console_text, home_relative, mask_identity

    home = str(Path.home())
    text = f"No certificate with thumbprint {THUMB.lower()} in CurrentUser\\MY; read {home}{os.sep}pw.txt"
    masked = console_text(text, "mask")
    assert THUMB.lower() not in masked and home not in masked and "pw.txt" in masked
    # The same token as cert-list --mask uses for the thumbprint.
    assert str(mask_identity({"thumbprint": THUMB})["thumbprint"]) in masked
    assert console_text(text, "analysis") == text
    assert home_relative(home + "x") == home + "x"
    assert console_text("SHA-256 " + "ab" * 32, "mask") == "SHA-256 " + "ab" * 32


def test_mask_identity_covers_names_and_fingerprints() -> None:
    from easprobe.masking import mask_identity

    info: dict[str, object] = {
        "subject": "CN=device-01,O=Example Org",
        "issuer": "CN=Example Issuing CA",
        "serial": "1A2B",
        "thumbprint": THUMB,
        "sha256": "AB:" * 31 + "AB",
        "subject_alt_names": ["device-01.example.test"],
        "not_after": "2030-01-01T00:00:00+00:00",
        "key_provider": "Microsoft Software Key Storage Provider",
    }
    masked = mask_identity(info)
    for key in ("subject", "issuer", "serial", "thumbprint", "sha256"):
        assert str(masked[key]).startswith("[REDACTED:cert:"), key
    assert masked["subject_alt_names"] != info["subject_alt_names"]
    assert masked["not_after"] == info["not_after"] and masked["key_provider"] == info["key_provider"]
