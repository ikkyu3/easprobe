"""Client certificates from the Windows certificate store, used through Schannel curl.

Windows only, and only with EASPROBE_TEST_CERT_STORE=1: the tests import throw-away certificates with
NON-EXPORTABLE private keys into CurrentUser\\MY and remove them afterwards. CI sets the variable; on a
workstation, set it only if that is acceptable for the account. The server is the local mock, not
Exchange.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs12

from conftest import base_args
from easprobe.cli import main
from easprobe.curl import detect_curl
from mock_eas import PKI, MockConfig, MockServer, issue_client_cert, make_pki

pytestmark = pytest.mark.skipif(
    sys.platform != "win32" or os.environ.get("EASPROBE_TEST_CERT_STORE") != "1",
    reason="imports certificates into CurrentUser\\MY: Windows with EASPROBE_TEST_CERT_STORE=1 only",
)


def powershell(script: str, env: dict[str, str]) -> str:
    # Values reach PowerShell through environment variables, never through the command line.
    # PSModulePath from PowerShell 7 (as set on CI runners) stops Windows PowerShell 5.1 from loading its modules.
    base = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
    proc = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
        env={**base, **env},
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(f"PowerShell failed: {proc.stderr.strip()}")
    return proc.stdout.strip()


def import_non_exportable(pki: PKI, key_type: str, directory: Path) -> str:
    cert, key = issue_client_cert(pki, cn=f"EASProbe store test {key_type}", key_type=key_type)
    password = secrets.token_urlsafe(16)
    # SHA-1/3DES PKCS#12 encryption: accepted by every supported Windows version.
    encryption = (
        serialization.PrivateFormat.PKCS12.encryption_builder()
        .kdf_rounds(2048)
        .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
        .hmac_hash(hashes.SHA1())  # noqa: S303 - test PFX format, not a security decision
        .build(password.encode())
    )
    pfx = directory / f"store-{key_type}.pfx"
    pfx.write_bytes(pkcs12.serialize_key_and_certificates(b"store-test", key, cert, None, encryption))
    # Without -Exportable, Import-PfxCertificate marks the private key as not exportable.
    powershell(
        "$pw = ConvertTo-SecureString -String $env:EASPROBE_TEST_PFX_PASSWORD -AsPlainText -Force; "
        "Import-PfxCertificate -FilePath $env:EASPROBE_TEST_PFX -CertStoreLocation Cert:\\CurrentUser\\My "
        "-Password $pw | Out-Null",
        {"EASPROBE_TEST_PFX": str(pfx), "EASPROBE_TEST_PFX_PASSWORD": password},
    )
    pfx.unlink()
    return hashlib.sha1(cert.public_bytes(serialization.Encoding.DER), usedforsecurity=False).hexdigest().upper()


def remove(thumbprint: str) -> None:
    powershell(
        "Remove-Item -Path ('Cert:\\CurrentUser\\My\\' + $env:EASPROBE_TEST_THUMBPRINT) -DeleteKey",
        {"EASPROBE_TEST_THUMBPRINT": thumbprint},
    )


def export_refused(thumbprint: str) -> bool:
    """Independent check with .NET: exporting the key as PFX must fail."""
    out = powershell(
        "$c = Get-Item ('Cert:\\CurrentUser\\My\\' + $env:EASPROBE_TEST_THUMBPRINT); "
        "if (-not $c.HasPrivateKey) { 'no-key' } else { "
        "try { [void]$c.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx, 'x'); "
        "'exported' } catch { 'refused' } }",
        {"EASPROBE_TEST_THUMBPRINT": thumbprint},
    )
    return out == "refused"


@pytest.fixture(scope="module", params=["ec", "rsa"])
def store_cert(request: pytest.FixtureRequest, pki: PKI, tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    thumbprint = import_non_exportable(pki, request.param, tmp_path_factory.mktemp("pfx"))
    try:
        yield thumbprint
    finally:
        remove(thumbprint)


def run(capsys: pytest.CaptureFixture[str], argv: list[str]) -> tuple[int, str, str]:
    rc = main(argv)
    out, err = capsys.readouterr()
    return rc, out, err


def run_json(capsys: pytest.CaptureFixture[str], argv: list[str]) -> tuple[int, Any]:
    rc, out, _ = run(capsys, [*argv, "--json"])
    return rc, json.loads(out)


def test_key_is_really_not_exportable(store_cert: str) -> None:
    assert export_refused(store_cert)


def test_cert_list_shows_key_and_export_policy(capsys, store_cert) -> None:  # type: ignore[no-untyped-def]
    rc, data = run_json(capsys, ["cert-list"])
    assert rc == 0
    entry = next(c for c in data["certificates"] if c["thumbprint"] == store_cert)
    assert entry["private_key"] is True and entry["key_exportable"] is False
    assert entry["client_auth_eku"] is True and entry["key_provider"]
    rc, data = run_json(capsys, ["cert-list", "--mask"])
    assert store_cert not in json.dumps(data)


def test_cert_info_accepts_a_copied_thumbprint(capsys, store_cert) -> None:  # type: ignore[no-untyped-def]
    copied = "\u200e" + " ".join(store_cert[i : i + 2] for i in range(0, 40, 2)).lower()
    rc, data = run_json(capsys, ["cert-info", "--cert-thumbprint", copied])
    assert rc == 0 and data["certificate"]["thumbprint"] == store_cert
    assert data["certificate"]["store"] == "CurrentUser\\MY"


def test_mutual_tls_with_the_store_certificate(capsys, store_cert, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    with MockServer(MockConfig(), pki, require_client_cert=True) as srv:
        args = base_args(srv, pki, tmp_path, "--cert-thumbprint", store_cert)
        rc, data = run_json(capsys, ["connect", *args])
        assert rc == 0 and data["transport"]["name"] == "curl" and data["transport"]["curl"]["schannel"]
        assert data["tls"]["client_cert_requested"] == "yes"
        assert run(capsys, ["options", *args])[0] == 0
        assert run(capsys, ["provision", "--acknowledge", *args])[0] == 0
        rc, data = run_json(capsys, ["folders", *args])
        assert rc == 0 and {f["display_name"] for f in data["folders"]} >= {"Inbox"}
        rc, out, _ = run(capsys, ["sync", "--folder", "Inbox", *args])
        assert rc == 0 and "Confidential subject" in out
        sent = [r["client_cert"] for r in srv.mock.requests if r["client_cert"]]
        assert sent and {hashlib.sha1(c, usedforsecurity=False).hexdigest().upper() for c in sent} == {store_cert}
        assert export_refused(store_cert)  # still not exportable after use


def test_connect_after_a_refused_handshake_without_certificate(capsys, store_cert, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    # With TLS 1.2 the server ends the handshake of the probe, which has no certificate; curl's request with the
    # store certificate must still be made and reported on its own.
    with MockServer(MockConfig(), pki, require_client_cert=True, tls_max="1.2") as srv:
        args = base_args(srv, pki, tmp_path, "--cert-thumbprint", store_cert)
        rc, data = run_json(capsys, ["connect", *args])
        assert rc == 0
        assert data["tls"]["handshake_error"] and data["tls"]["with_client_certificate"] is False
        assert data["tls"]["client_cert_requested"] == "yes"
        assert data["http"]["http_status"] == 401 and data["http"]["client_certificate"] is True
        assert len(srv.mock.requests) == 1 and srv.mock.requests[0]["client_cert"]


def test_store_certificate_with_ntlm(capsys, store_cert, pki, tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    pytest.importorskip("spnego")
    if not detect_curl().has("NTLM"):
        pytest.skip("this curl was built without NTLM")
    users = tmp_path / "ntlm-users"
    users.write_text("LAB:testuser:Passw0rd!\n")
    monkeypatch.setenv("NTLM_USER_FILE", str(users))
    with MockServer(MockConfig(auth="ntlm", require_provisioning=False), pki, require_client_cert=True) as srv:
        args = base_args(srv, pki, tmp_path, "--cert-thumbprint", store_cert, "--auth", "ntlm", "--domain", "LAB")
        rc, out, err = run(capsys, ["options", *args])
        assert rc == 0, out + err


def test_unsupported_combinations(capsys, store_cert, mock_server, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    args = base_args(mock_server, pki, tmp_path, "--cert-thumbprint", store_cert)
    rc, _, err = run(capsys, ["options", *args, "--transport", "requests"])
    assert rc == 2 and "curl transport" in err
    rc, _, err = run(capsys, ["options", *args, "--client-cert", str(pki.client_pem_combined)])
    assert rc == 2
    rc, _, err = run(capsys, ["options", *base_args(mock_server, pki, tmp_path, "--cert-thumbprint", "00" * 20)])
    assert rc == 3 and "No certificate" in err
    git_curl = Path(os.environ.get("PROGRAMFILES", r"C:\Program Files")) / "Git" / "mingw64" / "bin" / "curl.exe"
    if git_curl.is_file():
        rc, _, err = run(capsys, ["options", *args, "--curl", str(git_curl)])
        assert rc == 2 and "Schannel" in err
    assert mock_server.mock.requests == []


def test_revocation_is_checked_by_default(capsys, tmp_path) -> None:  # type: ignore[no-untyped-def]
    # Certificates whose CRL distribution point cannot be reached (nothing listens on port 9).
    offline = make_pki(tmp_path / "pki", crl_url="http://127.0.0.1:9/offline.crl")
    with MockServer(MockConfig(require_provisioning=False), offline) as srv:
        args = base_args(srv, offline, tmp_path, "--transport", "curl")
        rc, _, err = run(capsys, ["options", *args])
        assert rc == 3 and "revocation" in err.lower()
        assert srv.mock.requests == []
        assert run(capsys, ["options", *args, "--revocation-best-effort"])[0] == 0


def test_doctor_reports_schannel_and_the_store(capsys) -> None:  # type: ignore[no-untyped-def]
    rc, data = run_json(capsys, ["doctor"])
    assert rc == 0, data["problems"]
    env = data["environment"]
    assert env["curl"]["schannel"] is True and env["windows_cert_store"]["available"] is True
    assert env["client_certificates"]["windows_store"].startswith("yes")
