"""The curl transport (--transport curl) against the local mock EAS server.

Runs wherever a usable curl is found: on Windows the Schannel curl.exe in System32, elsewhere curl
from PATH. Like the other integration tests, these run against a mock, not Microsoft Exchange.
"""

from __future__ import annotations

import base64
import json
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import pytest

from conftest import base_args
from easprobe import curl as curl_mod
from easprobe.cli import main
from easprobe.curl import CurlInfo, CurlTransport, detect_curl
from easprobe.errors import ConfigError
from easprobe.transport import TransportOptions
from easprobe.wbxml import decode, encode, parse_xml
from mock_eas import MockConfig, MockServer
from proxy_server import ConnectProxy


@pytest.fixture(scope="module")
def curl() -> CurlInfo:
    try:
        return detect_curl()
    except ConfigError as exc:
        pytest.skip(f"no usable curl: {exc.message}")


def run(capsys: pytest.CaptureFixture[str], argv: list[str]) -> tuple[int, str, str]:
    rc = main(argv)
    out, err = capsys.readouterr()
    return rc, out, err


def run_json(capsys: pytest.CaptureFixture[str], argv: list[str]) -> tuple[int, dict[str, Any]]:
    rc, out, _ = run(capsys, [*argv, "--json"])
    return rc, json.loads(out)


def cargs(srv: MockServer, pki: Any, tmp_path: Path, *extra: str, password: str = "Passw0rd!") -> list[str]:
    return base_args(srv, pki, tmp_path, "--transport", "curl", *extra, password=password)


def posts(srv: MockServer, cmd: str | None = None) -> list[dict[str, Any]]:
    return [r for r in srv.mock.requests if r["method"] == "POST" and (cmd is None or f"Cmd={cmd}" in r["path"])]


def test_connect_reports_the_transport(capsys, curl, mock_server, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    rc, data = run_json(capsys, ["connect", *cargs(mock_server, pki, tmp_path)])
    assert rc == 0
    assert data["transport"]["name"] == "curl" and data["transport"]["curl"]["version"] == curl.version
    assert data["tls"]["verified"] is True
    assert data["http"]["http_status"] == 401 and "Basic" in data["auth_schemes"]


def test_full_flow(capsys, curl, mock_server, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    args = cargs(mock_server, pki, tmp_path)
    rc, out, _ = run(capsys, ["options", *args])
    assert rc == 0 and "14.0, 14.1, 16.0, 16.1" in out
    assert run(capsys, ["provision", "--acknowledge", *args])[0] == 0
    prov = posts(mock_server, "Provision")
    assert len(prov) == 2 and prov[0]["headers"]["X-MS-PolicyKey"] == "0"
    assert decode(prov[1]["body"]).root.findtext("{Provision}Policies/{Provision}Policy/{Provision}Status") == "1"

    rc, data = run_json(capsys, ["folders", *args])
    assert rc == 0
    assert {f["display_name"] for f in data["folders"]} == {"Inbox", "Sent Items", "Calendar"}
    assert posts(mock_server, "FolderSync")[-1]["headers"]["X-MS-PolicyKey"] == "2222222222"
    rc, out, _ = run(capsys, ["sync", "--folder", "Inbox", *args])
    assert rc == 0 and "Confidential subject" in out
    assert run(capsys, ["estimate", "--folder", "Inbox", *args])[0] == 0
    rc, out, _ = run(capsys, ["settings", *args])
    assert rc == 0 and "testuser@example.test" in out
    rc, out, _ = run(capsys, ["settings", "--mask", *args])
    assert rc == 0 and "testuser@example.test" not in out and "User=testuser" not in out
    assert run(capsys, ["fetch", "--folder", "Inbox", "--server-id", "1:1", *args])[0] == 0
    # The same request headers as the requests transport, without curl's own defaults.
    for r in posts(mock_server):
        assert r["headers"]["User-Agent"] == "EASProbe/0.1"
        assert "Accept" not in r["headers"] and "Expect" not in r["headers"]
        assert r["headers"]["Content-Type"] == "application/vnd.ms-sync.wbxml"


def test_wrong_password_is_an_authentication_failure(capsys, curl, mock_server, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    rc, out, _ = run(capsys, ["auth", *cargs(mock_server, pki, tmp_path, password="wrong")])
    assert rc == 4 and "401" in out
    assert len([r for r in mock_server.mock.requests if r["headers"].get("Authorization")]) == 1


@pytest.mark.parametrize(
    "password",
    [
        'quote" and backslash\\ --insecure',
        "$(touch pwned) `id` ; & | > < %PATH% ^ ! '",
        "url = https://other.example.test/",
        "trailing space ",
    ],
)
def test_credentials_cannot_inject_options(capsys, curl, pki, tmp_path, monkeypatch, password) -> None:  # type: ignore[no-untyped-def]
    seen: list[list[str]] = []
    real_popen = subprocess.Popen

    def spy(cmd: list[str], *a: Any, **kw: Any) -> Any:
        seen.append(list(cmd))
        assert kw.get("shell") in (None, False)
        return real_popen(cmd, *a, **kw)

    monkeypatch.setattr(curl_mod.subprocess, "Popen", spy)
    with MockServer(MockConfig(password=password), pki) as srv:
        rc, _, _ = run(capsys, ["options", *cargs(srv, pki, tmp_path, password=password)])
        assert rc == 0
        expected = "Basic " + base64.b64encode(f"testuser:{password}".encode()).decode()
        assert [r["headers"].get("Authorization") for r in srv.mock.requests] == [expected]
    # The command line never carries the URL, the user name or the password.
    requests_sent = [cmd for cmd in seen if cmd[1:] != ["-V"]]
    assert requests_sent and all(cmd[1:] == ["-q", "--config", "-"] for cmd in requests_sent)
    assert not (tmp_path / "pwned").exists()


def test_line_break_in_a_header_value_is_refused(capsys, curl, mock_server, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    rc, _, err = run(capsys, ["options", *cargs(mock_server, pki, tmp_path, "--user-agent", "x\nX-Injected: 1")])
    assert rc == 8 and "line break" in err
    assert mock_server.mock.requests == []


def test_ntlm_and_request_budget(capsys, curl, pki, tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    pytest.importorskip("spnego")
    if not curl.has("NTLM"):
        pytest.skip("curl without NTLM")
    users = tmp_path / "ntlm-users"
    users.write_text("LAB:testuser:Passw0rd!\n")
    monkeypatch.setenv("NTLM_USER_FILE", str(users))
    with MockServer(MockConfig(auth="ntlm"), pki) as srv:
        ntlm = ("--auth", "ntlm", "--domain", "LAB")
        rc, _, err = run(capsys, ["options", *cargs(srv, pki, tmp_path, *ntlm, "--max-requests", "2")])
        assert rc == 9 and "could need 3" in err and srv.mock.requests == []
        rc, data = run_json(capsys, ["options", *cargs(srv, pki, tmp_path, *ntlm)])
        assert rc == 0, data
        assert 2 <= len(srv.mock.requests) <= 3
        assert all(r["headers"]["Authorization"].startswith("NTLM ") for r in srv.mock.requests)
        rc, _, _ = run(capsys, ["options", *cargs(srv, pki, tmp_path, *ntlm, password="wrong")])
        assert rc == 4
        rc, _, err = run(capsys, ["options", *cargs(srv, pki, tmp_path, *ntlm, "--no-ntlm-cbt")])
        assert rc == 2 and "no-ntlm-cbt" in err


def test_bearer_token(capsys, curl, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    token = tmp_path / "token.txt"
    token.write_text("eyJ0eXAiOiJKV1QifQ.test-token\n")
    with MockServer(MockConfig(auth="none"), pki) as srv:
        rc, out, err = run(
            capsys, ["options", "-vv", *cargs(srv, pki, tmp_path, "--auth", "bearer", "--token-file", str(token))]
        )
        assert rc == 0
        assert srv.mock.requests[0]["headers"]["Authorization"] == "Bearer eyJ0eXAiOiJKV1QifQ.test-token"
        assert "test-token" not in out + err


def test_binary_request_and_response_bodies(capsys, curl, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    # Bytes a text-mode pipe or file would change: CR, LF, CRLF, Ctrl-Z (EOF in Windows text mode), NUL.
    root = ET.Element("{FolderHierarchy}FolderSync")
    ET.SubElement(root, "{FolderHierarchy}SyncKey").text = "a\r\nb\nc\x1ad"
    body = encode(root)
    assert b"\r\n" in body and b"\x1a" in body and b"\x00" in body
    wbxml = tmp_path / "req.wbxml"
    wbxml.write_bytes(body)
    with MockServer(MockConfig(require_provisioning=False), pki) as srv:
        saved = {}
        for transport in ("requests", "curl"):
            out = tmp_path / f"resp-{transport}.wbxml"
            args = base_args(srv, pki, tmp_path, "--transport", transport, "--protocol-version", "16.1")
            rc, _, _ = run(
                capsys, ["request", "--cmd", "FolderSync", "--wbxml", str(wbxml), "--save-response", str(out), *args]
            )
            assert rc in (0, 6)
            saved[transport] = out.read_bytes()
        assert [r["body"] for r in posts(srv)] == [body, body]
        assert saved["curl"] == saved["requests"] and saved["curl"].startswith(b"\x03\x01j\x00")


def test_response_size_limit(curl, pki) -> None:  # type: ignore[no-untyped-def]
    with MockServer(MockConfig(require_provisioning=False, auth="none"), pki) as srv:
        options = TransportOptions(base_url=srv.url, ca_bundle=str(pki.ca_pem), max_response_bytes=10, request_delay=0)
        t = CurlTransport(options, curl)
        body = encode(parse_xml(b"<FolderSync xmlns='FolderHierarchy'><SyncKey>0</SyncKey></FolderSync>"))
        ex = t.request(
            "POST",
            query="Cmd=FolderSync&User=u&DeviceId=EASPTEST&DeviceType=EASProbe",
            headers={"Content-Type": "application/vnd.ms-sync.wbxml", "MS-ASProtocolVersion": "16.1"},
            body=body,
        )
        assert ex.status_code == 200 and ex.truncated and len(ex.response_body) == 10


def test_evidence_without_secrets_records_the_transport(capsys, curl, mock_server, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    ev = tmp_path / "ev"
    rc, _, _ = run(capsys, ["provision", *cargs(mock_server, pki, tmp_path, "--evidence-dir", str(ev), "-vv")])
    assert rc == 0
    manifest = json.loads(next(ev.glob("run-*/run.json")).read_text(encoding="utf-8"))
    assert manifest["transport"] == "curl" and manifest["curl"]["version"] == curl.version
    for f in ev.rglob("*"):
        if f.is_file():
            blob = f.read_bytes()
            assert b"Passw0rd!" not in blob and b"dGVzdHVzZXI6UGFzc3cwcmQh" not in blob
    assert any(f.suffix == ".wbxml" for f in ev.rglob("*"))


def test_untrusted_server_certificate(capsys, curl, mock_server, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    args = cargs(mock_server, pki, tmp_path)
    i = args.index("--ca-bundle")
    del args[i : i + 2]
    rc, _, err = run(capsys, ["options", *args])
    assert rc == 3 and "error [tls]" in err
    assert mock_server.mock.requests == []


def test_connection_refused(capsys, curl, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    with MockServer(MockConfig(), pki) as srv:
        url = srv.url
    args = cargs(srv, pki, tmp_path, "--timeout", "3")
    args[args.index("--url") + 1] = url
    rc, _, err = run(capsys, ["options", *args])
    assert rc == 3 and "error [network]" in err


def test_stalled_response_times_out(capsys, curl, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    with MockServer(MockConfig(slow_seconds=4, require_provisioning=False), pki) as srv:
        args = cargs(srv, pki, tmp_path, "--protocol-version", "16.1", "--timeout", "1", "--read-timeout", "1")
        rc, _, err = run(capsys, ["folders", *args])
    assert rc == 3 and "read timeout" in err


def test_redirect_is_reported_not_followed(capsys, curl, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    target = "https://other.example.test/Microsoft-Server-ActiveSync"
    with MockServer(MockConfig(redirect_to=target, require_provisioning=False), pki) as srv:
        rc, out, _ = run(capsys, ["folders", *cargs(srv, pki, tmp_path, "--protocol-version", "16.1")])
        assert rc == 5 and "451" in out and "other.example.test" in out
        assert len(srv.mock.requests) == 1


def test_proxy_and_ignored_environment_proxy(capsys, curl, mock_server, pki, tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("CURL_CA_BUNDLE", str(tmp_path / "missing.pem"))
    assert run(capsys, ["options", *cargs(mock_server, pki, tmp_path)])[0] == 0
    with ConnectProxy() as proxy:
        assert run(capsys, ["options", *cargs(mock_server, pki, tmp_path, "--proxy", proxy.url)])[0] == 0
        assert proxy.tunnels and all(t.endswith(f":{mock_server.port}") for t in proxy.tunnels)


def test_server_requiring_a_client_certificate(capsys, curl, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    with MockServer(MockConfig(require_provisioning=False), pki, require_client_cert=True) as srv:
        rc, _, err = run(capsys, ["options", *cargs(srv, pki, tmp_path)])
        assert rc == 3
        rc, _, err = run(capsys, ["options", *cargs(srv, pki, tmp_path, "--client-cert", str(pki.client_pem_combined))])
        assert rc == 2 and "requests transport" in err
        assert (
            run(capsys, ["options", *base_args(srv, pki, tmp_path, "--client-cert", str(pki.client_pem_combined))])[0]
            == 0
        )


def test_doctor_reports_curl(capsys, curl) -> None:  # type: ignore[no-untyped-def]
    rc, data = run_json(capsys, ["doctor"])
    env = data["environment"]
    assert env["easprobe"]["version"] and env["dependencies"]["requests"]
    assert env["curl"]["version"] == curl.version and env["curl"]["schannel"] == curl.schannel
    assert rc == (1 if data["problems"] else 0)
    rc, out, _ = run(capsys, ["doctor", "--curl", str(Path(curl.path).parent / "no-such-curl")])
    assert rc == 1 and "not found" in out


@pytest.mark.skipif(sys.platform == "win32", reason="checks the message on other systems")
def test_store_commands_outside_windows(capsys, mock_server, pki, tmp_path) -> None:  # type: ignore[no-untyped-def]
    for argv in (
        ["cert-list"],
        ["cert-info", "--cert-thumbprint", "00" * 20],
        ["options", *base_args(mock_server, pki, tmp_path, "--cert-thumbprint", "00" * 20)],
    ):
        rc, _, err = run(capsys, argv)
        assert rc == 2 and "only available on Windows" in err, argv
    assert mock_server.mock.requests == []
