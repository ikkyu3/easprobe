from __future__ import annotations

import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from mock_eas import PKI, FileServer, MockConfig, MockServer, make_pki

FIXTURES = Path(__file__).parent / "fixtures"


def pytest_report_header(config: pytest.Config) -> list[str]:
    from easprobe.curl import detect_curl
    from easprobe.errors import ConfigError

    try:
        info = detect_curl()
    except ConfigError as exc:
        return [f"curl transport tests: skipped ({exc.message})"]
    return [f"curl: {info.path} {info.version}, TLS {info.ssl_backend}, features: {' '.join(info.features)}"]


@pytest.fixture(scope="session")
def pki(tmp_path_factory: pytest.TempPathFactory) -> Iterator[PKI]:
    # The certificates name a CRL served here, so clients that check revocation (Schannel) can do so.
    crl_server = FileServer()
    p = make_pki(tmp_path_factory.mktemp("pki"), crl_url=f"{crl_server.base}/ca.crl")
    crl_server.files["/ca.crl"] = p.crl.read_bytes()
    yield p
    crl_server.close()


@pytest.fixture
def mock_server(pki: PKI) -> Iterator[MockServer]:
    with MockServer(MockConfig(), pki) as srv:
        yield srv


@pytest.fixture(autouse=True)
def _isolate_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    # Never let tests pick up a developer's real proxy/password configuration.
    for var in (
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "https_proxy",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
        "EASPROBE_PASSWORD",
        "EASPROBE_CERT_PASSWORD",
        "EASPROBE_TOKEN",
    ):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg-state"))


def base_args(server: MockServer, pki: PKI, tmp_path: Path, *extra: str, password: str = "Passw0rd!") -> list[str]:
    pw = tmp_path / "pw.txt"
    pw.write_text(password + "\n")
    pw.chmod(0o600)
    return [
        "--url",
        server.url,
        "--username",
        "testuser",
        "--password-file",
        str(pw),
        "--ca-bundle",
        str(pki.ca_pem),
        "--state-dir",
        str(tmp_path / "state"),
        "--delay",
        "0",
        "--no-prompt",
        *extra,
    ]
