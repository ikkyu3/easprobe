"""OPT-IN tests against a real Exchange ActiveSync endpoint that YOU are authorised to test.

Never run in CI. Skipped unless EAS_LIVE_URL is set *and* pytest is invoked with
``-m live``. Read-only by default: OPTIONS, Provision phase 1 (policy retrieval),
and - only if EAS_LIVE_ALLOW_PROVISION=1 - acknowledgement, FolderSync and one
Sync page of the Inbox. Nothing is sent, changed or deleted.

Environment variables (no secrets in files under version control):

* EAS_LIVE_URL            https://mail.lab.example/Microsoft-Server-ActiveSync
* EAS_LIVE_USERNAME       test account (UPN or DOMAIN\\user)
* EAS_LIVE_PASSWORD_FILE  file containing the password (chmod 600)
* EAS_LIVE_AUTH           basic | ntlm | none   (default basic)
* EAS_LIVE_CA_BUNDLE      optional private CA
* EAS_LIVE_CLIENT_CERT    optional client certificate (PEM/PKCS#12)
* EAS_LIVE_CERT_PASSWORD_FILE optional
* EAS_LIVE_DEVICE_ID      a test DeviceId you manage (1-32 alphanumerics)
* EAS_LIVE_ALLOW_PROVISION=1  allow the provisioning acknowledgement + mailbox read

Usage::

    pytest -m live tests/integration/test_live_exchange.py -s
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from eas_inspector.cli import main

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(not os.environ.get("EAS_LIVE_URL"), reason="EAS_LIVE_URL not set (opt-in live test)"),
]


def _args(tmp_path: Path) -> list[str]:
    env = os.environ
    if not env.get("EAS_LIVE_DEVICE_ID"):
        pytest.skip("EAS_LIVE_DEVICE_ID must name a test DeviceId you manage")
    a = [
        "--url",
        env["EAS_LIVE_URL"],
        "--auth",
        env.get("EAS_LIVE_AUTH", "basic"),
        "--device-id",
        env["EAS_LIVE_DEVICE_ID"],
        "--state-dir",
        str(Path(env.get("EAS_LIVE_STATE_DIR", tmp_path / "state"))),
        "--max-requests",
        "10",
    ]
    if env.get("EAS_LIVE_USERNAME"):
        a += ["--username", env["EAS_LIVE_USERNAME"]]
    if env.get("EAS_LIVE_PASSWORD_FILE"):
        a += ["--password-file", env["EAS_LIVE_PASSWORD_FILE"]]
    if env.get("EAS_LIVE_CA_BUNDLE"):
        a += ["--ca-bundle", env["EAS_LIVE_CA_BUNDLE"]]
    if env.get("EAS_LIVE_CLIENT_CERT"):
        a += ["--client-cert", env["EAS_LIVE_CLIENT_CERT"]]
    if env.get("EAS_LIVE_CERT_PASSWORD_FILE"):
        a += ["--cert-password-file", env["EAS_LIVE_CERT_PASSWORD_FILE"]]
    return a


def _json(capsys: pytest.CaptureFixture[str], argv: list[str]) -> tuple[int, dict[str, object]]:
    rc = main([*argv, "--json"])
    out = capsys.readouterr().out
    return rc, json.loads(out) if out.strip() else {}


def test_live_connect_and_options(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    args = _args(tmp_path)
    rc, data = _json(capsys, ["connect", *args])
    assert rc == 0, data
    rc, data = _json(capsys, ["options", *args])
    assert rc == 0, data
    assert data.get("protocol_versions"), "server did not advertise MS-ASProtocolVersions"


def test_live_provision_policy_retrieval(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    rc, data = _json(capsys, ["provision", *_args(tmp_path)])
    # rc 0 = policy retrieved; anything else is reported for the tester to interpret.
    print(json.dumps(data.get("policy", data), indent=2, default=str))
    assert rc in (0, 6)


@pytest.mark.skipif(os.environ.get("EAS_LIVE_ALLOW_PROVISION") != "1", reason="EAS_LIVE_ALLOW_PROVISION!=1")
def test_live_acknowledge_and_read_inbox(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    args = _args(tmp_path)
    rc, data = _json(capsys, ["provision", "--acknowledge", *args])
    print(json.dumps(data.get("policy", {}), indent=2, default=str))
    if rc != 0:
        pytest.skip("Provisioning not completed (policy unmet or refused) - see output; this is a valid finding")
    rc, data = _json(capsys, ["folders", *args])
    assert rc == 0, data
    rc, data = _json(capsys, ["sync", "--folder", "Inbox", "--window-size", "1", *args])
    assert rc == 0, data
