# Testing

## Automated tests (no Exchange needed)

```bash
pip install -e ".[dev]"
```

```bash
pytest
```

What runs:

| Suite | Contents |
|---|---|
| `tests/unit/test_spec_examples.py` | Requests built by EAS Inspector compared with the examples and schemas in [MS-ASCMD] §4/§6 and [MS-ASPROV] §4/§6; spec responses (policy, final key, Status 142, remote wipe, Autodiscover cases) parsed and assessed; safety classification of spec examples. This material is independent of the mock server. |
| `tests/unit/test_wbxml.py` | [MS-ASWBXML] §3 example (byte-exact), token tables, round trips including CRLF and characters XML cannot hold, opaque data, aliases, case sensitivity, version checks, malformed input, depth/size limits, XXE/DTD rejection. |
| `tests/unit/test_protocol.py` | Base64 query against the [MS-ASHTTP] example and percent-encoding, plain query escaping, OPTIONS parsing, version choice, status tables, builders and parsers, policy assessment per setting definition. |
| `tests/unit/test_diagnose.py` | HTTP 200 with HTML or empty bodies, IIS 403.7, challenge-less 401, gateway markers, EAS Status categories, sync-key errors, network error classification. |
| `tests/unit/test_security.py` | Masking, proxy-URL redaction, safety rules, state file permissions and separation, secret sources, profile secret rejection, settings validation, certificate loading (PEM, DER+encrypted key, PKCS#12 incl. 3DES, wrong passwords, key mismatch), evidence levels, capture parsing, decompression-bomb limit. |
| `tests/integration/test_cli_mock.py` | The CLI against a local TLS mock EAS server with throw-away PKI: TLS probe, Basic/NTLM, NTLM + client certificate, client certificate through a CONNECT proxy, provisioning variants (compliant, non-compliant, no policy, server accepting Status 3), full read flow, base64 queries, cookies, gateway responses, Autodiscover, capture extraction and re-encoding, SendMail confirmation, blocked destructive requests, limits, timeouts, redirects, no secrets in output. |

The mock server is not Exchange. It answers like the specification describes, as understood by this
project. A test that passes against it shows that client and mock agree, not that Exchange behaves
the same way. That is why the requests are also checked against Microsoft's published examples.

CI never connects to any external Exchange server.

## Opt-in live test (your own lab only)

`tests/integration/test_live_exchange.py` is excluded by default (`-m "not live"` in
`pyproject.toml`). It is read-only unless `EAS_LIVE_ALLOW_PROVISION=1`, and even then it only
acknowledges provisioning honestly and reads one Inbox item.

```bash
export EAS_LIVE_URL=https://mail.lab.example/Microsoft-Server-ActiveSync
```

```bash
export EAS_LIVE_USERNAME=testuser@lab.example EAS_LIVE_PASSWORD_FILE=~/.eas-pw EAS_LIVE_DEVICE_ID=LABTEST0001
```

```bash
pytest -m live tests/integration/test_live_exchange.py -s
```

Only run it against a server and an account you are authorised to use. Remove the test device
partnership afterwards.

## Static checks

```bash
ruff check src tests && ruff format --check src tests
```

```bash
mypy
```

```bash
pip-audit
```
