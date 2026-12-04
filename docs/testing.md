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
| `tests/unit/test_wbxml.py` | [MS-ASWBXML] example (byte-exact decode and re-encode), token tables, round trips, opaque data, aliases, malformed input (truncation, unknown tokens and pages, attributes, invalid UTF-8, overlong OPAQUE), depth and size limits, XXE/DTD rejection. |
| `tests/unit/test_protocol.py` | Base64 query value against the [MS-ASHTTP] example, plain query escaping, OPTIONS header parsing, version choice, status interpretation, Provision/FolderSync/Sync/GetItemEstimate/SendMail builders and parsers, policy assessment. |
| `tests/unit/test_security.py` | Header/XML/text masking, proxy-URL redaction, safety classification, state file permissions and separation, secret sources, profile secret rejection, settings validation, certificate loading (PEM, DER+encrypted key, PKCS#12, wrong passwords, key mismatch), evidence levels and permissions, HTTP/Burp capture parsing, decompression-bomb limit. |
| `tests/integration/test_cli_mock.py` | The real CLI against a local TLS mock EAS server (`tests/mock_eas.py`) with generated throw-away PKI: TLS probe, Basic and NTLM auth, honest provisioning (compliant and non-compliant), full read flow with persisted state, base64 queries, cookies, SendMail confirmation, blocked destructive requests, request budget, read timeout, 451 redirect not followed, client-certificate-required server (PEM, PKCS#12, CRT+KEY, missing and untrusted certificates), certificate-only auth, CONNECT proxy, ignored environment proxies, no password or proxy credential in any output. |

The mock server is **not Exchange**. Passing tests show the client is internally consistent and
follows the specification as implemented, not that it interoperates with Exchange.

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
