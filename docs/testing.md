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
| `tests/unit/test_spec_examples.py` | Requests built by EASProbe compared with the examples and schemas in [MS-ASCMD] §4/§6 and [MS-ASPROV] §4/§6; spec responses (policy, final key, Status 142, remote wipe, Autodiscover cases) parsed and assessed; safety classification of spec examples. This material is independent of the mock server. |
| `tests/unit/test_wbxml.py` | [MS-ASWBXML] §3 example (byte-exact), token tables, round trips including CRLF and characters XML cannot hold, opaque data, aliases, case sensitivity, version checks, malformed input, depth/size limits, XXE/DTD rejection. |
| `tests/unit/test_protocol.py` | Base64 query against the [MS-ASHTTP] example and percent-encoding, plain query escaping, OPTIONS parsing, version choice, status tables, builders and parsers, policy assessment per setting definition. |
| `tests/unit/test_diagnose.py` | HTTP 200 with HTML or empty bodies, IIS 403.7, challenge-less 401, gateway markers, EAS Status categories, sync-key errors, network error classification. |
| `tests/unit/test_security.py` | Masking, proxy-URL redaction, safety rules, state file permissions and separation, secret sources, profile secret rejection, settings validation, certificate loading (PEM, DER+encrypted key, PKCS#12 incl. 3DES, wrong passwords, key mismatch), evidence levels, capture parsing, decompression-bomb limit. |
| `tests/unit/test_transports.py` | Transport selection and unsupported combinations, curl version parsing, curl config quoting and refusal of line breaks, response splitting, curl/Schannel error classification, thumbprint normalisation, password/profile files in UTF-8 with BOM and UTF-16, UTF-8 `--password-stdin`, binary output files. |
| `tests/integration/test_curl_transport.py` | The curl transport (`--transport curl`) against the mock server with the curl found on the system (on Windows `System32\curl.exe` with Schannel): full read flow, wrong password, credentials with quotes, backslashes and shell characters (no option injection, nothing on the command line), NTLM and the request limit (if curl has NTLM), a curl without NTLM refusing NTLM before any password is read or request sent, bearer token, binary request and response bodies, response size limit, evidence, untrusted certificate, refused connection, read timeout, redirects, proxies, `doctor`; `connect` as with a store certificate (on any system, the runtime marked accordingly): the probe and the request are reported separately, a failed probe handshake does not stop the request, a failed TCP connection stops both, and no extra request is made. |
| `tests/integration/test_windows_store.py` | Windows only, with `EASPROBE_TEST_CERT_STORE=1` (set in CI): imports throw-away certificates with non-exportable EC and RSA keys into `CurrentUser\MY`, checks with .NET that the keys cannot be exported, then runs `cert-list`, `cert-info` and mutual TLS through Schannel (also against a TLS 1.2 server that ends the probe's handshake without a certificate); checks revocation handling and unsupported combinations, and removes the certificates. |
| `tests/integration/test_cli_mock.py` | The CLI against a local TLS mock EAS server with throw-away PKI: TLS probe, Basic/NTLM, NTLM + client certificate, client certificate through a CONNECT proxy, provisioning variants (compliant, non-compliant, no policy, server accepting Status 3), full read flow, base64 queries, cookies, gateway responses, Autodiscover, capture extraction and re-encoding, OPTIONS answered with HTTP 200 but no ActiveSync headers, console masking modes (default analysis mode, `--mask`, `--unmask`) for text, JSON and error output, masking of evidence, SendMail confirmation, blocked destructive requests, limits, timeouts, redirects, no secrets in output. |

The mock server is not Exchange. It answers like the specification describes, as understood by this
project. A test that passes against it shows that client and mock agree, not that Exchange behaves
the same way. That is why the requests are also checked against Microsoft's published examples.

CI never connects to any external Exchange server. It runs the tests on Ubuntu (Python 3.11 to
3.14), macOS and Windows (Python 3.11 and 3.13). The test session header names the curl the curl
transport tests use; when no curl is found they are skipped.

To run the certificate store tests on your own Windows account (they add and remove certificates in
`CurrentUser\MY`):

```powershell
$env:EASPROBE_TEST_CERT_STORE = "1"; pytest tests/integration/test_windows_store.py
```

## Manual test with the mock server and Burp Suite

The mock server can be started by hand to try EASProbe, for example through Burp Suite. It is the
same test server the automated tests use: it implements only what the tests need and is **not**
Exchange. A successful run against it does not show that EASProbe works with Exchange.

Use a development install, because the mock imports EASProbe:

```bash
python3 -m venv .venv && . .venv/bin/activate && pip install -e ".[dev]"
```

Start the server. It listens on 127.0.0.1 only and creates a new throw-away CA, server certificate
and client certificate on every start:

```bash
python tests/mock_eas.py --port 8443 --pki-dir mock-pki
```

Add `--require-client-cert` to require a TLS client certificate. The script prints the URL, the test
account (`testuser` / `Passw0rd!`) and the certificate files: `mock-pki/ca.pem`,
`mock-pki/client.p12` (password `p12pass`) and `mock-pki/client-combined.pem`. The certificates name
a CRL that the script serves on `127.0.0.1`, so Schannel's revocation check succeeds.

Two options help on Windows: `--store-pfx` also writes `mock-pki/client-store.pfx` for
`Import-PfxCertificate`, and `--tls12-port PORT` adds a listener that offers TLS 1.2 at most, where a
server that requires a certificate ends the handshake of a client without one. See
[windows-verification.md](windows-verification.md) for the whole procedure.

In a second terminal, run the direct check first:

```bash
printf 'Passw0rd!\n' > mock-pw && chmod 600 mock-pw
```

```bash
easprobe options --url https://localhost:8443/Microsoft-Server-ActiveSync -u testuser --password-file mock-pw --ca-bundle mock-pki/ca.pem
```

To go through Burp:

1. In Burp, keep the proxy listener on `127.0.0.1:8080`.
2. Export Burp's CA certificate and convert it to PEM (see [burp.md](burp.md#trusting-burps-ca)).
3. The mock server's certificate comes from the throw-away test CA. Check Burp's event log for
   upstream TLS errors.
4. If the server was started with `--require-client-cert`, add `mock-pki/client.p12` under
   *Settings → Network → TLS → Client TLS certificates* for host `localhost`. In the manual test
   described in [burp.md](burp.md#manual-verification), this only worked after enabling *Disable
   TLS session resume*.

```bash
easprobe options --url https://localhost:8443/Microsoft-Server-ActiveSync -u testuser --password-file mock-pw --proxy http://127.0.0.1:8080 --ca-bundle burp-ca.pem
```

```bash
easprobe provision --url https://localhost:8443/Microsoft-Server-ActiveSync -u testuser --password-file mock-pw --proxy http://127.0.0.1:8080 --ca-bundle burp-ca.pem --show-xml
```

Then save the items from Burp's HTTP history and analyse them:

```bash
easprobe inspect saved-items.xml
```

The results of one such run are listed in [burp.md](burp.md#manual-verification). Delete
`mock-pki`, `mock-pw` and the saved items afterwards.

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
mypy && mypy --platform win32
```

```bash
pip-audit
```
