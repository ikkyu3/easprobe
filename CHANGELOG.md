# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - unreleased

Windows support and client certificates from the Windows certificate store. Still an
**experimental alpha**: tested against the local mock server only, **not against a real Exchange
server**.

### Added

- Client certificates from the Windows certificate store `CurrentUser\MY`, selected by SHA-1
  thumbprint with `--cert-thumbprint`. Requests are then sent by the Schannel `curl.exe` that
  ships with Windows, so private keys marked non-exportable can be used; they are never exported.
- `--transport auto|requests|curl` and `--curl PATH`. `auto` (default) uses curl only for a store
  certificate. The curl transport keeps the safety limits (single origin, no redirects followed,
  request limit, pacing, timeouts, response size limit), masking, evidence and error diagnosis;
  options and credentials reach curl on standard input, never on its command line.
- `--revocation-best-effort` for Schannel: accept a server certificate whose revocation status
  cannot be checked. Revocation is checked by default; only `--insecure`, which turns off every check
  of the server certificate, disables it, and the two options cannot be combined.
- `cert-list`: certificates in `CurrentUser\MY` with thumbprint, validity, private key presence,
  key export policy and client-authentication EKU (Windows).
- `cert-info --cert-thumbprint`.
- `doctor`: Python and package versions, curl version, TLS backend and features (Schannel, NTLM),
  certificate store access.
- curl and Schannel errors are reported with the failing layer (network, proxy, TLS, certificate)
  and possible causes.
- `docs/windows.md`, and `docs/windows-verification.md` for installing a development build next to a
  release and checking it by hand on Windows against the mock server.
- The mock server (`tests/mock_eas.py`) serves its CRL and has `--store-pfx` and `--tls12-port` for
  manual tests on Windows.

### Changed

- `connect` and evidence (`run.json`) name the transport used.
- `connect` with a store certificate reports the Python TLS probe (made without the client
  certificate) and the request through curl (with it) in separate sections. A failed probe handshake
  no longer stops `connect`: the request with the certificate is still made, and a failure of that
  request is named as such. A failed TCP connection stops both.
- With `--mask` and in evidence, the thumbprint, issuer and SHA-256 fingerprint of a client
  certificate are masked like its subject and serial number. `--mask` also masks certificate
  thumbprints and the home directory in error messages; `doctor` and the curl path in `connect` and
  evidence show the home directory as `~`.
- A curl without NTLM is refused for `--auth ntlm` before the password is read.
- Error texts no longer state more than was observed: a connection reset does not name the device
  that sent it, and a TLS certificate alert is reported as an alert, with the reasons as possible
  causes.

### Fixed

- Windows: files written with owner-only permissions (`encode -o`, `request --save-response`,
  evidence) were opened in text mode, so LF bytes in WBXML were written as CRLF.
- Windows: password, token, profile and `--body-file` files in UTF-8 with BOM or UTF-16 (the defaults
  of Windows PowerShell 5.1) were rejected or read with a stray BOM character.
- `--password-stdin` is read as UTF-8 whatever the console code page.
- Console output no longer fails on characters that the console or file encoding cannot represent.
- A TLS handshake that ends with a closed connection now lists a required client certificate among
  the possible causes: with TLS 1.3 the server's refusal can arrive that way (seen on Windows).

### Verified

- Automated tests in GitHub Actions: Ubuntu with Python 3.11–3.14, macOS with Python 3.13, Windows
  Server 2025 with Python 3.11 and 3.13.
- On Windows Server 2025 (CI), against the mock server: the curl transport with the Schannel
  `curl.exe` 8.21.0, revocation checking through a CRL distribution point, and mutual TLS with
  certificates imported into `CurrentUser\MY` with non-exportable EC P-256 and RSA-2048 keys.
- pip and pipx installation on Windows from PowerShell (CI).
- The commands of `docs/windows-verification.md`, run in Windows PowerShell 5.1 on Windows Server
  2025 (CI): installation of the source archive from GitHub into a separate virtual environment,
  `doctor`, WBXML round trip, and mutual TLS with a non-exportable store certificate against the
  mock server.
- The curl transport with the system curl on Ubuntu (8.5.0, including NTLM) and macOS (8.7.1,
  including NTLM) in CI.
- Automated tests in the `kalilinux/kali-rolling` container image with Python 3.14.10 and curl
  8.24.0-rc2 (run during development, not part of CI).

### Not verified

- Microsoft Exchange (any version).
- Windows 10 and Windows 11 desktop editions, and use by hand on Windows.
- Keys on smart cards or in a TPM, keys protected by a PIN or consent prompt.
- NTLM with the curl transport on Windows: the `curl.exe` of the tested Windows image has no NTLM
  support (neither has the curl of Kali Linux rolling).
- Burp Suite on Windows.

## [0.1.0] - 2026-12-09

First public release. **Experimental alpha:** tested against a local mock server and the examples
in the Microsoft specifications only. **Not tested against a real Exchange server.** Command-line
options and output formats may change in later 0.x versions.

### Added

- CLI commands:
  - network: `connect`, `options`, `auth`, `provision`, `folders`, `sync`, `estimate`, `settings`,
    `fetch`, `send-mail`, `request`, `autodiscover`;
  - offline: `encode`, `decode`, `inspect`, `codepages`, `cert-info`, `state`.
- WBXML encoder/decoder for all [MS-ASWBXML] code pages with lossless XML round trips and
  version checks.
- Plain and base64 request query formats; version negotiation for 14.0, 14.1, 16.0 and 16.1.
- Authentication:
  - Basic, NTLM (with channel binding), user-supplied bearer token, none;
  - TLS client certificates in PEM, CRT+KEY and PKCS#12 form.
- Two-phase provisioning with a per-setting policy assessment and truthful acknowledgement.
- Diagnosis of failures, separating observed facts from possible causes.
- Autodiscover against an explicitly given URL.
- `inspect --extract` for Burp captures.
- Per-target protocol state.
- Success criteria:
  - a response counts as successful only if the root element matches the command and every
    Status the specification requires is present; truncated bodies are never successful;
  - OPTIONS succeeds only with `MS-ASProtocolVersions` present ([MS-ASHTTP] 2.2.4.1.2); an HTTP
    200 without it (e.g. generated by a proxy) fails with exit code 5 and a diagnosis.
- Output and evidence:
  - console and `--json` output default to an analysis mode: the user name, URLs, DeviceId,
    PolicyKey, SyncKey, subjects and addresses are shown; passwords, `Authorization` data,
    cookies, NTLM/Negotiate tokens and credentials in proxy URLs are always masked; message
    bodies, MIME and password elements are shown only with `--show-body` or `--unmask`;
  - `--mask` applies the full masking used for evidence; `--mask` and `--unmask` cannot be
    combined;
  - evidence levels `minimal`, `redacted` (default) and `full`; below `full`, only known protocol
    values are kept, the user name, PolicyKey, Autodiscover identity data and client-certificate
    subject are masked, and non-WBXML bodies are not stored;
  - files are created or reset to mode 0600.
- Safety controls:
  - HTTPS only; plain `http://` endpoints require `--allow-http`;
  - single origin, no redirects followed;
  - request limit (`--max-requests` counts NTLM round trips and is never exceeded), pacing and
    timeouts;
  - confirmation for state changes;
  - destructive commands refused.
- `tests/mock_eas.py`, a mock EAS server for automated and manual tests.

### Verified

- Automated tests in GitHub Actions: Ubuntu with Python 3.11–3.14, macOS and Windows with
  Python 3.13.
- Automated tests in the `kalilinux/kali-rolling` container image with Python 3.14 (run during
  development, not part of CI).
- By hand: Kali Linux, Python 3.14.7, pipx; Burp Suite Community Edition v2026.8; mock server,
  EAS 16.1, TLS 1.3 (see `docs/burp.md`).

### Not verified

- Exchange Server 2019 / Subscription Edition, IIS-specific client-certificate authentication, TLS
  renegotiation, NTLM with Extended Protection, and NTLM/channel binding through Burp.

[Unreleased]: https://github.com/ikkyu3/easprobe/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/ikkyu3/easprobe/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/ikkyu3/easprobe/releases/tag/v0.1.0
