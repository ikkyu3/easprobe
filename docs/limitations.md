# Limitations and known issues

## Verification

- **Microsoft Exchange:** not verified. Every network feature was tested against
  `tests/mock_eas.py` only. That mock is written from the same reading of the specifications as the
  client, so the requests are also checked against the examples and schemas published in
  [MS-ASCMD]/[MS-ASPROV] (`tests/unit/test_spec_examples.py`). Use
  [live-exchange-validation.md](live-exchange-validation.md) to check against your lab.
- **Burp Suite:** tested by hand against the mock server only (Burp Suite Community Edition v2026.8:
  HTTPS interception, PKCS#12 client certificate configured in Burp, saved items analysed with
  `inspect`); see [burp.md](burp.md#manual-verification).
- **Not verified:**
  - Exchange Server 2019 and Subscription Edition;
  - IIS-specific client-certificate authentication;
  - TLS renegotiation;
  - NTLM with Extended Protection (EPA) enabled;
  - NTLM and channel binding through Burp.
- **Platforms:** Ubuntu 24.04 (automated tests), Kali Linux rolling container image (automated
  tests), Kali Linux with Python 3.14.7 (manual test against the mock server), macOS and Windows
  (automated tests in GitHub Actions only; see [Windows](#windows)).

## Windows

What was tested, all in GitHub Actions on the `windows-2025` runner image (Windows Server 2025,
Python 3.11 and 3.13, curl 8.21.0 with Schannel from `System32`) against the local mock server:

- the whole automated test suite, including the offline commands and binary file output;
- the curl transport with Schannel: every network command used in the tests, Basic and bearer
  authentication, a CONNECT proxy, timeouts, redirects, the response size limit, error
  classification, server certificate verification with a CA bundle, and revocation checking through
  a CRL distribution point (strict by default, `--revocation-best-effort` when the CRL is
  unreachable);
- client certificates in `CurrentUser\MY` with **non-exportable** EC P-256 and RSA-2048 keys,
  imported by the tests with `Import-PfxCertificate`: `cert-list`, `cert-info`, mutual TLS for
  `connect`, `options`, `provision`, `folders` and `sync`; the server received the store
  certificate, and .NET still refused to export the key afterwards;
- installation of the wheel with pip (virtual environment) and pipx from PowerShell, `doctor`,
  `cert-list` and WBXML round trips through files;
- the commands of [windows-verification.md](windows-verification.md) in Windows PowerShell 5.1,
  including `connect` against a TLS 1.2 server that ends the handshake of the probe without a
  certificate.

Not tested:

- Windows 10 and Windows 11 desktop editions (only Windows Server 2025 in CI) and use by hand;
  [windows-verification.md](windows-verification.md) describes a manual check against the mock server;
- keys on smart cards, in a TPM, or protected by a PIN or consent prompt;
- NTLM with the curl transport: the tested `curl.exe` has no NTLM (see
  [windows.md](windows.md#ntlm-with-a-store-certificate), which also lists the alternatives);
- certificates in `LocalMachine\MY` (not supported);
- Burp Suite on Windows.

Behaviour specific to Windows:

- Owner-only file permissions (0600/0700) and the warning about readable password files apply only
  on POSIX systems. Files are created in your profile directories; protect other locations with NTFS
  permissions.
- Console output in a code page that lacks a character shows it as a `\x..`/`\u....` escape instead
  of failing.

## Not implemented

| Item | Notes |
|---|---|
| Kerberos / Negotiate | Detected in `WWW-Authenticate`, but not used. NTLM works when the server offers Negotiate |
| OAuth token acquisition (Exchange Online, Hybrid Modern Authentication) | Only `--auth bearer` with a token you supply; untested |
| EAS 2.5 / 12.x request formats | Refused with an error. WBXML decoding of those versions works |
| Ping, Search, Find, ResolveRecipients, ValidateCert, GetAttachment, MeetingResponse, SmartReply/SmartForward, MoveItems, folder changes | Not implemented; blocked by the safety allow-list |
| Deletion, remote wipe acknowledgement, bulk mail | Out of scope; always refused |
| Autodiscover URL discovery (DNS SRV, deriving hosts from the address, following Redirect) | By design: only the URL you give is contacted. Candidate URLs are printed but not contacted |
| Multipart responses (`MS-ASAcceptMultiPart`) | Not requested and not decoded |
| HTTPS (TLS) proxies, SOCKS | Only `http://` proxies using CONNECT |
| NTLM with a store certificate | Needs a curl built with NTLM; the tested `curl.exe` of Windows has none |
| Certificates in `LocalMachine\MY` or other stores | Only `CurrentUser\MY` |
| HTTP/2 | Not used |
| Cookies across runs | Cookies are kept for one run only |

## Behaviour to be aware of

- **Device partnerships.** Every POST registers the DeviceId with the mailbox. Remove test
  partnerships afterwards (`Remove-MobileDevice`).
- **Policy assessment is conservative.** EASProbe does not enforce device settings, and it
  treats unknown settings as unmet. The acknowledgement is therefore Status 3 for most real
  policies. Whether the server then refuses access depends on its configuration (for example
  `AllowNonProvisionableDevices`).
- **Device-restriction settings** (camera, Wi-Fi, Bluetooth, ...). [MS-ASPROV] lets a client ignore
  a setting for a capability it lacks. The host running EASProbe may have the capability and
  does not restrict it, so these settings are reported as unmet.
- **Client-certificate request detection** uses CPython's private `SSLContext._msg_callback`. If a
  future Python version removes it, the result becomes `unknown`.
- **TLS renegotiation for client certificates** (IIS requesting a certificate after the HTTP request
  over TLS 1.2) depends on OpenSSL's client behaviour and has not been tested against IIS.
- **`--tls-min-version 1.0/1.1`** lowers the OpenSSL security level so that old servers can be
  assessed.
- **Throttling** (HTTP 503, `X-MS-ASThrottle`, EAS Status 110/111) is reported. Retries happen only
  for HTTP 503 and only with `--max-retries`.
- **Request limit.** `--max-requests` counts HTTP requests actually sent, including the
  authentication round trips that requests-ntlm performs inside one command (up to 3 per request
  with NTLM) and the extra OPTIONS sent by `connect`. Before each request the worst case for the
  authentication method is reserved, so the limit is never exceeded; a command can therefore stop
  earlier than the number of steps suggests.
- **Plain HTTP** is refused unless `--allow-http` is given.
- **Revocation:** the requests transport (OpenSSL) does not check revocation of the server
  certificate; the curl transport with Schannel does. `--insecure` turns off every check of the
  server certificate, revocation included, with either transport.
- **curl transport:** responses are requested without compression, and TLS details per request are
  not available (see [windows.md](windows.md#differences-of-the-curl-transport)). It is tested with
  the curl of each CI system (Ubuntu 8.5.0, macOS 8.7.1, Windows 8.21.0) and of Kali Linux rolling
  (8.24.0-rc2). NTLM needs a curl built with NTLM; of these, only the Ubuntu and macOS builds have it.
- **Exchange Server Subscription Edition:** expected to behave like Exchange 2019, but untested and
  not claimed as supported.

## Evidence and masking

### Console and `--json` output

The console and `--json` output have three modes:

| Mode | Shown | Masked |
|---|---|---|
| default (analysis) | User name, endpoint URL and query, DeviceId, PolicyKey, SyncKey, subjects, addresses, Autodiscover settings, error messages | Passwords, `Authorization`/`Proxy-Authorization`, cookie values, NTLM/Negotiate blobs, credentials in proxy URLs; message bodies, MIME, attachments, certificates and password elements in XML (length only) |
| `--mask` | The same values as evidence at the `redacted` level (table below) | Everything evidence masks, including the user name, PolicyKey and personal data (per-run tokens) |
| `--unmask` | Everything in the default mode, plus message bodies, MIME and password elements in XML | `Authorization`, cookie values, NTLM/Negotiate blobs, credentials in proxy URLs |

- `--mask` and `--unmask` cannot be combined.
- Message bodies appear in the default mode only with the explicit `--show-body` option of `sync`
  and `fetch`. `--show-body` prints them in every mode, also with `--mask`; `--mask` still masks
  subjects, senders, the user name and the `<Data>` elements of `--show-xml`.
- `--show-wbxml` prints raw bytes in every mode.
- The same modes apply to `inspect`, including the `.xml` files of `inspect --extract`.

### Evidence

Evidence at the `minimal` and `redacted` levels (and console output with `--mask`) uses the
following masking. XML values are kept only for known protocol elements; every other value,
including elements EASProbe does not know, is replaced by a per-run token
(`[REDACTED:pii:1a2b3c4d]`), so the same value maps to the same token within one run.

| Kept readable | Replaced |
|---|---|
| Endpoint host and path, server URLs in redirects and Autodiscover settings | `Authorization`, `Proxy-Authorization`, cookie values, NTLM/Negotiate blobs, credentials in proxy URLs |
| DeviceId and DeviceType (a test identifier chosen by the tester) | User name (`User=` in URLs, `run.json`, base64 query) |
| Protocol version, command, HTTP status, EAS Status values, timings | PolicyKey (`X-MS-PolicyKey`, `PolicyKey` elements, base64 query) |
| SyncKey, CollectionId, ServerId, folder type, item class, sizes | Message bodies and MIME (length only), subjects, addresses, names, folder names |
| Provision policy settings | Autodiscover e-mail address, display name, redirect address and debug data |
| Client certificate issuer, validity, key type, SHA-256 fingerprint | Client certificate subject, serial number and SANs |
| Size, content type and SHA-256 of non-WBXML bodies (HTML, text) | The non-WBXML body itself (not stored below `full`) |

Limits:

- SyncKeys and ServerIds are kept because they are needed to follow a synchronisation. They are
  state values, not credentials.
- The DeviceId is kept so that the partnership can be found on the server.
- Free text in diagnosis summaries is passed through the text filter (e-mail addresses, `User=`
  parameters, Authorization and Cookie lines). It is not otherwise rewritten.
- With `--mask`, error messages are masked the same way, because they can quote request URLs.
- Intentionally shown in every mode: the DeviceId (in the device-partnership notice) and, in the
  `state list`/`state show` commands, the user name of each stored target, so that the local state
  files can be identified.
- `--evidence-level full`, `--show-wbxml`, `request --save-response` and the `.wbxml` files of
  `inspect --extract` contain unmasked data, including credentials where they are part of the
  captured or saved bytes. `--unmask` output contains message content.
- The default console output contains the user name, PolicyKey and personal data such as subjects
  and addresses. Use `--mask` when the output is shared or recorded (for example in a screen
  recording or a ticket).
- The local state file holds the PolicyKey in clear text (mode 0600), because later commands need
  it.

Files EASProbe writes (state, evidence, `encode -o`, `decode -o`, `--save-response`, `--extract`)
are created or truncated with mode 0600, also when the file already existed with other
permissions.
