# Limitations and known issues

## Verification

- **Microsoft Exchange:** not verified. Every network feature was tested against
  `tests/mock_eas.py` only. That mock is written from the same reading of the specifications as the
  client, so the requests are also checked against the examples and schemas published in
  [MS-ASCMD]/[MS-ASPROV] (`tests/unit/test_spec_examples.py`). Use
  [live-exchange-validation.md](live-exchange-validation.md) to check against your lab.
- **Burp Suite:** not verified. Only a plain CONNECT proxy, without decryption, was tested.
- **Platforms:** tested on Ubuntu 24.04 and the Kali Linux rolling container image. The automated
  tests also pass on macOS and Windows in GitHub Actions. Not used by hand on Kali on real hardware,
  macOS or Windows.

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
- **Windows:** owner-only permissions and the warning about readable password files apply only on
  POSIX systems.
- **Exchange Server Subscription Edition:** expected to behave like Exchange 2019, but untested and
  not claimed as supported.

## Evidence and masking

Console output (`--show-xml`, `-v`) and evidence at the `minimal` and `redacted` levels use the
same masking. XML values are kept only for known protocol elements; every other value, including
elements EASProbe does not know, is replaced by a per-run token (`[REDACTED:pii:1a2b3c4d]`), so the
same value maps to the same token within one run.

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
- Error messages printed to the terminal are not masked. They are not stored in evidence.
- The terminal shows request URLs, including the user name, so that the operator can follow the
  run.
- `--evidence-level full`, `--show-wbxml`, `--unmask`, `request --save-response` and the `.wbxml`
  files of `inspect --extract` contain unmasked data.
- The local state file holds the PolicyKey in clear text (mode 0600), because later commands need
  it.

Files EASProbe writes (state, evidence, `encode -o`, `decode -o`, `--save-response`, `--extract`)
are created or truncated with mode 0600, also when the file already existed with other
permissions.
