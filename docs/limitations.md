# Supported scope, limitations and known issues

## Verification status

**No feature has been verified against a real Microsoft Exchange server.** All network features
were tested against `tests/mock_eas.py`, a minimal mock server written for this project, which
follows the specifications as understood by the same author. Agreement between the client and the
mock therefore does **not** prove interoperability with Exchange. The opt-in test
`tests/integration/test_live_exchange.py` is meant for checking against your own lab.

## Supported

- EAS protocol versions 14.0, 14.1, 16.0 and 16.1 (request formats as specified for these
  versions).
- HTTPS (and plain HTTP, for lab use) to one endpoint per run.
- Authentication:
  - HTTP Basic;
  - NTLM (with or without channel binding);
  - a bearer token you supply;
  - no HTTP auth (certificate only).
  Each can be combined with a TLS client certificate.
- Commands:
  - OPTIONS;
  - Provision (policy retrieval, honest acknowledgement);
  - FolderSync;
  - Sync (read-only GetChanges);
  - GetItemEstimate;
  - Settings (UserInformation Get, Oof Get, DeviceInformation Set);
  - ItemOperations Fetch;
  - SendMail (single message, ≤ 5 recipients);
  - raw `request` for allow-listed commands.
- WBXML encode/decode for all [MS-ASWBXML] code pages, offline.

## Not implemented (by design or not yet)

| Item | Status |
|---|---|
| Kerberos / Negotiate authentication | Not implemented. `connect` reports `Negotiate` when offered. |
| OAuth token acquisition (Hybrid Modern Authentication, Exchange Online) | Not implemented; only a user-supplied token (`--auth bearer`). Untested. |
| EAS 2.5 / 12.0 / 12.1 command formats (for example SendMail as `message/rfc822`, GetItemEstimate without `Options`) | Not implemented; refused with a clear error. |
| Ping, Search, Find, ResolveRecipients, ValidateCert, GetAttachment, SmartReply/SmartForward, MeetingResponse, MoveItems, Folder{Create,Delete,Update} | Not implemented and blocked by the safety allow-list. |
| Deletion, remote wipe acknowledgement, bulk mail | Out of scope; refused. |
| Autodiscover | Not implemented. Pass the endpoint URL explicitly. |
| Multipart responses (`MS-ASAcceptMultiPart`) | Not requested; not parsed. |
| HTTP/2 | No (the `requests` library uses HTTP/1.1). |
| Persisting cookies between runs | Cookies are kept in memory for the current run only (they are session credentials). Load balancers that pin sessions by cookie see a new session on every run. |
| Automatic Sync paging beyond 20 pages / large mailboxes | Limited on purpose (low load). |

## Known issues and caveats

- **Client-certificate request detection** uses CPython's private `SSLContext._msg_callback`. A
  future Python version may remove it; the probe then reports `unknown`.
- **TLS renegotiation** (IIS requesting a client certificate after the HTTP request over TLS 1.2)
  depends on OpenSSL client behaviour and has not been tested against IIS.
- **Legacy TLS** (`--tls-min-version 1.0/1.1`) lowers the OpenSSL security level so old servers can
  be assessed. It does not make the connection secure.
- **Policy assessment** is conservative: unknown policy settings count as "unmet", so the
  acknowledgement is `Status 3`. A server can treat that as non-compliance. That outcome is
  intended.
- **Provisioning creates a device partnership**: every POST registers the DeviceId with the
  mailbox. Remove test partnerships afterwards, for example with
  `Remove-MobileDevice` in the Exchange Management Shell or through the user's Outlook on the web
  settings.
- **Throttling**: Exchange returns `X-MS-ASThrottle` / HTTP 503 or EAS Status 110/177 when
  throttled. The tool reports this and stops; it does not retry automatically unless
  `--max-retries` is set (only for HTTP 503).
- **Windows**: owner-only file-permission handling and the "password file readable by others"
  warning apply only on POSIX systems. On Windows, protect state and evidence directories with NTFS
  ACLs.
- **The masking is best-effort**: it covers headers, known content elements, known personal-data
  elements and anything that looks like an e-mail address. Unknown future elements may contain
  personal data. Always review evidence before sharing it.
- **Exchange Server SE**: expected to behave like Exchange 2019 (same EAS implementation lineage),
  but untested, so not claimed as supported.
