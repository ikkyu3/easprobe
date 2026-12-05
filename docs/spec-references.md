# Specification references

EASProbe implements protocol behaviour from Microsoft's Open Specifications. Section numbers
below refer to the documents published on learn.microsoft.com
(`/openspecs/exchange_server_protocols/ms-ashttp`, `ms-aswbxml`, `ms-ascmd`, `ms-asprov`). Where
the code relies on a rule, the module docstring or comment cites the section as well.

## [MS-ASHTTP] HTTP transport

| Feature | Section(s) | Module |
|---|---|---|
| Request line, plain-text query (`Cmd`, `User`, `DeviceId`, `DeviceType`, command parameters) | 2.2.1.1.1, 2.2.1.1.1.2.x | `query.py` |
| DeviceId syntax (1-32 alphanumerics) | 2.2.1.1.1.2.3 | `config.validate_device_id` |
| Base64-encoded query value: version byte, command code, locale, DeviceId, PolicyKey, DeviceType, encoded parameters | 2.2.1.1.1.1, 2.2.1.1.1.1.1-3 | `query.py` (tested against the example in section 4) |
| Request headers: `Authorization`, `Content-Type`, `Cookie`, `MS-ASProtocolVersion`, `User-Agent`, `X-MS-PolicyKey` | 2.2.1.1.2.x | `client.build_request`, `transport.py` |
| No `Authorization` header with certificate-based authentication | 2.2.1.1.2.2 | `auth.py` (`--auth none`) |
| Cookies MUST be returned (16.x) | 2.2.1.1.2.4, 2.2.2.1.2.12 | `transport.py` (per-run cookie jar) |
| Response headers: `MS-Server-ActiveSync`, `X-MS-Location`, `MS-ASProtocolCommands`, `MS-ASProtocolVersions`, `X-MS-RP`, `X-MS-ASThrottle`, `X-MS-Credential-Service-Url` | 2.2.2.1.2.x | `client.interpret`, `masking.py` |
| HTTP status codes 200/400/401/403/451/456/457/500/501/502/503/507; 449 for versions before 14.0 ([MS-ASCMD] 2.2.2) | 2.2.2.1.1, 3.1.5.2.x | `status.HTTP_STATUS_MEANINGS`, `diagnose.py` |
| Base64 query value percent-encoded in the URI | 2.2.1.1.1.1 (RFC 2045 base64 appended to the URI) | `query.build_base64` |
| `X-MS-RP`: discard local data and resynchronise | 2.2.2.1.2.9 | `client.EASClient.command` |
| OPTIONS request and response | 2.2.3, 2.2.4 | `client.options` |
| Protocol version negotiation | 1.7, 2.2.4.1.2.2 | `client.choose_version` |
| Handling failed responses (no blind retries, 451 redirect reported) | 3.1.5.2 | `transport.py`, `client.interpret` |

## [MS-ASWBXML] WBXML

| Feature | Section(s) | Module |
|---|---|---|
| WBXML 1.3 header, global tokens (SWITCH_PAGE, END, STR_I, OPAQUE), content bit, `mb_u_int32` | 2.1.3 (Processing Rules, which refers to the W3C/WAP [WBXML1.2] note), 3 (example byte table) | `wbxml/decoder.py`, `wbxml/encoder.py` |
| Code pages 0-25 and their tokens (page 3 AirNotify unused) | 2.1.2.1, 2.1.2.1.1-2.1.2.1.26 | `wbxml/_codepage_data.py` (generated from the spec tables) |
| EAS uses code pages, inline strings and opaque data only, not string tables, entities, processing instructions or attribute encoding | 2.1.3 | decoder (warns on string tables, refuses the rest), encoder (refuses attributes) |
| Example Sync response used as a byte-exact test vector | 3 | `tests/unit/test_wbxml.py` |

## [MS-ASCMD] commands

| Feature | Section(s) | Module |
|---|---|---|
| Namespaces and prefixes (`AirSync`, `Email`, `GAL`, ...) | 2.2.4 (namespaces list) | `wbxml/codepages.py`, `wbxml/xmlio.py` |
| Common status codes 101-184 | 2.2.2 (Common Status Codes) | `status.COMMON_STATUS` |
| FolderSync request/response, folder Type values | 2.2.1.5, 2.2.3.186.3 (Type, FolderSync) | `commands/folders.py` |
| Sync (initial SyncKey 0, GetChanges, WindowSize ≤ 100, FilterType, BodyPreference) | 2.2.1.21, 2.2.3.181.4 (SyncKey), 2.2.3.199 (WindowSize), 2.2.3.68.2 (FilterType) | `commands/sync.py` |
| GetItemEstimate (14.0+ structure with `airsync:Options`) | 2.2.1.9, 4.9.1, 6.20 | `commands/misc.py` |
| Empty response = success only for SendMail, SmartForward, SmartReply, and Sync requests that do not use SyncKey 0 (no version restriction in the spec) | 2.2.1.17, 2.2.1.19, 2.2.1.20, 2.2.1.21.2, 2.2.3.177.14, 2.2.3.177.16 | `client.empty_response_ok` |
| GetChanges with SyncKey 0 is an error (Status 4) | 2.2.3.84 | `commands/sync.py` (not sent), mock server |
| Autodiscover request/response (mobilesync schemas, Redirect, Error, ErrorCode 600/601) | 2.2.1.1, 2.2.3.6, 2.2.3.64, 2.2.3.147, 2.2.3.177.1, 2.2.3.186.1, 4.2, 6.2–6.4 | `commands/autodiscover.py` |
| Request element order (Sync, Settings DeviceInformation, Provision) | 6.39, 6.45 | `tests/unit/test_spec_examples.py` |
| Settings UserInformation / Oof Get / DeviceInformation Set | 2.2.1.18 | `commands/misc.py` |
| ItemOperations Fetch | 2.2.1.10 | `commands/misc.py` |
| SendMail (14.0+ WBXML: ClientId, SaveInSentItems, Mime as OPAQUE) | 2.2.1.17, 2.2.3.109 (Mime), 2.2.3.177.14 (Status) | `commands/sendmail.py` |
| Per-command Status tables | 2.2.3.177.x | `status.py` |

## [MS-ASPROV] provisioning

| Feature | Section(s) | Module |
|---|---|---|
| Initial request (PolicyType `MS-EAS-Provisioning-WBXML`, policy key reset to 0) | 3.1.5.1.1 | `commands/provision.build_initial`, `cli.cmd_provision` |
| Policy Status 2 (no policy) is not an error | 2.2.2.54.1, 3.1.5.2 | `status.py`, `cli.cmd_provision` |
| Password settings ignored unless DevicePasswordEnabled = 1 | 3.1.5.1.1.1 | `commands/provision.assess_one` |
| Meaning of each policy setting | 2.2.2.2–2.2.2.55 | `commands/provision.POLICY_INFO` |
| `settings:DeviceInformation` required for 14.1/16.x, not sent for 14.0 | 2.2.2.53 (settings:DeviceInformation) | `commands/provision.build_initial` |
| Acknowledgement with temporary PolicyKey and Status (1 = applied, 3 = not applied) | 3.1.5.1.2, 3.1.5.1.2.1, 2.2.2.54.1 (Status, Policy) | `commands/provision.build_acknowledgement` |
| Provision status values, Policy status values | 2.2.2.54.1, 2.2.2.54.2; errors 3.1.5.2 | `status.py` |
| EASProvisionDoc policy settings | 2.2.2.x (one section per setting), 3.1.5.1.1.1-2 | `commands/provision.assess_policy` |
| RemoteWipe / AccountOnlyRemoteWipe directives (detected, never acknowledged) | 2.2.2.45, 2.2.2.1, 3.1.5.1.2.2, 3.1.5.1.2.3 | `cli.cmd_provision`, `safety.py` |

Section numbers were checked against the table of contents of the versions published on
learn.microsoft.com when this document was written. They can shift between revisions of the
specifications; when in doubt, the element name is authoritative.
