# EAS Inspector

[日本語版 README](README.ja.md)

**EAS Inspector** is a command-line tool for **authorised** security assessments, connectivity
checks and protocol analysis of **Exchange ActiveSync (EAS)** endpoints. It includes an offline
WBXML encoder/decoder for ActiveSync traffic.

It acts as a careful, honest EAS client: it reports what the server says (HTTP status *and* EAS
`Status` separately), never claims device-policy compliance it cannot provide, and refuses
destructive operations.

> **Status: alpha (0.1.0).** Everything has been tested against a local **mock** EAS server and
> by unit tests. **Nothing has been verified against a real Microsoft Exchange server yet.**
> See [Verification status](#verification-status).

> **Use it only against systems you are explicitly authorised to test.** Every POST command
> registers a device partnership (DeviceId) for the account on the server, which the mailbox
> owner and administrators can see.

---

## Contents

- [Features](#features)
- [Installation](#installation) (including Kali Linux)
- [Quick start](#quick-start)
- [Commands](#commands)
- [Authentication and secrets](#authentication-and-secrets)
- [Client certificates](#client-certificates)
- [Burp Suite / proxies](#burp-suite--proxies)
- [WBXML tooling (offline)](#wbxml-tooling-offline)
- [Output, masking and evidence](#output-masking-and-evidence)
- [Safety design](#safety-design)
- [Supported versions](#supported-versions)
- [Verification status](#verification-status)
- [Limitations and known issues](#limitations-and-known-issues)
- [Specification references](#specification-references)
- [Development](#development)
- [License](#license)

## Features

| Area | What it does |
|---|---|
| Connection check (`connect`) | TLS version and cipher, server certificate (subject, issuer, SANs, validity, SHA-256), verification result, whether the server **requests a TLS client certificate** (during the handshake or after the HTTP request), unauthenticated OPTIONS status, offered auth schemes, redirects, timing. |
| OPTIONS (`options`) | `MS-ASProtocolVersions`, `MS-ASProtocolCommands`, `MS-Server-ActiveSync`. Explicitly notes that an OPTIONS response does **not** prove mailbox access. |
| Authentication | HTTP Basic, NTLM (with channel binding / EPA by default), user-supplied OAuth bearer token, none (certificate-only). Any of these can be combined with a TLS client certificate (PEM, CRT+KEY, PKCS#12). |
| Provisioning (`provision`) | [MS-ASPROV] two-phase provisioning. Retrieves and lists the policy, assesses every setting, and lists the requirements this client **cannot** meet. The acknowledgement (opt-in) sends `Status 1` only when nothing is unmet, otherwise `Status 3` (not applied). It never sends `4` (third-party compliance) and never acknowledges remote wipe. |
| Mailbox (read) | `folders` (FolderSync), `sync` (Sync GetChanges, read-only), `estimate` (GetItemEstimate), `settings` (Settings UserInformation/OOF Get), `fetch` (ItemOperations Fetch). |
| Mailbox (state change) | `send-mail` (one message, up to 5 explicit recipients, requires confirmation), `settings --set-device-info` (requires confirmation). |
| Raw requests (`request`) | Send your own XML/WBXML body for an allow-listed command, with safety classification. |
| WBXML | Offline `encode`/`decode`, all 25 EAS code pages from [MS-ASWBXML], namespace handling, OPAQUE data, token-annotated hex dumps, strict and lenient modes, depth and size limits. |
| Traffic analysis (`inspect`) | Raw HTTP request/response files, Burp "Save items" XML, or bare WBXML. Decodes the query string (plain or base64), headers, body and EAS Status. |
| State | PolicyKey, FolderSync key, per-collection SyncKey, folders, DeviceId/DeviceType and protocol version are stored **per endpoint + user + DeviceId** in owner-only files. No passwords or cookies are stored. |
| Output | Human-readable console output, `--json`, XML (`--show-xml`), WBXML hex (`--show-wbxml`), and an evidence directory (JSON + XML + WBXML) at the `minimal`, `redacted` (default) or `full` level. |

## Installation

Requirements: Python **3.11+**. Runtime dependencies are `requests`, `requests-ntlm` (which pulls in
`pyspnego`), `cryptography` and `defusedxml`.

EAS Inspector is **not published on PyPI** (yet). Install it from a checkout:

```bash
git clone https://github.com/OWNER/eas-inspector.git
```

```bash
cd eas-inspector
```

### With pipx (recommended, including Kali Linux)

Kali (and recent Debian/Ubuntu) mark the system Python as "externally managed" (PEP 668), so
use `pipx`:

```bash
sudo apt install -y pipx
```

```bash
pipx install .
```

```bash
eas-inspector --version
```

### With a virtual environment

```bash
python3 -m venv .venv
```

```bash
. .venv/bin/activate
```

```bash
pip install .
```

On Windows use `.venv\Scripts\activate`. The tool is pure Python and is expected to work on
Windows and macOS, but CI and manual tests ran on Linux only (see
[Verification status](#verification-status)). Owner-only file-permission checks apply on POSIX
systems only.

## Quick start

Use a **test account** and a **test DeviceId that you manage**. Store the password in a file that
only you can read (or enter it at the interactive prompt):

```bash
install -m 600 /dev/null ~/.eas-pw && ${EDITOR:-vi} ~/.eas-pw
```

1. Connection and TLS check (no credentials sent):

   ```bash
   eas-inspector connect --url https://mail.lab.example/Microsoft-Server-ActiveSync
   ```

2. Supported versions and commands:

   ```bash
   eas-inspector options --url https://mail.lab.example/Microsoft-Server-ActiveSync -u testuser@lab.example --password-file ~/.eas-pw
   ```

3. Authentication plus a mailbox reachability check:

   ```bash
   eas-inspector auth --mailbox-check --url https://mail.lab.example/Microsoft-Server-ActiveSync -u testuser@lab.example --password-file ~/.eas-pw --device-id LABTEST0001
   ```

4. Retrieve and assess the device policy (phase 1 only):

   ```bash
   eas-inspector provision --url https://mail.lab.example/Microsoft-Server-ActiveSync -u testuser@lab.example --password-file ~/.eas-pw --device-id LABTEST0001
   ```

5. Acknowledge honestly (phase 2), then read folders and the Inbox:

   ```bash
   eas-inspector provision --acknowledge --url https://mail.lab.example/Microsoft-Server-ActiveSync -u testuser@lab.example --password-file ~/.eas-pw --device-id LABTEST0001
   ```

   ```bash
   eas-inspector folders --url https://mail.lab.example/Microsoft-Server-ActiveSync -u testuser@lab.example --password-file ~/.eas-pw --device-id LABTEST0001
   ```

   ```bash
   eas-inspector sync --folder Inbox --url https://mail.lab.example/Microsoft-Server-ActiveSync -u testuser@lab.example --password-file ~/.eas-pw --device-id LABTEST0001
   ```

If the policy contains requirements this tool cannot meet (for example a device password or
storage encryption), the acknowledgement is sent with `Status 3`. A server that enforces its policy
then refuses mailbox commands (typically EAS Status 142/141/139). That refusal is itself an
assessment finding, and the tool will not work around it.

To avoid repeating options, put non-secret settings in a TOML profile (see
[examples/profile.toml](examples/profile.toml)) and pass `--config`. Profiles are rejected if they
contain `password`, `token` or similar keys.

## Commands

| Command | Network | Changes server state | Notes |
|---|---|---|---|
| `connect` | yes | no | No credentials are sent. |
| `options` | yes | no | `--anonymous` sends no credentials. |
| `auth` | yes | only with `--mailbox-check` (FolderSync creates a device partnership) | |
| `provision` | yes | registers the device; `--acknowledge` completes provisioning | Honest acknowledgement only. |
| `folders` | yes | device partnership / sync state | `--reset` restarts from SyncKey 0. |
| `sync` | yes | sync state only (read-only `GetChanges`) | `--window-size` ≤ 100, `--pages` ≤ 20. |
| `estimate` | yes | no | 14.0+ request format. |
| `settings` | yes | `--set-device-info` (needs `--confirm`) | `--oof` reads Out-of-Office. |
| `fetch` | yes | no | One item by ServerId. |
| `send-mail` | yes | **yes**: sends mail | Needs `--confirm` or an interactive "yes"; max 5 recipients; 14.0+ only. |
| `request` | yes | depends | Allow-listed commands only; deletes and wipes are blocked. |
| `encode` / `decode` / `inspect` / `codepages` / `cert-info` | no | no | Offline. |
| `state list\|show\|reset` | no | no | Local state files. |

Run `eas-inspector COMMAND --help` for all options. Common options include:

- `--url`, `-u/--username`, `--domain`, `--auth {basic,ntlm,bearer,none}`
- `--password-file`, `--password-stdin`, `--token-file`, `--cert-password-file`, `--no-prompt`
- `--client-cert`, `--client-key`, `--ca-bundle`, `--insecure`, `--tls-min-version`
- `--device-id`, `--device-type`, `--user-agent`, `--protocol-version`, `--query-format {plain,base64}`
- `--proxy`, `--timeout`, `--read-timeout`, `--max-requests`, `--max-retries`, `--delay`
- `--state-dir`, `--no-state`, `--evidence-dir`, `--evidence-level`
- `--json`, `-v`, `--show-xml`, `--show-wbxml`, `--unmask`

Exit codes:

| Code | Meaning |
|---|---|
| 0 | Success |
| 2 | Usage, configuration or credential error |
| 3 | Network, proxy, TLS or certificate error |
| 4 | Authentication failure (HTTP 401/403) |
| 5 | Other HTTP error |
| 6 | EAS Status error or protocol error |
| 7 | WBXML, XML or state error |
| 8 | Refused by the safety policy |
| 9 | Request budget exhausted |

## Authentication and secrets

- **Passwords are never accepted as command-line arguments**, so they never land in shell
  history. Sources, in order of precedence:
  1. `--password-file` (first line; warns if group/other can read it);
  2. `--password-stdin`;
  3. the `EAS_INSPECTOR_PASSWORD` environment variable;
  4. an interactive prompt (no echo).
- `--auth ntlm` uses `requests-ntlm`/`pyspnego`. Channel binding tokens (EPA) are sent by default;
  `--no-ntlm-cbt` disables them (needed through TLS-intercepting proxies, see below). Use
  `--domain` or `DOMAIN\user`.
- `--auth bearer` sends a token you obtained yourself (`--token-file` or `EAS_INSPECTOR_TOKEN`).
  **OAuth token acquisition (Hybrid Modern Authentication flows) is not implemented.**
- `--auth none` sends no `Authorization` header. Use it for certificate-only authentication, where
  [MS-ASHTTP] 2.2.1.1.2.2 says the client must not send one.
- **Kerberos/Negotiate is not implemented.** `connect` still reports `Negotiate` when the server
  offers it.
- Each run makes exactly one authentication attempt per request (no retry loops, no credential
  lists).

## Client certificates

Supported formats:

- PEM containing certificate(s) and the key: `--client-cert client.pem`
- Certificate (PEM or DER `.crt`/`.cer`) plus a separate key (PEM or DER, optionally encrypted):
  `--client-cert client.crt --client-key client.key`
- PKCS#12: `--client-cert client.p12` (or `.pfx`)

Passwords come from `--cert-password-file`, `EAS_INSPECTOR_CERT_PASSWORD` or a prompt. The private
key is handed to OpenSSL through a temporary owner-only file. That file holds the key **encrypted
with a random one-time passphrase** and is deleted immediately afterwards.

`eas-inspector cert-info --client-cert FILE` shows subject, issuer, validity, EKU and fingerprint
offline. `connect` reports whether the server requested a certificate and in which phase (during the
handshake, or after the HTTP request via TLS renegotiation or TLS 1.3 post-handshake
authentication). See [docs/client-certificates.md](docs/client-certificates.md).

## Burp Suite / proxies

```bash
eas-inspector options --proxy http://127.0.0.1:8080 --ca-bundle ~/burp-ca.pem --url https://mail.lab.example/Microsoft-Server-ActiveSync -u testuser@lab.example --password-file ~/.eas-pw
```

- TLS verification **stays on**: export Burp's CA certificate (convert DER to PEM with
  `openssl x509 -inform der -in cacert.der -out burp-ca.pem`) and pass it with `--ca-bundle`.
  `--insecure` exists only for diagnosis and prints a warning.
- Environment proxy variables (`HTTPS_PROXY` and so on) are **ignored**. Only `--proxy` is used,
  so the route is always explicit.
- **Client certificates and interception:** when Burp intercepts TLS, the server sees Burp's TLS
  session, not EAS Inspector's. A client certificate passed with `--client-cert` only
  authenticates you to Burp. Configure the certificate in Burp itself (*Settings → Network → TLS →
  Client TLS certificates*) for the target host.
- **NTLM channel binding** is tied to the TLS session. Through an intercepting proxy the binding no
  longer matches the server's TLS session, so a server enforcing EPA rejects it. Use
  `--no-ntlm-cbt` when testing through Burp. This difference is itself worth recording.
- `connect` through a proxy describes the TLS session of the proxy when it intercepts.

More in [docs/burp.md](docs/burp.md). Saved Burp items can be analysed offline with
`eas-inspector inspect items.xml`.

## WBXML tooling (offline)

```bash
eas-inspector encode examples/foldersync.xml -o foldersync.wbxml --hex
```

```bash
eas-inspector decode foldersync.wbxml --annotate --status
```

```bash
echo "03 01 6a 00 00 07 56 4c 03 31 34 32 00 01 01" > resp.hex && eas-inspector decode --from-hex resp.hex --status
```

```bash
eas-inspector codepages --namespace Provision
```

- XML input uses EAS namespaces as XML namespaces (`xmlns="AirSync"`, `xmlns:email="Email"` and so
  on). The aliases `AirSync:` (trailing colon, as in [MS-ASCMD]) and `Gal` are accepted. Input is
  parsed with `defusedxml`, so DTDs, entities and external references are rejected (no XXE).
- Opaque data: `ComposeMail:Mime` is always encoded as OPAQUE. Any other element can be marked
  with `xmlns:i="urn:eas-inspector:wbxml"` and `i:opaque="base64"` or `i:opaque="text"`. The
  decoder sets the same attribute, so XML → WBXML → XML round trips are lossless.
- `--lenient` turns unknown tokens into `{urn:eas-inspector:unknown}cpN_0xTT` placeholder elements
  instead of failing. Decoding is limited to a nesting depth of 128 and 64 MiB of input.
- `decode --annotate` prints a token-by-token hex dump (code-page switches, tags, strings, opaque
  lengths).

## Output, masking and evidence

Masking is **on by default** for console, JSON and evidence output:

- `Authorization`, `Proxy-Authorization`, `Cookie` and `Set-Cookie` values, NTLM/Negotiate blobs,
  and credentials in proxy URLs are replaced.
- Mail and contact content (bodies, MIME, attachments, passwords, OOF messages) becomes
  `[REDACTED content, N chars]`.
- Personal data (addresses, names, subjects, contacts and so on) becomes per-run correlatable
  tokens such as `[REDACTED:pii:1a2b3c4d]`.
- `--unmask` disables personal-data masking in printed XML only.
- `--show-wbxml` prints raw bytes and is **not** masked.

`--evidence-dir DIR` writes `run-<timestamp>/` (directory 0700, files 0600) with:

- `run.json`;
- `NNN-<label>.json`, holding request/response metadata, masked headers, TLS details, EAS Status
  findings and messages;
- XML for each request/response;
- at the `redacted` level, `*.redacted.wbxml` re-encoded from the masked XML;
- at the `full` level, the raw `*.wbxml`.

`--evidence-level full` stores raw credentials headers and mailbox data. Treat such evidence as
secret: it may contain passwords (Basic auth is base64, not encryption), cookies and personal data.

## Safety design

- **Single explicit target.** Every request goes to the scheme, host and port of `--url`.
  Redirects (3xx, and HTTP 451 `X-MS-Location`) are **reported, not followed**.
- **Low load by default:**
  - at most 20 HTTP requests per run (`--max-requests`, hard ceiling 500);
  - a 0.5 s delay between requests;
  - no retries, except optionally on HTTP 503 (`--max-retries` ≤ 3, honouring a capped
    `Retry-After`);
  - a connect timeout of 10 s and a read timeout of 30 s;
  - responses capped at 32 MiB.
- **State changes need explicit confirmation:**
  - SendMail;
  - Settings Set;
  - Sync Add/Change;
  - ItemOperations Move.
- **Always refused:**
  - deletion (Sync Delete, EmptyFolderContents);
  - remote wipe acknowledgement;
  - commands outside the allow-list (FolderCreate/Delete/Update, MoveItems, Search, Ping,
    SmartReply/Forward and others).
- **No mass or automated attacks:** no credential lists, password spraying, scanning of multiple
  hosts, exploit modules or authentication bypass.
- **Honest provisioning:** policy compliance is never claimed falsely (see above).
- **Device identity:** a random `EASI…` DeviceId is generated and stored unless you pass your own
  managed test DeviceId. Never reuse the DeviceId of a real user's device.
- **TLS verification on by default;** XML parsing hardened with `defusedxml`.

## Supported versions

| EAS protocol version | Implemented | Verified against real Exchange |
|---|---|---|
| 14.0 | yes | **no** |
| 14.1 | yes | **no** |
| 16.0 | yes | **no** |
| 16.1 | yes | **no** |
| 2.5 / 12.x | no (WBXML decoding works; commands use 14.0+ formats) | no |

The design target is Exchange Server 2019 (on-premises) over HTTPS, including deployments behind
load balancers, reverse proxies, WAF/IPS or TLS-terminating devices. **Exchange Server
Subscription Edition (SE)** uses the same protocol family and is expected to behave like 2019, but
support is **not claimed** until it has been tested. Exchange Online uses OAuth (HMA); only the
bring-your-own-token mode applies, and it is untested.

## Verification status

| Area | How it was verified |
|---|---|
| WBXML codec | Unit tests, including the byte-exact example from [MS-ASWBXML] §3, round trips and malformed input. |
| Base64 query encoding | Unit test against the [MS-ASHTTP] example query value. |
| TLS, client certificates (PEM, CRT+KEY, PKCS#12), CONNECT proxy, timeouts, request budget, redirects | Integration tests with a local TLS server and generated test PKI. |
| Basic and NTLM authentication | Integration tests against the local mock (NTLM via `pyspnego` server side). |
| Provision, FolderSync, Sync, GetItemEstimate, Settings, ItemOperations, SendMail | Integration tests against **a mock server written for this project**, which implements only what the tests need. |
| **Microsoft Exchange (any version)** | **Not verified.** An opt-in live test exists (`tests/integration/test_live_exchange.py`, `pytest -m live`) for your own lab. |

Tested locally on Ubuntu 24.04 with Python 3.11, 3.12 and 3.13. The GitHub Actions workflow is set up for Linux with
Python 3.11-3.13 and macOS/Windows with Python 3.13, but has not run yet because the repository is
not on GitHub. Kali Linux, Windows and macOS have not been tested by hand.

## Limitations and known issues

See [docs/limitations.md](docs/limitations.md). In short:

- Not implemented:
  - Kerberos/Negotiate and OAuth token acquisition;
  - EAS 2.5/12.x command formats;
  - Ping, Search, ResolveRecipients, attachment download (GetAttachment), SmartReply/Forward and
    MeetingResponse;
  - multipart responses (`MS-ASAcceptMultiPart`) and HTTP/2.
- Cookies are kept in memory for one run only (not persisted).
- Client-certificate request detection relies on CPython's private `SSLContext._msg_callback`
  hook. Where it is unavailable, the result is `unknown`.
- Server-initiated TLS renegotiation for client certificates (IIS per-directory client certificate
  settings with TLS 1.2) depends on OpenSSL client behaviour and has not been tested against IIS.

## Specification references

Every protocol behaviour is implemented from Microsoft's Open Specifications. The per-feature
mapping is in [docs/spec-references.md](docs/spec-references.md):

- [MS-ASHTTP] Exchange ActiveSync: HTTP Protocol
- [MS-ASWBXML] Exchange ActiveSync: WAP Binary XML (WBXML) Algorithm
- [MS-ASCMD] Exchange ActiveSync: Command Reference Protocol
- [MS-ASPROV] Exchange ActiveSync: Provisioning Protocol

## Development

```bash
pip install -e ".[dev]"
```

```bash
pytest
```

```bash
ruff check src tests && ruff format --check src tests && mypy
```

The test suite needs no Exchange server. It starts a local mock EAS server with a generated
throw-away PKI. See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

MIT, see [LICENSE](LICENSE). Microsoft and Exchange are trademarks of Microsoft Corporation. This
project is not affiliated with or endorsed by Microsoft.
