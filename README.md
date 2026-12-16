# EASProbe

[日本語](https://github.com/ikkyu3/easprobe/blob/main/README.ja.md)

## Overview

EASProbe is a command-line tool for inspecting and troubleshooting Microsoft Exchange ActiveSync
(EAS) communications. It supports WBXML encoding and decoding, client certificate authentication,
protocol inspection, and mailbox synchronization testing. It runs on Linux (including Kali Linux),
macOS and Windows; on Windows it can use client certificates from the Windows certificate store.
On Windows it has been tested only automatically, on Windows Server 2025; Windows 10 and 11 desktop
editions have not been verified yet.

It is intended for authorised security assessments and troubleshooting of servers you are allowed
to test. Commands that send POST requests create an ActiveSync device partnership for the test
account; administrators can see it.

Version 0.2.0 is an **experimental alpha release**. It has been tested against a local mock server
(automatically on Linux, macOS and Windows, and by hand on Kali Linux, including through Burp Suite)
and against examples from the Microsoft specifications. **It has not been tested against a real
Exchange server.** Command-line options and output formats may change in later 0.x versions. See
[Compatibility and Limitations](#compatibility-and-limitations).

## Features

- Connection checks:
  - TLS version and server certificate;
  - client-certificate requests;
  - offered authentication schemes.
- OPTIONS, Provision, FolderSync, Sync (read only), GetItemEstimate, Settings, ItemOperations Fetch,
  SendMail and Autodiscover, for protocol versions 14.0, 14.1, 16.0 and 16.1.
- Authentication with Basic, NTLM (with channel binding), a bearer token you supply, or a client
  certificate alone. Each can be combined with a TLS client certificate in PEM, CRT+KEY or PKCS#12
  format.
- On Windows, client certificates from the certificate store (`CurrentUser\MY`), selected by
  thumbprint. Requests then go through the Schannel `curl.exe` that ships with Windows, so keys
  marked non-exportable work without being exported.
- Policy retrieval with a per-setting assessment. The acknowledgement only claims compliance when
  every setting is met (Status 1); otherwise it sends Status 3.
- HTTP status and EAS `Status` reported separately. Failures list what was observed apart from
  possible causes, which are not verified.
- Offline WBXML encoder/decoder covering all [MS-ASWBXML] code pages, and analysis of raw HTTP
  messages and Burp "Save items" files.
- Safety limits:
  - HTTPS only, unless `--allow-http` is given for an isolated lab;
  - a single target host, with redirects never followed;
  - a limit on HTTP requests (default 20, NTLM handshakes included), pacing and timeouts;
  - confirmation for state changes;
  - deletion and remote-wipe acknowledgement refused.
- A response counts as successful only if its root element matches the command, every Status the
  specification requires is present and successful, and the body was not truncated.
- Console and `--json` output show the values needed for protocol analysis (user name, URLs,
  DeviceId, PolicyKey, SyncKey) and always mask passwords, `Authorization` data, cookies and
  NTLM/Negotiate tokens. Message bodies are shown only with `--show-body` or `--unmask`. `--mask`
  also masks the user name, PolicyKey and personal data.
- Evidence files are masked at the default `redacted` level and written with owner-only
  permissions. [docs/limitations.md](https://github.com/ikkyu3/easprobe/blob/main/docs/limitations.md#evidence-and-masking) lists what stays
  readable.

## Installation

Python 3.11 or later is required. Install the release from
[PyPI](https://pypi.org/project/easprobe/) with pipx:

```bash
pipx install easprobe
```

```bash
easprobe --version
```

On Kali Linux, install pipx first with `sudo apt install pipx`. On Windows, use PowerShell:

```powershell
py -m pip install --user pipx; py -m pipx ensurepath
```

Then open a new PowerShell window and run `pipx install easprobe`. `easprobe doctor` checks Python,
the dependencies and, on Windows, the curl and certificate store access that store certificates need.

To install from a source checkout instead, run `pipx install .` in the cloned repository. Virtual
environments, file locations and uninstalling are covered in
[docs/installation.md](https://github.com/ikkyu3/easprobe/blob/main/docs/installation.md), Windows in
[docs/windows.md](https://github.com/ikkyu3/easprobe/blob/main/docs/windows.md).

## Quick Start

Store the test account's password in a file only you can read (or omit `--password-file` to be
prompted). Passwords are not accepted as command-line arguments.

```bash
install -m 600 /dev/null ~/.eas-pw && ${EDITOR:-vi} ~/.eas-pw
```

```bash
export EAS_URL=https://mail.lab.example/Microsoft-Server-ActiveSync
```

```bash
easprobe connect --url "$EAS_URL"
```

```bash
easprobe options --url "$EAS_URL" -u testuser@lab.example --password-file ~/.eas-pw
```

```bash
easprobe auth --mailbox-check --url "$EAS_URL" -u testuser@lab.example --password-file ~/.eas-pw --device-id LABTEST0001
```

```bash
easprobe provision --acknowledge --url "$EAS_URL" -u testuser@lab.example --password-file ~/.eas-pw --device-id LABTEST0001
```

```bash
easprobe sync --folder Inbox --url "$EAS_URL" -u testuser@lab.example --password-file ~/.eas-pw --device-id LABTEST0001
```

`sync --folder Inbox` needs the folder list, so run `easprobe folders` with the same options once
before it.

Options you repeat can go in a TOML profile ([examples/profile.toml](https://github.com/ikkyu3/easprobe/blob/main/examples/profile.toml)) passed
with `--config`. [docs/quickstart-security-assessment.md](https://github.com/ikkyu3/easprobe/blob/main/docs/quickstart-security-assessment.md)
walks through a full assessment.

## Commands

| Command | Purpose | Changes server state |
|---|---|---|
| `connect` | TLS, certificates, authentication schemes, unauthenticated OPTIONS | no |
| `options` | Supported protocol versions and commands | no |
| `auth` | Anonymous vs. authenticated OPTIONS; `--mailbox-check` adds a FolderSync | partnership with `--mailbox-check` |
| `provision` | Policy retrieval and assessment; `--acknowledge` sends the acknowledgement | partnership, policy key |
| `folders` | FolderSync | sync state |
| `sync` | Sync GetChanges for one folder | sync state |
| `estimate` | GetItemEstimate | no |
| `settings` | Settings UserInformation and Oof Get; `--set-device-info` sends DeviceInformation Set | with `--set-device-info`, after confirmation |
| `fetch` | ItemOperations Fetch of one item | no |
| `send-mail` | SendMail, one message, at most 5 recipients | yes, after confirmation |
| `request` | Your own XML/WBXML body for an allowed command | depends on the body (checked) |
| `autodiscover` | Autodiscover against the URL you give | no |
| `encode`, `decode`, `inspect` | Offline WBXML and capture analysis | no |
| `codepages`, `cert-info`, `state` | Code page tables, certificate details, stored state | no |
| `cert-list` | Certificates in the Windows store `CurrentUser\MY` (Windows) | no |
| `doctor` | Local environment: Python, dependencies, curl, Schannel, certificate store | no |

`easprobe COMMAND --help` lists all options.

Output options of the network commands (and `--mask`/`--unmask` of `inspect`):

| Option | Effect |
|---|---|
| `--json` | Machine-readable JSON instead of text |
| `-v` | HTTP headers, with `Authorization`, cookies and NTLM/Negotiate data masked |
| `--show-xml` | Request and response XML; message bodies, MIME and passwords become a length placeholder |
| `--show-wbxml` | Raw WBXML as a hex dump (not masked) |
| `--mask` | Also masks the user name, PolicyKey, addresses, subjects and other personal data, as in evidence files |
| `--unmask` | Also shows message bodies, MIME and passwords in XML; credentials and cookies stay masked |

Exit codes:

| Code | Meaning |
|---|---|
| 0 | success |
| 2 | usage error |
| 3 | network/TLS error |
| 4 | HTTP 401/403 |
| 5 | other HTTP error or non-ActiveSync response |
| 6 | EAS Status error |
| 7 | WBXML/XML/state error |
| 8 | refused by the safety checks |
| 9 | request limit |
| 10 | refused because of the device policy |

## Client Certificates

```bash
easprobe cert-info --client-cert device.p12
```

```bash
easprobe connect --url "$EAS_URL" --client-cert device.p12
```

Supported formats:

- PEM with the key in the same file;
- certificate plus `--client-key`;
- PKCS#12 (`.p12`/`.pfx`): AES, 3DES and RC2 encryption.

Passwords for the key or PKCS#12 file are prompted for, or read from `--cert-password-file`. The key
reaches OpenSSL through an owner-only temporary file, encrypted with a one-time passphrase.

On Windows, a certificate in the certificate store is used by thumbprint:

```powershell
easprobe cert-list
```

```powershell
easprobe connect --url $env:EAS_URL --cert-thumbprint 0123456789ABCDEF0123456789ABCDEF01234567
```

The private key stays in Windows; Schannel signs the TLS handshake, so non-exportable keys work.
Store certificates can be combined with Basic, bearer or certificate-only authentication; NTLM
needs a curl built with NTLM, which the tested `curl.exe` of Windows is not. See
[docs/windows.md](https://github.com/ikkyu3/easprobe/blob/main/docs/windows.md).
`connect` reports whether the server asked for a certificate, during the handshake or after the
HTTP request. See [docs/client-certificates.md](https://github.com/ikkyu3/easprobe/blob/main/docs/client-certificates.md).

## WBXML Encoding and Decoding

```bash
easprobe decode response.wbxml --annotate --status
```

```bash
easprobe encode request.xml -o request.wbxml --protocol-version 16.1
```

```bash
easprobe inspect saved-items.xml --extract work --unmask
```

- Round trips are lossless: carriage returns, characters XML cannot represent and OPAQUE data are
  preserved.
- XML input is parsed with DTDs and entities disabled.
- `--protocol-version` warns about tags that [MS-ASWBXML] does not define for that version.

## Burp Suite Integration

```bash
easprobe folders --url "$EAS_URL" -u testuser@lab.example --password-file ~/.eas-pw --proxy http://127.0.0.1:8080 --ca-bundle burp-ca.pem
```

- TLS verification stays on. Pass Burp's CA with `--ca-bundle`. Environment proxy variables are
  ignored.
- While Burp intercepts, configure client certificates in Burp. Use `--no-ntlm-cbt` for NTLM,
  because the channel-binding token no longer matches the server. A non-exportable key from the
  Windows store cannot be used through an intercepting Burp.
- `inspect` decodes Burp "Save items" exports; `--extract` writes each body for editing and
  re-encoding.

Tested by hand with Burp Suite Community Edition against the mock server only; NTLM through Burp has
not been tested. See [docs/burp.md](https://github.com/ikkyu3/easprobe/blob/main/docs/burp.md).

## Compatibility and Limitations

| | Implemented | Tested |
|---|---|---|
| EAS 14.0, 14.1, 16.0, 16.1 | yes | mock server and specification examples only |
| Exchange Server 2019 | design target | **not tested** ([docs/live-exchange-validation.md](https://github.com/ikkyu3/easprobe/blob/main/docs/live-exchange-validation.md)) |
| Exchange Server Subscription Edition | expected to match 2019 | **not tested** |
| Burp Suite | proxy support | manually against the mock server (Community Edition v2026.8): HTTPS interception, PKCS#12 client certificate in Burp, `inspect` of saved items. NTLM through Burp **not tested** |
| Ubuntu 24.04, Python 3.11–3.14 | yes | automated tests |
| Kali Linux rolling, Python 3.14 | yes | official container image (automated tests, Python 3.14.10); manual test of 0.1.0 with pipx and Python 3.14.7 against the mock server |
| Windows, Python 3.11 and 3.13 | yes | automated tests on Windows Server 2025 in GitHub Actions, including pip/pipx installation from PowerShell; Windows 10/11 and use by hand **not tested** |
| Windows certificate store (`CurrentUser\MY`) | yes, through Schannel `curl.exe` | in CI against the mock server with non-exportable EC and RSA keys; smart cards and TPM keys **not tested** |
| macOS, Python 3.13 | yes | automated tests in GitHub Actions; not used by hand |

Not implemented:

- Kerberos/Negotiate and OAuth token acquisition;
- EAS 2.5/12.x request formats;
- Ping, Search, attachments, folder changes and multipart responses;
- following Autodiscover redirects.

Policy settings that apply to a device (password, encryption, camera and so on) are reported as not
met, because EASProbe does not enforce them. See [docs/limitations.md](https://github.com/ikkyu3/easprobe/blob/main/docs/limitations.md).

## Documentation

- [docs/installation.md](https://github.com/ikkyu3/easprobe/blob/main/docs/installation.md): installation, Kali Linux, file locations
- [docs/windows.md](https://github.com/ikkyu3/easprobe/blob/main/docs/windows.md): Windows, the certificate store, troubleshooting
- [docs/quickstart-security-assessment.md](https://github.com/ikkyu3/easprobe/blob/main/docs/quickstart-security-assessment.md): a basic
  assessment
- [docs/live-exchange-validation.md](https://github.com/ikkyu3/easprobe/blob/main/docs/live-exchange-validation.md): validation against Exchange
  2019
- [docs/burp.md](https://github.com/ikkyu3/easprobe/blob/main/docs/burp.md): Burp Suite
- [docs/client-certificates.md](https://github.com/ikkyu3/easprobe/blob/main/docs/client-certificates.md): client certificates
- [docs/limitations.md](https://github.com/ikkyu3/easprobe/blob/main/docs/limitations.md): limitations and known issues
- [docs/spec-references.md](https://github.com/ikkyu3/easprobe/blob/main/docs/spec-references.md): specification sections per feature
- [docs/testing.md](https://github.com/ikkyu3/easprobe/blob/main/docs/testing.md): running the tests
- [CONTRIBUTING.md](https://github.com/ikkyu3/easprobe/blob/main/CONTRIBUTING.md), [SECURITY.md](https://github.com/ikkyu3/easprobe/blob/main/SECURITY.md), [CHANGELOG.md](https://github.com/ikkyu3/easprobe/blob/main/CHANGELOG.md)

## License

MIT License, see [LICENSE](https://github.com/ikkyu3/easprobe/blob/main/LICENSE). Microsoft and Exchange are trademarks of Microsoft Corporation;
this project is not affiliated with Microsoft.
