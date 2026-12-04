# EAS Inspector

[日本語](README.ja.md)

EAS Inspector is a command-line client for testing and analysing Exchange ActiveSync (EAS)
endpoints during authorised security assessments. It performs the ActiveSync handshake step by
step, including:

- TLS checks;
- OPTIONS;
- authentication;
- provisioning;
- FolderSync and Sync;
- Autodiscover.

It reports HTTP and EAS status separately and explains failures. It also includes an offline WBXML
encoder/decoder for traffic captured with Burp Suite or other tools.

**Status:** 0.1.0, unreleased. Tested against a local mock server and against examples from the
Microsoft specifications. **It has not yet been run against a real Exchange server.** See
[Verification status](#verification-status).

Use it only on systems you are authorised to test. POST commands create an ActiveSync device
partnership for the test account, and administrators can see it.

## Installation

Python 3.11 or later is required. The package is not on PyPI yet, so install from a checkout:

```bash
git clone https://github.com/<owner>/eas-inspector.git
```

```bash
cd eas-inspector
```

```bash
pipx install .
```

On Kali Linux, install pipx first with `sudo apt install pipx`. Virtual-environment installs,
file locations and uninstalling are covered in [docs/installation.md](docs/installation.md).

## Usage

Put the test account's password in a file that only you can read. Passwords are never accepted as
command-line arguments. Without a password file, the tool prompts for the password.

```bash
install -m 600 /dev/null ~/.eas-pw && ${EDITOR:-vi} ~/.eas-pw
```

```bash
export EAS_URL=https://mail.lab.example/Microsoft-Server-ActiveSync
```

The following commands are listed in the order they are normally used.

1. TLS, certificate and authentication schemes, without sending credentials:

   ```bash
   eas-inspector connect --url "$EAS_URL"
   ```

2. Supported protocol versions and commands:

   ```bash
   eas-inspector options --url "$EAS_URL" -u testuser@lab.example --password-file ~/.eas-pw
   ```

3. Credentials, plus a FolderSync to confirm mailbox access:

   ```bash
   eas-inspector auth --mailbox-check --url "$EAS_URL" -u testuser@lab.example --password-file ~/.eas-pw --device-id LABTEST0001
   ```

4. Retrieve and assess the device policy, then acknowledge it:

   ```bash
   eas-inspector provision --acknowledge --url "$EAS_URL" -u testuser@lab.example --password-file ~/.eas-pw --device-id LABTEST0001
   ```

5. Read the folder list and the Inbox:

   ```bash
   eas-inspector folders --url "$EAS_URL" -u testuser@lab.example --password-file ~/.eas-pw --device-id LABTEST0001
   ```

   ```bash
   eas-inspector sync --folder Inbox --url "$EAS_URL" -u testuser@lab.example --password-file ~/.eas-pw --device-id LABTEST0001
   ```

Repeated options can go in a TOML profile ([examples/profile.toml](examples/profile.toml)) passed
with `--config`.

[docs/quickstart-security-assessment.md](docs/quickstart-security-assessment.md) walks through a
complete assessment.

## Commands

| Command | Purpose | Changes server state |
|---|---|---|
| `connect` | TLS version, server certificate, client-certificate request, auth schemes, unauthenticated OPTIONS | no |
| `options` | `MS-ASProtocolVersions`, `MS-ASProtocolCommands` | no |
| `auth` | Anonymous vs. authenticated OPTIONS; `--mailbox-check` adds a FolderSync | partnership with `--mailbox-check` |
| `provision` | Retrieve the policy and show which settings this client cannot meet; `--acknowledge` sends the acknowledgement | partnership, policy key |
| `folders` | FolderSync | sync state |
| `sync` | Sync GetChanges for one folder (read only) | sync state |
| `estimate` | GetItemEstimate | no |
| `settings` | Settings UserInformation and Oof Get; `--set-device-info` sends DeviceInformation Set | with `--set-device-info` (confirmation required) |
| `fetch` | ItemOperations Fetch of one item | no |
| `send-mail` | SendMail, one message, at most 5 recipients | **yes** (confirmation required) |
| `request` | Send your own XML/WBXML body for an allowed command | depends on the body (checked) |
| `autodiscover` | Autodiscover against the URL you give; redirects are reported, not followed | no |
| `encode`, `decode`, `inspect`, `codepages`, `cert-info` | Offline WBXML, capture and certificate tools | no |
| `state` | List, show or reset the stored protocol state | no |

Authentication options:

- `--auth basic`;
- `--auth ntlm`, which sends channel-binding tokens by default (`--no-ntlm-cbt` turns them off);
- `--auth bearer`, with a token you obtain yourself;
- `--auth none`, for certificate-only authentication.

Each of these can be combined with a TLS client certificate via `--client-cert`, in PEM, CRT+KEY or
PKCS#12 format.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | success |
| 2 | usage or configuration error |
| 3 | network, proxy, TLS or certificate error |
| 4 | HTTP 401/403 |
| 5 | other HTTP error, or a non-ActiveSync response |
| 6 | EAS Status error |
| 7 | WBXML/XML/state error |
| 8 | refused by the safety checks |
| 9 | request limit reached |
| 10 | refused because of the device policy (EAS Status 139–145 or HTTP 449) |

## Output and evidence

Every response is reported with its HTTP status, every EAS `Status` element, and its meaning from
the specification. An HTTP 200 counts as success only if the body is valid ActiveSync WBXML
without failing Status values. For failures, the output separates:

- what was observed;
- possible causes, labelled as unverified;
- next steps.

Masking is on by default:

- `Authorization`, cookie values, NTLM blobs and proxy credentials are removed;
- message bodies are replaced with their length;
- addresses, names and subjects are replaced with per-run tokens.

`--evidence-dir DIR` writes JSON, XML and WBXML for each exchange. Directories are created with
mode 0700 and files with 0600. `--evidence-level full` keeps raw data, including credentials sent
with Basic authentication, so treat that output as secret.

## Safety limits

- Requests go only to the scheme, host and port of `--url`. Redirects, HTTP 451 and Autodiscover
  redirects are reported, never followed.
- Defaults:
  - at most 20 requests per run;
  - 0.5 s between requests;
  - no retries;
  - connect timeout 10 s, read timeout 30 s.
- Deleting items, emptying folders, acknowledging a remote wipe, and commands outside the
  allow-list are refused.
- Policy acknowledgement is truthful. The tool sends Status 1 only if it meets every setting,
  otherwise Status 3. It never claims third-party management.
- TLS verification is on by default. Proxies from environment variables are ignored.

## Verification status

| Area | Verified with |
|---|---|
| WBXML codec | Byte-exact example from [MS-ASWBXML] §3. Every token in the code-page tables checked against the specification. Round trips of the XML examples in [MS-ASCMD]/[MS-ASPROV]. |
| Requests | Compared with request examples and schemas in [MS-ASCMD] §4/§6 and [MS-ASPROV] §4/§6 |
| TLS, client certificates, NTLM, proxy, limits | Integration tests with a local TLS server, generated PKI and a CONNECT proxy |
| Command flows | Integration tests against `tests/mock_eas.py`, a mock written for this project |
| Platforms | Ubuntu 24.04 (Python 3.11–3.13) and Kali Linux rolling in a container (Python 3.14) |
| Microsoft Exchange Server | **Not verified.** See [docs/live-exchange-validation.md](docs/live-exchange-validation.md) |
| Burp Suite | **Not verified.** Only the proxy path was tested, with a plain CONNECT proxy |

The design target is protocol versions 14.0, 14.1, 16.0 and 16.1 on Exchange Server 2019. Exchange
Server Subscription Edition is expected to behave the same way but has not been tested.

## Documentation

- [docs/installation.md](docs/installation.md): pipx, venv, Kali Linux, file locations,
  uninstalling
- [docs/quickstart-security-assessment.md](docs/quickstart-security-assessment.md): a basic
  assessment from start to finish
- [docs/live-exchange-validation.md](docs/live-exchange-validation.md): step-by-step validation
  against Exchange 2019
- [docs/burp.md](docs/burp.md): using EAS Inspector with Burp Suite
- [docs/client-certificates.md](docs/client-certificates.md): certificate formats and detection
- [docs/limitations.md](docs/limitations.md): what is not supported, known issues
- [docs/spec-references.md](docs/spec-references.md): specification section for each feature
- [docs/testing.md](docs/testing.md): running the tests

## Development

```bash
pip install -e ".[dev]"
```

```bash
pytest
```

```bash
ruff check src tests && mypy
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security problems as described in
[SECURITY.md](SECURITY.md).

## License

MIT, see [LICENSE](LICENSE). Microsoft and Exchange are trademarks of Microsoft Corporation. This
project is not affiliated with Microsoft.
