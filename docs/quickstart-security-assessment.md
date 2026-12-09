# Quick start: assessing an ActiveSync endpoint

This guide covers a basic assessment without the Microsoft specifications. Every step tells you
whether it changes anything on the server.

## 1. Install

```bash
sudo apt install -y pipx && pipx install easprobe && pipx ensurepath
```

To install from a checkout of the repository, use `pipx install .` instead. Details are in
[installation.md](installation.md).

## 2. What you need before connecting

| Item | Example | Notes |
|---|---|---|
| Written authorisation | - | Scope must include the host and the test account |
| ActiveSync URL | `https://mail.lab.example/Microsoft-Server-ActiveSync` | Path is normally `/Microsoft-Server-ActiveSync` |
| Test account | `testuser@lab.example` or `LAB\testuser` | Use a dedicated account, not a real user |
| Password file | `~/.eas-pw` (mode 0600) | Or type it at the prompt |
| Test DeviceId | `LABTEST0001` | 1–32 letters/digits. Pick a new value you manage; never copy a real device's ID |
| Auth method | `basic` or `ntlm` | `connect` shows what the server offers |
| Client certificate (if required) | `device.p12` | PEM, CRT+KEY or PKCS#12 |
| Private CA (if used) | `lab-ca.pem` | Passed with `--ca-bundle` |

Shorten the commands with a profile. Profiles cannot contain secrets.

```bash
cp examples/profile.toml lab.toml && ${EDITOR:-vi} lab.toml
```

The examples below use `--config lab.toml`. In that file, set:

- `url`;
- `username`;
- `password_file` (a path; the password stays in the file);
- `device_id`;
- `auth`.

## 3. Check TLS and the endpoint (no credentials)

```bash
easprobe connect --config lab.toml
```

Look at:

- the TLS version;
- whether the server certificate is verified, and its SANs and expiry;
- `Client cert requested`;
- the authentication schemes offered (`WWW-Authenticate`).

`connect` changes nothing on the server.

## 4. Client certificates

If `connect` reports `Client cert requested: yes`, or a later command fails with a client
certificate error:

```bash
easprobe cert-info --client-cert device.p12
```

```bash
easprobe connect --config lab.toml --client-cert device.p12
```

The password for an encrypted key or PKCS#12 file is prompted for. You can also pass it with
`--cert-password-file`. The certificate works with any `--auth` method; use `--auth none` for
certificate-only logon. See [client-certificates.md](client-certificates.md).

## 5. Confirm it is ActiveSync and list commands

```bash
easprobe options --config lab.toml
```

A correct endpoint returns `MS-ASProtocolVersions` (for example `14.0, 14.1, 16.0, 16.1`) and
`MS-ASProtocolCommands`. A 200 response without these headers means the URL probably does not reach
ActiveSync.

An OPTIONS response alone does not prove access to the mailbox.

## 6. Authentication and mailbox access

```bash
easprobe auth --mailbox-check --config lab.toml
```

| Result | Meaning |
|---|---|
| Authenticated OPTIONS 200, FolderSync Status 1 | Login and mailbox access work |
| OPTIONS 200, FolderSync Status 142 / exit code 10 | Login works; a device policy must be applied first (step 7) |
| HTTP 401, exit code 4 | Credentials or auth method rejected; read the "Possible causes" list |
| HTTP 403 | User not allowed to use ActiveSync, device blocked, or client certificate problem |
| HTTP 200 with HTML, exit code 5 | A gateway or login page answered instead of Exchange |

`--mailbox-check` creates a device partnership for the DeviceId on the server.

## 7. Device policy (Provision)

```bash
easprobe provision --config lab.toml
```

The policy table lists every setting, its value and what it means. Each setting is marked as one
of:

- `satisfied`;
- `unmet`, which EASProbe cannot honestly claim (for example a device password or storage
  encryption);
- `not-applicable`;
- `informational`.

Without `--acknowledge` only the policy is retrieved.

```bash
easprobe provision --acknowledge --config lab.toml
```

The acknowledgement says `1` (applied) only when nothing is unmet, otherwise `3` (not applied). The
server's answer is recorded as it was observed; a PolicyKey alone does not show that mailbox
commands will be accepted, so check that with `folders` (step 8).

| Observed response | What it shows | What to confirm |
|---|---|---|
| Final PolicyKey after Status 1 | Provisioning completed | Run `folders` |
| Final PolicyKey after Status 3 | The server admits a client that reported it did not apply the policy. Exchange's `AllowNonProvisionableDevices` defaults to `$true`, so this can be the intended configuration | Run `folders`; ask the administrator which policy applies and whether this is intended |
| Status 139/141/145, or later 142/144 | The server refuses clients that cannot apply the policy. This is not an authentication failure | Policy settings listed as unmet |
| Remote wipe directive | - | Stop. EASProbe never acknowledges wipes. Contact the administrator |

## 8. Synchronise the test mailbox (read only)

```bash
easprobe folders --config lab.toml
```

```bash
easprobe sync --folder Inbox --config lab.toml
```

```bash
easprobe fetch --folder Inbox --server-id 1:1 --show-body --config lab.toml
```

Subjects and senders are shown (use `--mask` to replace them with tokens); message bodies are shown
only with `fetch --show-body` or `sync --show-body`. `sync` only downloads changes; it never
sends Add, Change or Delete. SyncKeys are stored per endpoint, user and DeviceId. If the server
reports an invalid key (Sync Status 3, FolderSync Status 9), the stored key is reset; run the
command again, or use `--reset`.

A test message, which is a state change:

```bash
easprobe send-mail --to testuser2@lab.example --subject "EAS test" --config lab.toml
```

The command asks for confirmation; `--confirm` skips the question.

## 9. Analyse WBXML

```bash
easprobe decode response.wbxml --annotate --status
```

```bash
easprobe inspect saved-items.xml
```

`decode --status` explains every EAS Status. `--annotate` prints each WBXML token with its offset.
Convert edited XML back with `easprobe encode file.xml -o file.wbxml`.

## 10. With Burp Suite

Run `connect` directly first. Then add the following to the other commands:

```bash
--proxy http://127.0.0.1:8080 --ca-bundle burp-ca.pem
```

Through Burp:

- configure client certificates in Burp;
- use `--no-ntlm-cbt` with NTLM.

See [burp.md](burp.md).

## 11. Keep evidence

```bash
easprobe folders --config lab.toml --evidence-dir ./evidence
```

Each run creates `evidence/run-<timestamp>/` containing:

- `run.json`;
- one JSON file per exchange (request, response, masked headers, TLS, EAS Status, diagnosis);
- the XML bodies;
- re-encoded masked WBXML.

The default level is `redacted`. What it keeps and what it replaces is listed in
[limitations.md](limitations.md#evidence-and-masking). `--evidence-level full` stores raw data,
including credentials.

## 12. Telling policy refusals from login failures

| Observation | Category |
|---|---|
| HTTP 401 (exit 4) | Authentication |
| HTTP 403 with IIS 403.7/403.16 in the body | Client certificate |
| HTTP 403 otherwise | Authorisation / ActiveSync disabled / device rule |
| HTTP 200, EAS Status 139–145, or HTTP 449 (exit 10) | Device policy / provisioning |
| HTTP 200, EAS Status 126–131, 177 | Mailbox or device access denied by Exchange |
| HTTP 200, Sync Status 3 / FolderSync Status 9 | Sync state mismatch; reset and run again |
| HTTP 200 with HTML or an empty body (exit 5) | Gateway or reverse proxy response |

The `Diagnosis` block for each failure lists what was observed, separately from possible causes,
which are not verified.

## 13. Limits of this tool

- No device-level enforcement, so password, encryption and device-restriction policies are reported
  as unmet.
- Not implemented:
  - Kerberos/Negotiate;
  - OAuth token acquisition;
  - EAS 2.5/12.x request formats;
  - Ping, Search, attachments and folder changes.
- Autodiscover only queries the URL you give; it never follows redirects or derives other hosts.
- Not yet verified against a real Exchange server. Record results from your lab using
  [live-exchange-validation.md](live-exchange-validation.md).

## Cleaning up

Remove the test device partnership on the server (step 13 of
[live-exchange-validation.md](live-exchange-validation.md)). Delete local state with:

```bash
easprobe state reset --config lab.toml
```
