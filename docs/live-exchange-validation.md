# Validating EASProbe against Exchange Server 2019

This procedure checks EASProbe against an Exchange Server 2019 test environment that you
control or are authorised to test. Nothing in this repository has been run against a real Exchange
server yet, so record the result of each step (see [Recording results](#recording-results)).

The output examples are shortened output from the local test server (`tests/mock_eas.py`), with
host and certificate names replaced. The OPTIONS example in step 5 shows illustrative values; it
was not captured from Exchange. Real servers return different headers, versions and policy
contents, so compare against the **expected result**, not the exact text.

## Prerequisites

| Item | Notes |
|---|---|
| Written authorisation | Covering the host(s), the test account and the planned state changes (device partnership, one test message) |
| Exchange 2019 with ActiveSync enabled | `Get-ActiveSyncVirtualDirectory`; the test user has `ActiveSyncEnabled = $true` (`Get-CASMailbox`) |
| Two test mailboxes | `testuser1` (used by the tool) and `testuser2` (recipient). No real users |
| Test DeviceId | For example `LABTEST0001`. Record it, because the partnership is removed at the end |
| Administrator contact | To read the ActiveSync logs and remove the partnership if needed |

Common settings for all steps (`lab.toml`, see [../examples/profile.toml](../examples/profile.toml)):

```toml
url = "https://mail.lab.example/Microsoft-Server-ActiveSync"
username = "testuser1@lab.example"
password_file = "~/.eas-pw"
device_id = "LABTEST0001"
auth = "basic"
```

Add `--evidence-dir ./evidence` to every command to keep a record (step 13).

---

## 1. Installation

**Command**

```bash
pipx install easprobe && easprobe --version
```

**Input:** Python 3.11+ (or run `pipx install .` in a checkout of the repository).
**Expected result:** `easprobe 0.1.0`.
**If it fails:** see [installation.md](installation.md). On Kali, install pipx with apt first.
**Limits:** none.
**Server state change:** none.

## 2. HTTPS connection

**Command**

```bash
easprobe connect --config lab.toml
```

**Input:** URL only. No credentials are sent.

**Example output**

```text
== HTTP (unauthenticated OPTIONS)
  HTTP request:                OPTIONS https://mail.lab.example/Microsoft-Server-ActiveSync
  HTTP status:                 401 Unauthorized  (Unauthorized - authentication required or refused.)
  Offered auth schemes:        Basic
```

**Expected result:** HTTP 401 with the authentication schemes enabled on the virtual directory
(`Basic`, `NTLM`, `Negotiate`). A 200 here means anonymous access is allowed, which should be
investigated.

**If it fails:** exit code 3. The message distinguishes:

- DNS failure;
- refused connection;
- timeout;
- reset.

"Possible causes" lists firewall, routing or wrong-port explanations; confirm them with `nc -vz host
443` or with the network team.

**Limits:** behind a load balancer the answer may come from the load balancer. The output lists
which Exchange headers (`request-id`, `X-FEServer`, `MS-Server-ActiveSync`) were present.
**Server state change:** none.

## 3. TLS and the server certificate

Use the output of step 2.

**Example output**

```text
== TLS
  TLS version:                 TLSv1.3
  Cipher:                      TLS_AES_256_GCM_SHA384
  Certificate verified:        True
  Server cert subject:         CN=mail.lab.example
  Server cert issuer:          CN=Lab Issuing CA
  Server cert validity:        2026-01-01T00:00:00+00:00 .. 2027-01-01T00:00:00+00:00
  Server cert SANs:            mail.lab.example, autodiscover.lab.example
```

**Expected result:** `Certificate verified: True`, a TLS version allowed by your policy, and the
host name in the SANs.

**If it fails:** `Certificate verified: False` with the OpenSSL reason. For a private CA, add
`--ca-bundle lab-ca.pem`. `--insecure` is only for collecting details. Use `--tls-min-version 1.2`
or `1.3` to check whether older versions are refused.

**Limits:** through a decrypting proxy the details describe the proxy, so run this step directly.
**Server state change:** none.

## 4. Client certificate

Do this only if client-certificate authentication is configured (IIS SSL settings "Accept" or
"Require", or a TLS-terminating device).

**Command**

```bash
easprobe cert-info --client-cert device.p12
```

```bash
easprobe connect --config lab.toml --client-cert device.p12
```

**Input:** certificate file and its password (prompted, or `--cert-password-file`).
**Expected result:** `cert-info` shows the subject, issuer, validity and `client_auth_eku: True`;
`connect` shows `Client cert requested: yes (handshake)` or `yes (after-http-request)`.

**If it fails:**

- `The server requires a TLS client certificate` / `rejected the TLS client certificate` (exit 3);
- HTTP 403 with `IIS status 403.7` (required) or `403.16` (untrusted) in the diagnosis.

Compare the certificate's issuer with the CAs trusted by the server.

**Limits:**

- detecting the request after the HTTP exchange (IIS renegotiation) has not been verified against
  IIS;
- through Burp, the certificate must be configured in Burp.

**Server state change:** none.

## 5. Supported versions (OPTIONS)

**Command**

```bash
easprobe options --config lab.toml
```

**Example output (illustrative)**

```text
  HTTP status:                 200 OK
  MS-Server-ActiveSync:        15.2.1544.4
  Protocol versions:           2.0, 2.1, 2.5, 12.0, 12.1, 14.0, 14.1, 16.0, 16.1
  Commands:                    Sync, SendMail, SmartForward, SmartReply, GetAttachment, ...
  Version selected by tool:    16.1
```

**Expected result:** HTTP 200 with `MS-ASProtocolVersions` that includes 16.1 on Exchange 2019.
`MS-Server-ActiveSync` (the server build) is optional and may be absent.

**If it fails:**

- HTTP 401: see step 6;
- HTTP 200 without `MS-ASProtocolVersions` (exit code 5, "not an ActiveSync OPTIONS response"): the
  URL does not reach ActiveSync (wrong path or a reverse-proxy rule), or a proxy such as Burp
  answered itself because its own connection to the server failed (check the proxy's event log);
- `No common protocol version`: the server offers none of 14.0–16.1.

**Limits:** an OPTIONS 200 does not prove mailbox access.
**Server state change:** none.

## 6. Authentication with the test account

**Command**

```bash
easprobe auth --mailbox-check --config lab.toml
```

**Example output (success, policy not yet applied)**

```text
== 2. Authenticated OPTIONS (auth: basic)
  Result:                      Authenticated OPTIONS returned an ActiveSync response (HTTP 200): the credentials were accepted.
== 3. Mailbox check (FolderSync SyncKey 0)
  Outcome:                     EAS COMMAND FAILED (HTTP OK)
    [ERR] /FolderSync/Status = 142  DeviceNotProvisioned
  Diagnosis: HTTP 200, EAS Status 142 at /FolderSync/Status - device policy / provisioning
```

**Expected result:** HTTP 200 on the authenticated OPTIONS. The FolderSync answers with Status 1, or
with 142 when a mobile device policy applies.

**If it fails:**

- HTTP 401 (exit 4): wrong password or name format (try `DOMAIN\user` or the UPN), or the method is
  not enabled. Repeat with `--auth ntlm`.
- With NTLM, also try `--no-ntlm-cbt` to test Extended Protection.
- HTTP 403: ActiveSync is disabled for the user, or a device access rule applies. Check
  `Get-CASMailbox` and `Get-ActiveSyncOrganizationSettings`.
- EAS Status 126–131 or 177: Exchange refused the user or device; see the diagnosis.

**Limits:** Kerberos/Negotiate-only configurations are not supported.
**Server state change:** `--mailbox-check` creates the device partnership for `LABTEST0001` (shown by
`Get-MobileDevice -Mailbox testuser1`). Without it, nothing changes.

## 7. Policy retrieval (Provision)

**Command**

```bash
easprobe provision --config lab.toml
```

```bash
easprobe provision --acknowledge --config lab.toml
```

**Example output**

```text
== Policy settings (4)
  Setting                  Value  Assessment  Meaning
  DevicePasswordEnabled    1      unmet       Device password required (0 no, 1 yes)
  MinDevicePasswordLength  6      unmet       Minimum password length (empty or 1: none)
  RequireDeviceEncryption  1      unmet       Device encryption required (0 no, 1 yes)
  AllowCamera              1      satisfied   Camera allowed (0 no, 1 yes)
  Requirements EASProbe does not meet:
    - DevicePasswordEnabled=1: EASProbe cannot require a device or application password ([MS-ASPROV] 2.2.2.25)
  Acknowledgement status:      3 (the client did not apply the policy)
```

**Expected result:** the settings match the mobile device mailbox policy assigned to the user
(`Get-MobileDeviceMailboxPolicy`). Compare every value. The acknowledgement result depends on the
policy:

| Policy / server setting | Expected |
|---|---|
| No requirements this tool cannot meet | Status 1, final PolicyKey stored |
| Unmet requirements, `AllowNonProvisionableDevices = $true` (the Exchange default) | Final PolicyKey issued after Status 3. EASProbe prints what was observed, possible configurations and checks for the administrator; it does not judge the configuration |
| Unmet requirements, `AllowNonProvisionableDevices = $false` | Status 139/141, or later 142 (exit 10) |

Record `AllowNonProvisionableDevices` from `Get-MobileDeviceMailboxPolicy` next to the result, then
run step 8 to see whether mailbox commands are accepted.

**If it fails:**

- Status 165: the server requires DeviceInformation (it is sent for 14.1+; check
  `--protocol-version`);
- Policy Status 5: wrong policy key, so run without `--acknowledge` first;
- a remote wipe directive: stop and contact the administrator.

**Limits:** the tool cannot enforce device settings, so its assessment is conservative.
**Server state change:** registers or updates the device and its policy state. `--acknowledge`
completes provisioning if the server accepts it.

## 8. FolderSync

**Command**

```bash
easprobe folders --config lab.toml
```

**Example output**

```text
  Outcome:                     SUCCESS
    [ok ] /FolderSync/Status = 1  Success.
  Changes:                     3 added, 0 updated, 0 deleted
  ServerId  ParentId  DisplayName  Type
  1         0         Inbox        2 Inbox
```

**Expected result:** Status 1 and the folder list of the test mailbox. Run it again: it now uses the
stored SyncKey and reports no changes.

**If it fails:**

- Status 142/144 (exit 10): provisioning is needed (step 7);
- Status 9: invalid sync key, which is reset automatically, so run again.

**Limits:** none.
**Server state change:** the server keeps the folder sync state for the device.

## 9. Sync

**Command**

```bash
easprobe sync --folder Inbox --window-size 5 --config lab.toml
```

**Expected result:**

- a "Sync prime" with SyncKey 0 returns a new key;
- GetChanges lists up to five items with subjects and senders (tokens with `--mask`);
- `MoreAvailable` appears if there are more items (`--pages` follows them, up to 20).

**If it fails:**

- Status 3: SyncKey mismatch; the key is reset, so run again;
- Status 12: folder hierarchy changed, so run `folders`.

An empty response means "no changes", which is valid per [MS-ASCMD].
**Limits:** read only; no Add/Change/Delete is ever sent.
**Server state change:** sync state for the collection.

## 10. Sending and receiving a test message

**Command**

```bash
easprobe send-mail --to testuser2@lab.example --subject "EASProbe validation" --config lab.toml
```

To check delivery, use the second mailbox with a different DeviceId:

```bash
easprobe sync --folder Inbox --config lab.toml -u testuser2@lab.example --password-file ~/.eas-pw2 --device-id LABTEST0002
```

**Expected result:** `Accepted by the server (empty response)`. The message appears in testuser2's
Inbox and, unless `--no-save-in-sent` is used, in testuser1's Sent Items.

**If it fails:**

- a SendMail Status such as 113 (quota), 115 (send quota) or 120 (submission failed);
- HTTP 500: check the transport logs.

**Limits:** one message, at most 5 recipients, plain text only. Delivery is not verified by the tool.
**Server state change:** **yes**, a message is sent. Confirmation is required (`--confirm` for
scripts).

## 11. With Burp Suite

**Command**

```bash
easprobe folders --config lab.toml --proxy http://127.0.0.1:8080 --ca-bundle burp-ca.pem
```

**Expected result:** the same result as step 8, and the decrypted WBXML request and response in
Burp's HTTP history.

**If it fails:**

- `Server certificate verification failed (untrusted issuer)`: the Burp CA is not in `--ca-bundle`;
- NTLM 401 only through Burp: use `--no-ntlm-cbt`, and record whether Extended Protection is
  enforced;
- client-certificate errors: configure the certificate in Burp.

**Limits:** Burp has been tested against the mock server only; NTLM and channel binding through Burp have not been tested. See [burp.md](burp.md).
**Server state change:** same as the command used.

## 12. XML/WBXML conversion

**Command**

```bash
easprobe inspect saved-items.xml --extract work --unmask
```

```bash
easprobe encode work/001-FolderSync-request.xml -o check.wbxml --protocol-version 16.1
```

```bash
cmp check.wbxml work/001-FolderSync-request.wbxml && echo identical
```

**Expected result:** every captured body decodes without errors, and re-encoding an unmodified XML
file produces identical bytes. Note any `warning:` lines and decoding errors together with the item
number.

**If it fails:**

- `Unknown tag token`: a token missing from the code-page tables; re-run with `decode --lenient`
  and report it, with the bytes masked;
- `Truncated WBXML`: the capture is incomplete.

**Limits:** multipart responses (`MS-ASAcceptMultiPart`) are not decoded.
**Server state change:** none (offline).

## 13. Evidence and clean-up

**Command**

```bash
ls -l evidence/run-*/
```

```bash
easprobe state reset --config lab.toml
```

**Expected result:** one JSON file per exchange plus masked XML and WBXML. Directories are mode
0700 and files 0600. Search the evidence for the test password and for message content to confirm
the masking; neither should appear at the default level.

Remove the device partnership in the Exchange Management Shell:

```powershell
Get-MobileDevice -Mailbox testuser1 | Where-Object DeviceId -eq 'LABTEST0001' | Remove-MobileDevice -Confirm:$false
```

**Limits:** `--evidence-level full` keeps raw credentials; store and delete it according to the
engagement rules.
**Server state change:** the commands above remove the partnership (administrator action).

---

## Recording results

For each step, record:

- the date;
- the Exchange build (`MS-Server-ActiveSync`);
- the protocol version used;
- the command;
- the exit code;
- the result (as expected / different, with details);
- the evidence directory.

Results that differ from this document, or from the mock server, are the most useful input for
improving the tool. Report them in an issue, without host names, user names or captures from real
organisations.

The opt-in automated check `pytest -m live tests/integration/test_live_exchange.py` (see
[testing.md](testing.md)) covers steps 2, 5 and 7–9 in read-only form.
