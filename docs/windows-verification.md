# Checking a development build on Windows

This procedure installs a build of EASProbe that is not on PyPI (a branch or commit from GitHub)
on a Windows 10 or 11 machine and checks it by hand. It does not change an EASProbe installed with
pipx or pip, and everything it adds can be removed at the end.

All network tests here use the mock server from the repository on `127.0.0.1`. **Do not point the
build at a real or customer server** until the conditions for that test (target, account, time
window, permission) have been agreed. The mock server is not Exchange: a successful run against it
shows that EASProbe and the mock agree, not that Exchange behaves the same way.

## Requirements

- Windows 10 or 11, PowerShell (Windows PowerShell 5.1 or PowerShell 7); no administrator rights.
- Python 3.11 or later with the `py` launcher (`winget install Python.Python.3.13`).
- Access to github.com.

## 1. Install into a separate directory

Set the commit to check (a branch name works too, but a commit pins the exact build) and a working
directory. The commands of the later steps use
these variables, so run them in the same window (set them again in a new window).

```powershell
$ref = "<commit>"
```

```powershell
$work = Join-Path $HOME "easprobe-check"
```

```powershell
New-Item -ItemType Directory -Force $work | Out-Null; Set-Location $work
```

Download the source and unpack it (`curl.exe` is the one that ships with Windows):

```powershell
curl.exe -fL -o src.zip "https://github.com/ikkyu3/easprobe/archive/$ref.zip"
```

```powershell
Expand-Archive src.zip -DestinationPath . -Force; $src = (Get-ChildItem -Directory "easprobe-*").FullName
```

Create a virtual environment in the working directory and install the build into it. The
environment is not activated, so `PATH` and any `easprobe` command already installed stay as they
are:

```powershell
py -3 -m venv .venv
```

```powershell
& .\.venv\Scripts\python.exe -m pip install $src
```

```powershell
$ep = Join-Path $work ".venv\Scripts\easprobe.exe"
```

From here on, `& $ep` runs the build under test and `easprobe` (if installed) the release.

As an alternative, pipx can install the build next to a release under another command name:
`pipx install --suffix=-dev $src` gives `easprobe-dev`; remove it with `pipx uninstall easprobe-dev`.
The mock server in step 6 needs the virtual environment all the same.

## 2. Version

```powershell
& $ep --version
```

Expected: the version of the build (for example `easprobe 0.2.0`). `easprobe --version`, if a
release is installed, still shows the release.

## 3. Environment check

```powershell
& $ep doctor
```

Expected:

- `curl`: path `C:\Windows\System32\curl.exe`, `ssl_backend` starting with `Schannel`,
  `schannel: True`; `ntlm` shows whether this curl supports NTLM;
- `Windows certificate store`: `available: True` and the number of certificates;
- `Result: No problems found.` and exit code 0 (`$LASTEXITCODE`).

`doctor --json` gives the same as JSON. The state directory is shown relative to `~`, so the
report does not contain the account name.

## 4. curl of Windows: Schannel and NTLM

```powershell
& "$env:SystemRoot\System32\curl.exe" -V
```

Record the first line (version and TLS library) and the `Features:` line. `Schannel` in the first
line means the store can be used; `NTLM` in the features means NTLM can be used with the curl
transport. In Windows PowerShell 5.1, type `curl.exe`, not `curl`, which is an alias of
`Invoke-WebRequest` there.

## 5. WBXML

```powershell
& $ep encode "$src\examples\foldersync.xml" -o "$work\fs.wbxml"
```

```powershell
& $ep decode "$work\fs.wbxml" -o "$work\fs.xml"
```

```powershell
& $ep decode "$work\fs.wbxml" --annotate --status
```

```powershell
& $ep encode "$work\fs.xml" -o "$work\fs2.wbxml"
```

```powershell
(Get-FileHash "$work\fs.wbxml").Hash -eq (Get-FileHash "$work\fs2.wbxml").Hash
```

Expected: the last command prints `True` (the round trip through files is byte-identical; no line
ending conversion). `& $ep inspect "$work\fs.wbxml"` analyses the file as well.

## 6. Certificate store and mutual TLS with the mock server

Read-only listing of your own certificates first; `--mask` replaces thumbprints and names with
tokens when you want to share the output:

```powershell
& $ep cert-list
```

```powershell
& $ep cert-list --mask
```

Start the mock server in a **second** PowerShell window. It listens on `127.0.0.1` only, creates a
throw-away test CA and client certificate, and serves the CA's CRL so that Schannel's revocation
check works. Port 8443 offers TLS 1.3, port 8444 TLS 1.2 at most:

```powershell
$work = Join-Path $HOME "easprobe-check"; Set-Location $work; $src = (Get-ChildItem -Directory "easprobe-*").FullName
```

```powershell
& .\.venv\Scripts\python.exe "$src\tests\mock_eas.py" --port 8443 --tls12-port 8444 --pki-dir mock-pki --require-client-cert --store-pfx
```

Back in the first window, import the test client certificate. `Import-PfxCertificate` without
`-Exportable` marks the key non-exportable. `p12pass` is the fixed password of the generated test
file, not a real secret:

```powershell
$cert = Import-PfxCertificate -FilePath "$work\mock-pki\client-store.pfx" -CertStoreLocation Cert:\CurrentUser\My -Password (ConvertTo-SecureString "p12pass" -AsPlainText -Force)
```

```powershell
$thumb = $cert.Thumbprint
```

Check that Windows refuses to export the key (expected output: `export refused`):

```powershell
try { [void](Get-Item "Cert:\CurrentUser\My\$thumb").Export("Pfx", "x"); "exportable" } catch { "export refused" }
```

Write the mock account's password file and a profile. Both hold only values of the mock server:

```powershell
Set-Content -NoNewline -Encoding utf8 "$work\mock-pw.txt" "Passw0rd!"
```

```powershell
@"
url = "https://localhost:8443/Microsoft-Server-ActiveSync"
username = "testuser"
auth = "basic"
password_file = '$work\mock-pw.txt'
ca_bundle = '$work\mock-pki\ca.pem'
state_dir = '$work\state'
device_id = "EASPROBECHECK01"
"@ | Set-Content -Encoding utf8 "$work\mock.toml"
```

```powershell
$cfg = "$work\mock.toml"
```

Then run the checks. Each line lists the expected result.

| Command | Expected |
|---|---|
| `& $ep cert-list` | the row `CN=test-device` with Key `yes`, Exportable `no`, ClientAuth `yes` |
| `& $ep cert-info --cert-thumbprint $thumb` | subject, issuer `CN=EASProbe Test CA`, `private_key: True`, `key_exportable: False`, `store: CurrentUser\MY` |
| `& $ep cert-info --cert-thumbprint $thumb --mask --json` | thumbprint, subject, issuer, serial and SHA-256 as `[REDACTED:cert:...]` |
| `& $ep connect --config $cfg --cert-thumbprint $thumb` | `Transport: curl (C:\Windows\System32\curl.exe, Schannel)`; "TLS probe (Python, WITHOUT the client certificate)" with `Client cert requested: yes`; then "HTTP (unauthenticated OPTIONS; curl, certificate from the Windows store)" with HTTP 401 and `Offered auth schemes: Basic`; exit code 0 |
| `& $ep connect --config $cfg --cert-thumbprint $thumb --url https://localhost:8444/Microsoft-Server-ActiveSync` | the probe shows `Handshake: failed` (TLS 1.2 ends the handshake without a certificate) and says that this does not show whether the store certificate is accepted; the HTTP section still shows HTTP 401 from curl with the certificate; exit code 0 |
| `& $ep options --config $cfg --cert-thumbprint $thumb` | `Protocol versions` and `Commands` listed; exit code 0 |
| `& $ep provision --config $cfg --cert-thumbprint $thumb --acknowledge` | policy received and acknowledged; exit code 0 |
| `& $ep folders --config $cfg --cert-thumbprint $thumb` | folder list with `Inbox`; exit code 0 |
| `& $ep sync --config $cfg --cert-thumbprint $thumb --folder Inbox` | items of the mock mailbox; exit code 0 |
| `& $ep folders --config $cfg --cert-thumbprint $thumb --evidence-dir "$work\evidence"` | evidence written; `Get-ChildItem -Recurse -File "$work\evidence" \| Select-String -Pattern $thumb` finds nothing (the thumbprint is masked) |
| `& $ep options --config $cfg` | without the certificate: `error [tls]` or `error [network]` and exit code 3; the mock requires a client certificate |
| `& $ep options --config $cfg --cert-thumbprint $thumb --auth ntlm --domain LAB` | if `doctor` showed `ntlm: False`: `error [config]: curl ... was built without NTLM support`, exit code 2, no password read and no request sent. With `ntlm: True` the mock answers 401, because it is not set up for NTLM here |

`$LASTEXITCODE` shows the exit code of the last command.

Optionally, run the automated tests on this machine. The certificate store tests import and remove
their own throw-away certificates in `CurrentUser\MY`:

```powershell
& .\.venv\Scripts\python.exe -m pip install pytest
```

```powershell
Set-Location $src; $env:EASPROBE_TEST_CERT_STORE = "1"; & "$work\.venv\Scripts\python.exe" -m pytest -ra; Set-Location $work
```

## 7. Clean up

Stop the mock server with Ctrl+C in its window, then remove the test certificate and the working
directory:

```powershell
Remove-Item "Cert:\CurrentUser\My\$thumb" -DeleteKey
```

```powershell
Set-Location $HOME; Remove-Item -Recurse -Force $work
```

Nothing else was installed: the state of this check was kept in `$work\state`, and the test CA was
only passed with `ca_bundle`, never added to the Windows trust store.

## What to record

| Item | Example |
|---|---|
| Windows edition, version and build (`winver`) | Windows 11 Pro 24H2, build 26100 |
| Python (`py -3 --version`) and PowerShell (`$PSVersionTable.PSVersion`) | 3.13.x, 5.1 |
| Commit checked | `$ref` |
| `curl.exe -V` first line and features | curl 8.x (Windows) ... Schannel; features ... |
| `doctor` result | no problems / problems listed |
| Each step above | as expected / differs (with the output, masked with `--mask` if it is shared) |
