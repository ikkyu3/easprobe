# Installation

EASProbe needs Python 3.11 or later and four runtime dependencies, which pip installs
automatically:

| Package | Purpose |
|---|---|
| requests | HTTP client |
| requests-ntlm (with pyspnego) | NTLM authentication |
| cryptography | certificates and PKCS#12 |
| defusedxml | XML parsing with DTD and entity protection |

The optional curl transport, used for client certificates in the Windows certificate store, runs the
`curl` executable of the system (`System32\curl.exe` on Windows); it is not a Python dependency.

## Kali Linux

Tested with the automated tests in the `kalilinux/kali-rolling` container image (Python 3.14), and
by hand on a Kali Linux assessment machine (Python 3.14.7, installed with pipx) against the mock
server.

### pipx (recommended)

Kali marks the system Python as externally managed (PEP 668), so `pip install` outside a virtual
environment is refused. pipx installs the tool into its own environment:

```bash
sudo apt install -y pipx
```

```bash
pipx install easprobe
```

```bash
pipx ensurepath
```

To install from a source checkout instead (for example an unreleased commit):

```bash
git clone https://github.com/ikkyu3/easprobe.git && cd easprobe
```

```bash
pipx install .
```

Open a new shell, then check the installation:

```bash
easprobe --version
```

### Virtual environment

Use this to run the tests or work on the code:

```bash
sudo apt install -y python3-venv
```

```bash
python3 -m venv .venv && . .venv/bin/activate
```

```bash
pip install .
```

For development, use `pip install -e ".[dev]"` instead.

## Windows

EASProbe runs natively on Windows (tested automatically on Windows Server 2025; Windows 10 and 11
desktop editions not verified yet). See [windows.md](windows.md) for installation from PowerShell,
password files, and client certificates from the Windows certificate store, and
[windows-verification.md](windows-verification.md) to install a development build next to a release
and check it by hand. In short:

```powershell
py -m pip install --user pipx
```

```powershell
py -m pipx ensurepath
```

```powershell
pipx install easprobe
```

```powershell
easprobe doctor
```

## Other systems

Use the same commands as on Kali on Debian and Ubuntu. On macOS, `pipx install easprobe` or a virtual
environment should work; the automated tests pass there in GitHub Actions (Python 3.13), but the tool
has not been used by hand on macOS.

## File locations

| What | Default location | Permissions |
|---|---|---|
| Protocol state (PolicyKey, SyncKeys, folder list, DeviceId) | `$XDG_STATE_HOME/easprobe`, or `~/.local/state/easprobe`; `%LOCALAPPDATA%\easprobe\state` on Windows | directory 0700, files 0600 |
| Evidence | only written with `--evidence-dir DIR`, as `DIR/run-<UTC timestamp>/` | directory 0700, files 0600 |
| Files written by `encode -o`, `decode -o`, `request --save-response`, `inspect --extract` | the path you give | files 0600 |

On Windows the permission columns do not apply; protect the state and evidence directories with NTFS
permissions (the defaults are in your profile).

`--state-dir` overrides the state location, and `--no-state` disables saving. State files never
contain passwords or cookies. `easprobe state list` shows what is stored, and
`easprobe state reset --url URL -u USER` deletes the state for one target.

Password and certificate-password files should be mode 0600. EASProbe warns when such a file
is readable by group or others.

## Client certificates on Kali

Certificates exported from Windows (`.pfx`) or other tools (`.p12`) can be used directly. These
encryption formats are supported:

- modern AES;
- legacy 3DES;
- legacy RC2.

Check that a file loads before you connect:

```bash
easprobe cert-info --client-cert ~/certs/device.p12
```

Keep certificate files out of shared directories (`chmod 600`). See
[client-certificates.md](client-certificates.md).

## Uninstalling

```bash
pipx uninstall easprobe
```

The state directory (`~/.local/state/easprobe`, on Windows `%LOCALAPPDATA%\easprobe\state`) and any evidence directories are not removed
automatically. Delete them yourself once the engagement's data retention rules allow it. Also remove
the test device partnership on the Exchange server (see
[live-exchange-validation.md](live-exchange-validation.md), step 13).
