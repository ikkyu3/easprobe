# Windows

EASProbe runs natively on Windows 10 and 11 with Python 3.11 or later; WSL, Kali Linux or a
virtual machine are not needed. All commands work from PowerShell and `cmd.exe`. In addition to the
certificate files used on every platform (PEM, PKCS#12), Windows can use a client certificate from
the Windows certificate store, including one whose private key cannot be exported.

## Installation

Install Python from [python.org](https://www.python.org/downloads/windows/) or with winget, then
install EASProbe with pipx:

```powershell
winget install Python.Python.3.13
```

```powershell
py -m pip install --user pipx
```

```powershell
py -m pipx ensurepath
```

Open a new PowerShell window, then:

```powershell
pipx install easprobe
```

```powershell
easprobe --version
```

With pip in a virtual environment instead:

```powershell
py -m venv $HOME\easprobe-venv
```

```powershell
& $HOME\easprobe-venv\Scripts\Activate.ps1
```

```powershell
pip install easprobe
```

`easprobe doctor` checks the setup: Python and package versions, the curl that the certificate store
needs, and access to the store.

```powershell
easprobe doctor
```

## Passwords in PowerShell

Leave out `--password-file` to be prompted (the input is not echoed). To use a password file,
create it so that only your account can read it. EASProbe reads UTF-8 (with or without BOM) and
UTF-16 files, which covers `Set-Content` and `Out-File` in Windows PowerShell 5.1 and PowerShell 7.

```powershell
$pw = Read-Host -AsSecureString "Test account password"
```

```powershell
[Net.NetworkCredential]::new("", $pw).Password | Set-Content -NoNewline -Encoding utf8 $HOME\.eas-pw
```

```powershell
icacls $HOME\.eas-pw /inheritance:r /grant:r "$($env:USERNAME):(R,W)"
```

`--password-stdin` reads one line of UTF-8. Windows PowerShell 5.1 sends piped text to programs as
ASCII by default, which replaces non-ASCII characters; use the prompt or a password file there.

## Client certificates from the Windows certificate store

List the certificates in `CurrentUser\MY` ("Personal" in `certmgr.msc`):

```powershell
easprobe cert-list
```

The table shows each certificate's SHA-1 thumbprint, subject, expiry date, whether a private key is
present, whether Windows allows exporting that key, and whether the Extended Key Usage permits client
authentication. Details of one certificate:

```powershell
easprobe cert-info --cert-thumbprint 0123456789ABCDEF0123456789ABCDEF01234567
```

Use it for a connection with `--cert-thumbprint`:

```powershell
easprobe connect --url https://mail.example.test/Microsoft-Server-ActiveSync --cert-thumbprint 0123456789ABCDEF0123456789ABCDEF01234567
```

```powershell
easprobe options --url https://mail.example.test/Microsoft-Server-ActiveSync -u testuser@example.test --cert-thumbprint 0123456789ABCDEF0123456789ABCDEF01234567
```

The thumbprint may be pasted with spaces, colons or lower-case letters, as the certificate dialog or
`Get-ChildItem Cert:\CurrentUser\My` show it; the invisible character that the dialog adds at the
start is ignored.

### How it works

Python's TLS implementation (OpenSSL) can only use a private key it can read. A key held by Windows
(software key marked non-exportable, TPM, smart card) cannot be read, and exporting it is exactly
what a non-exportable key forbids. EASProbe therefore sends these requests with the `curl.exe` that
ships with Windows (`%SystemRoot%\System32\curl.exe`), which uses Schannel: curl names the
certificate as `CurrentUser\MY\<thumbprint>`, and Windows signs the TLS handshake with the stored
key. The key is never exported, and EASProbe never sees it.

- `--transport auto` (the default) uses curl when `--cert-thumbprint` is given and the `requests`
  library otherwise. `--transport curl` uses curl without a store certificate; `--transport requests`
  forces the Python implementation.
- Only `System32\curl.exe` is used by default, never a `curl.exe` found through `PATH` or the
  current directory. `--curl PATH` selects another curl; with `--cert-thumbprint` it must be a
  Schannel build (Git for Windows ships an OpenSSL build, which cannot use the store).
- All commands, safety limits, JSON output, masking, evidence and error diagnosis work the same with
  both transports, and so do the authentication methods Basic, bearer token and none (certificate
  only).
- NTLM needs a curl built with NTLM, and recent curl releases are often built without it: neither
  the `curl.exe` of the Windows image used in CI (curl 8.21.0, Windows Server 2025) nor the curl of
  Kali Linux rolling at the time of testing (8.24.0-rc2) has it. NTLM therefore cannot be combined
  with a store certificate there. `easprobe doctor` shows whether your curl has it (`ntlm: True`).
  NTLM through the curl transport was tested with curl 8.5.0 (Ubuntu) and 8.7.1 (macOS).

### Certificate files or the store?

| | Certificate file (`--client-cert`) | Windows store (`--cert-thumbprint`) |
|---|---|---|
| Formats | PEM, CRT+KEY, PKCS#12 (`.pfx`/`.p12`) | any certificate in `CurrentUser\MY` with a private key |
| Non-exportable keys, TPM, smart cards | no (the key must be in the file) | yes, the key stays in Windows |
| Operating systems | all | Windows |
| Transport | requests (Python, OpenSSL) | curl with Schannel |
| Server certificate trust | system store plus `--ca-bundle` | Windows store, or only `--ca-bundle` if given |
| Revocation of the server certificate | not checked | checked by Schannel (see below) |
| `connect` TLS details (version, cipher, server certificate) | yes | yes, from a Python probe without the client certificate; the HTTP request then goes through curl |
| Burp intercepting the connection | certificate configured in Burp | not possible with a non-exportable key (see below) |

### Server certificate verification and revocation

Verification is always on unless `--insecure` is given. Schannel checks the server certificate
against the Windows trust store and checks revocation through the CRL or OCSP locations in the
certificates. With `--ca-bundle`, curl trusts only the CAs in that file (it replaces the Windows store
instead of adding to it).

If revocation cannot be checked (a private CA whose CRL is not reachable from the test machine),
the connection fails with `Revocation of the server certificate could not be checked`. Make the CRL
reachable if you can. `--revocation-best-effort` accepts certificates whose revocation status cannot
be determined; revoked certificates are still refused. Revocation checking cannot be switched off.

### Burp Suite

- To inspect traffic, Burp must terminate TLS and present the client certificate to the server
  itself. Burp needs the private key for that, so a non-exportable key from the store cannot be used
  through an intercepting Burp. Use a certificate file for interception tests, or test the store
  certificate without interception.
- Through a proxy that does not intercept (or a Burp "TLS pass through" rule for the host), the
  store certificate works end to end, but the proxy sees only encrypted data.
- With curl, `--ca-bundle burp-ca.pem` replaces the Windows trust store. Alternatively, import Burp's
  CA into `CurrentUser\Root` for the test and remove it afterwards.

## Troubleshooting

`connect` checks one layer after the other without credentials: TCP connection, TLS handshake and
server certificate, whether the server asks for a client certificate, and the unauthenticated HTTP
response with its authentication schemes. `auth` adds the authenticated request, and `provision` or
`folders` the ActiveSync layer. Every error names the layer in brackets:

| Error category | Exit code | Layer |
|---|---|---|
| `network` | 3 | DNS, TCP connection, timeouts, connection reset |
| `proxy` | 3 | the proxy given with `--proxy` |
| `tls` | 3 | TLS handshake, server certificate, revocation |
| `certificate` | 3 | the client certificate or its key (not found, no key, key not usable) |
| `config` | 2 | options that do not fit together, curl missing or unsuitable |
| `authentication` | 4 | HTTP 401/403 |
| `http` | 5 | other HTTP errors, non-ActiveSync responses |
| `eas-status` | 6 | ActiveSync Status codes |

Common messages with the Schannel transport:

| Message | Meaning |
|---|---|
| `No certificate with thumbprint ... in CurrentUser\MY` | Not in the current user's personal store. Certificates in `LocalMachine\MY` are not used. |
| `The certificate ... has no private key` | The certificate was imported without its key (a `.cer` file), or the key belongs to another account. |
| `Windows could not use the private key` | The key is on a smart card or TPM that is not available, or needs a PIN or consent prompt. |
| `The server ended the TLS handshake with an alert` | Often the server rejected the client certificate (untrusted issuer, revoked, missing clientAuth EKU) or required one. `connect` shows whether a certificate was requested. |
| `Server certificate verification failed (untrusted issuer)` | Trust the issuing CA in Windows or pass it with `--ca-bundle`. |
| `Revocation of the server certificate could not be checked` | See [Server certificate verification and revocation](#server-certificate-verification-and-revocation). |
| `curl at ... uses OpenSSL ..., not Schannel` | `--curl` points to a curl that cannot use the store; omit `--curl`. |
| `curl ... was built without NTLM support` | See the note on NTLM in [How it works](#how-it-works). |

## Differences of the curl transport

- Request and response headers, bodies, timing, redirects (reported, not followed), the request limit
  (NTLM handshakes counted) and the response size limit behave as with the requests transport.
- Responses are requested without compression (`Accept-Encoding` is not sent).
- The TLS version and cipher of a request are not reported per request; `connect` shows them from its
  own probe.
- The read timeout is the time allowed without new response data; before the first response data,
  the connect timeout is added to it.
- NTLM, where curl supports it, is carried out by curl. `--no-ntlm-cbt` is not available; whether
  channel binding is sent depends on curl.
- Each request starts a curl process. Options and credentials are passed on standard input as a curl
  config file, never on the command line; no shell is used, and curl's own configuration file
  (`.curlrc`, `_curlrc`) and proxy environment variables are ignored. The request body is written to
  a temporary directory readable only by your account and deleted after the request.

## Design notes

Other ways to use a Windows-held key were considered:

| Approach | Why it was not chosen |
|---|---|
| WinHTTP or WinINet through ctypes | Much more native code to maintain (request, TLS, proxy and authentication handling); no protocol advantage over curl |
| .NET `HttpClient` through PowerShell | Slow to start, depends on the PowerShell and .NET versions, harder to keep options off the command line |
| An OpenSSL provider for CNG keys | Not part of Python's OpenSSL builds; would need a native component |
| `pywin32`/`sspilib` with a custom TLS layer | Implementing TLS on top of SSPI is a large, security-sensitive task |

`curl.exe` is part of Windows 10 (1803 and later) and Windows 11, supports Schannel client
certificates by thumbprint, proxies and the authentication headers EASProbe builds itself, and needs
no extra Python dependency.

## Verification status

See [limitations.md](limitations.md#windows) for what has been tested on Windows and how.
