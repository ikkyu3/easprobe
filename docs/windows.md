# Windows

EASProbe is made to run natively on Windows 10 and 11 with Python 3.11 or later; WSL, Kali Linux or
a virtual machine are not needed. The automated tests run on Windows Server 2025 in GitHub Actions;
Windows 10 and 11 desktop editions have not been verified yet (see
[windows-verification.md](windows-verification.md) for a manual check). All commands work from PowerShell and `cmd.exe`. In addition to the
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
  with a store certificate there (see [NTLM with a store certificate](#ntlm-with-a-store-certificate)).
  `easprobe doctor` shows whether your curl has it (`ntlm: True`). NTLM through the curl transport
  was tested with curl 8.5.0 (Ubuntu) and 8.7.1 (macOS).
- curl 7.75.0 or later is required. `doctor` reports an older `curl.exe`, as found on Windows
  versions without current updates.

### Certificate files or the store?

| | Certificate file (`--client-cert`) | Windows store (`--cert-thumbprint`) |
|---|---|---|
| Formats | PEM, CRT+KEY, PKCS#12 (`.pfx`/`.p12`) | any certificate in `CurrentUser\MY` with a private key |
| Non-exportable keys, TPM, smart cards | no (the key must be in the file) | yes, the key stays in Windows |
| Operating systems | all | Windows |
| Transport | requests (Python, OpenSSL) | curl with Schannel |
| Server certificate trust | system store plus `--ca-bundle` | Windows store, or only `--ca-bundle` if given |
| Revocation of the server certificate | not checked | checked by Schannel (see below) |
| `connect` TLS details (version, cipher, server certificate) | yes | yes, from a Python probe without the client certificate; the HTTP request with the certificate then goes through curl (see [Troubleshooting](#troubleshooting)) |
| Burp intercepting the connection | certificate configured in Burp | not possible with a non-exportable key (see below) |

### Server certificate verification and revocation

Verification is always on unless `--insecure` is given. Schannel checks the server certificate
against the Windows trust store and checks revocation through the CRL or OCSP locations in the
certificates. With `--ca-bundle`, curl trusts only the CAs in that file (it replaces the Windows store
instead of adding to it).

If revocation cannot be checked (a private CA whose CRL is not reachable from the test machine),
the connection fails with `Revocation of the server certificate could not be checked`. Make the CRL
reachable if you can. `--revocation-best-effort` accepts certificates whose revocation status cannot
be determined; revoked certificates are still refused. There is no option that turns off only the
revocation check. `--insecure` turns off all checks of the server certificate, revocation included,
and cannot be combined with `--revocation-best-effort`.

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
`folders` the ActiveSync layer.

With `--cert-thumbprint`, `connect` makes two connections and reports them in separate sections:

1. "TLS probe (Python, WITHOUT the client certificate)": TLS version, cipher, server certificate and
   whether the server asks for a client certificate. Python cannot use a key held by Windows, so this
   connection has no client certificate. Its "Certificate verified" is OpenSSL's result, without a
   revocation check.
2. "HTTP (unauthenticated OPTIONS; curl, certificate from the Windows store)": the request with the
   certificate. Schannel verifies the server certificate again, with revocation.

If the probe's handshake fails (a server that requires a certificate may end a TLS 1.2 handshake
without one), the failure is shown and the request with the certificate is still made: only that
request shows whether the certificate is accepted. If both fail, `connect` says so and the error
names the request with the certificate. If the TCP connection itself fails, the second request is
not made, since a certificate cannot change that.

A connection reset can come from the server or from any device on the path (firewall, IPS, load
balancer, proxy), and a TLS alert does not say why a certificate was refused. EASProbe reports what
it observed and lists such explanations as possible causes, not as findings.

Every error names the layer in brackets:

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
| `The server ended the TLS handshake with an alert` | The server, or a device in front of it, ended the handshake. Possible reasons include a client certificate it does not accept (untrusted issuer, revoked, missing clientAuth EKU), a missing certificate, or no common TLS parameters; the alert does not say which. `connect` shows whether a certificate was requested. |
| `The server requested a client certificate and none was sent` | Give one with `--cert-thumbprint`. |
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

## NTLM with a store certificate

The combination is not available with the `curl.exe` that ships with current Windows releases, and
EASProbe refuses it before reading the password or connecting:
`curl ... was built without NTLM support` (exit code 2). Basic, bearer and certificate-only
authentication are not affected.

Why EASProbe cannot fill the gap itself: NTLM authenticates a connection. The negotiate, challenge
and authenticate messages must travel over one TCP/TLS connection, and the third message depends on
the server's challenge. The curl transport starts one curl process per request, and a curl process
cannot be given a header computed from a response it is still processing; so only a curl with NTLM
can carry out the exchange.

If a lab requires NTLM together with a certificate whose key stays in Windows, these are the
options:

| Option | Effort | Open issues |
|---|---|---|
| A curl build with both Schannel and NTLM, selected with `--curl PATH` | none in EASProbe; `doctor --curl PATH` shows `schannel: True` and `ntlm: True` | where the binary comes from and who updates it; tested here only with non-Schannel curl builds (Ubuntu, macOS) |
| An exportable copy of the certificate as a PFX file with the requests transport | none; NTLM with a certificate file is tested against the mock | only if the key may be exported; does not apply to non-exportable, TPM or smart card keys |
| A WinHTTP transport (`ctypes`): the store certificate set with `WINHTTP_OPTION_CLIENT_CERT_CONTEXT`, NTLM messages computed with pyspnego (SSPI on Windows) and sent as headers on one WinHTTP connection | large: session, request and error handling, proxy, timeouts, redirects off, raw headers | channel binding needs the server certificate (`WINHTTP_OPTION_SERVER_CERT_CONTEXT`); `--ca-bundle` needs custom chain validation, since WinHTTP trusts only the Windows store; WinHTTP's automatic 401 handling must stay off so that every request counts against `--max-requests`; testing on Windows CI with an NTLM mock |
| .NET `HttpClient` through PowerShell | medium | password passed on standard input; differences between Windows PowerShell 5.1 (.NET Framework) and PowerShell 7; raw headers and bodies harder to capture byte for byte; start-up time per request |

Of these, the WinHTTP transport is the one that would keep EASProbe's guarantees (nothing on a
command line, every round trip counted and recorded). It is not implemented; it would be a separate
`--transport winhttp` for Windows.

## Design notes

Other ways to use a Windows-held key were considered:

| Approach | Why it was not chosen |
|---|---|
| WinHTTP or WinINet through ctypes | Much more native code to maintain (request, TLS, proxy and authentication handling). Its one advantage, NTLM without a curl that supports it, is discussed in [NTLM with a store certificate](#ntlm-with-a-store-certificate) |
| .NET `HttpClient` through PowerShell | Slow to start, depends on the PowerShell and .NET versions, harder to keep options off the command line |
| An OpenSSL provider for CNG keys | Not part of Python's OpenSSL builds; would need a native component |
| `pywin32`/`sspilib` with a custom TLS layer | Implementing TLS on top of SSPI is a large, security-sensitive task |

`curl.exe` is part of Windows 10 (1803 and later) and Windows 11, supports Schannel client
certificates by thumbprint, proxies and the authentication headers EASProbe builds itself, and needs
no extra Python dependency.

## Verification status

See [limitations.md](limitations.md#windows) for what has been tested on Windows and how.
