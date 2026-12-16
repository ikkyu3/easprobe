# TLS client certificates

Exchange on-premises can require a TLS client certificate either in IIS (the
`Microsoft-Server-ActiveSync` virtual directory's *SSL Settings*: Ignore / Accept / Require) or in
a device in front of it (load balancer, reverse proxy, WAF). EASProbe can present a client
certificate with any HTTP authentication method, including none (`--auth none`).

## Where the certificate comes from

| Source | Option | Transport | Platforms |
|---|---|---|---|
| A file (formats below) | `--client-cert` [`--client-key`] | requests (Python, OpenSSL) | all |
| The Windows certificate store `CurrentUser\MY`, including non-exportable keys | `--cert-thumbprint` | curl with Schannel | Windows |

The store is described in [windows.md](windows.md#client-certificates-from-the-windows-certificate-store).
Combining a certificate file with the curl transport, or a store certificate with the requests
transport, is refused with an error that says which option to use.

## Supported formats

| Input | Example |
|---|---|
| PEM with certificate(s) and private key in one file | `--client-cert device.pem` |
| Certificate (PEM or DER, `.crt`/`.cer`/`.pem`) and a separate key (PEM/DER, PKCS#8 or traditional, optionally encrypted) | `--client-cert device.crt --client-key device.key` |
| PKCS#12 (`.p12`, `.pfx`) | `--client-cert device.p12` |

Extra certificates in the PEM file or PKCS#12 bundle are sent as the chain. The leaf is the
certificate whose public key matches the private key; a mismatch is an error.

Passwords for encrypted keys and PKCS#12 files are read from `--cert-password-file`, the
`EASPROBE_CERT_PASSWORD` environment variable, or an interactive prompt (never from an
argument).

Inspect a file offline:

```bash
easprobe cert-info --client-cert device.p12
```

This prints subject, issuer, serial, validity, SHA-256 fingerprint, key type, SANs and whether the
EKU allows client authentication. Warnings are shown for expired or not-yet-valid certificates and
for an EKU without `clientAuth`.

## How the key is handed to OpenSSL

Python's `ssl` module can only load a key from a file. EASProbe writes the key to a temporary
directory created with mode 0700. The file has mode 0600 and holds the key **encrypted with a
random one-time passphrase**. It is deleted as soon as OpenSSL has loaded it. The unencrypted key
never touches the disk.

## Detecting whether the server asks for a certificate

`easprobe connect` reports `Client cert requested: yes/no/unknown` and the phase:

- `handshake`: the server sent a TLS `CertificateRequest` in the initial handshake (typical for
  "Require" on a TLS-terminating device, or for TLS 1.3 servers that request it up front).
- `after-http-request`: the request came only after the HTTP request was sent. This happens when
  IIS renegotiates (TLS 1.2, per-virtual-directory client certificate settings) or uses TLS 1.3
  post-handshake authentication. EASProbe sends one unauthenticated `OPTIONS` request over the
  probe connection to trigger this case.

Detection uses CPython's (private) `SSLContext._msg_callback` hook to observe handshake messages.
If that hook is unavailable, the result is `unknown`.

## Caveats

- **TLS 1.2 renegotiation** initiated by the server is handled by OpenSSL as a client. It works
  against the local test server, but has **not been tested against IIS**. If you see errors after
  the HTTP request, compare with `--tls-min-version 1.3` (where the server supports it).
- With "Accept" (optional) client certificates, presenting no certificate still succeeds. Compare
  runs with and without `--client-cert`.
- Through an intercepting proxy, see [burp.md](burp.md): the certificate must be configured in the
  proxy. A non-exportable key from the Windows store cannot be used there.
- Certificate-based authentication to Exchange (certificate mapped to the user, no password)
  requires `--auth none`, so that no `Authorization` header is sent ([MS-ASHTTP] 2.2.1.1.2.2).
