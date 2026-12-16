# Using EASProbe with Burp Suite

> **Tested with Burp Suite against the mock server only.** Burp Suite Community Edition v2026.8 on
> Kali Linux was used with the mock server from `tests/mock_eas.py` (EAS 16.1, TLS 1.3), not with
> Exchange. See [Manual verification](#manual-verification) for what was checked. NTLM through Burp,
> channel binding, IIS client-certificate behaviour and TLS renegotiation have not been tested.

## Two different set-ups

| | Direct | Through Burp |
|---|---|---|
| Command | no `--proxy` | `--proxy http://127.0.0.1:8080 --ca-bundle burp-ca.pem` |
| TLS session seen by the server | EASProbe's | Burp's |
| What `connect` reports | the server's TLS and certificate | Burp's TLS and Burp's generated certificate |
| Client certificate | sent by EASProbe (`--client-cert`) | must be configured **in Burp** |
| NTLM channel binding | matches the server's TLS session | does not match; use `--no-ntlm-cbt` |
| Traffic visible in Burp | no | yes, decrypted (HTTP history) |

A CONNECT tunnel that Burp does not intercept, for example because the host is excluded from TLS
interception, behaves like a direct connection: the TLS session runs end to end and Burp sees only
the host name. Requests and responses are readable in Burp only if Burp terminates TLS with its own
CA.

Run `connect` directly first to record the server's real TLS configuration. Then run the other
commands through Burp to capture the traffic.

## Trusting Burp's CA

TLS verification stays enabled. Export Burp's CA certificate (*Proxy settings → Import/export CA
certificate → Certificate in DER format*) and convert it to PEM:

```bash
openssl x509 -inform der -in burp-ca.der -out burp-ca.pem
```

```bash
easprobe options --proxy http://127.0.0.1:8080 --ca-bundle burp-ca.pem --url https://mail.lab.example/Microsoft-Server-ActiveSync -u testuser@lab.example --password-file ~/.eas-pw
```

`--ca-bundle` adds the CA to the system trust store; it does not replace it. With the curl
transport (Windows certificate store, `--transport curl`) it replaces the trust store instead, which
is enough for Burp. Use `--insecure` only
to diagnose a certificate problem. EASProbe ignores the `HTTP(S)_PROXY` environment variables,
so traffic goes through Burp only when `--proxy` is given. Only `http://` proxy URLs (HTTP CONNECT)
are supported.

## Client certificates

When Burp intercepts, the server's certificate request goes to Burp, not to EASProbe. Add the
client certificate in Burp under *Settings → Network → TLS → Client TLS certificates*, for the
target host. Burp accepts PKCS#12 and PEM files. EASProbe's `--client-cert` then only matters
if Burp itself asks for a certificate, which it normally does not.

A certificate from the Windows certificate store (`--cert-thumbprint`) cannot be used through an
intercepting Burp when its key is non-exportable: Burp would need the key to present the certificate
to the server. Use a certificate file for interception tests, or let Burp pass the host through
without interception (*Settings → Network → TLS → TLS pass through*); the store certificate then
reaches the server through the tunnel, and Burp records nothing. See [windows.md](windows.md#burp-suite).

To confirm that the server really requires the certificate, compare `connect` without a proxy:

- `Client cert requested: yes (handshake)` or `yes (after-http-request)`;
- a run without `--client-cert` fails.

## NTLM and channel binding

NTLM sends a channel-binding token derived from the server certificate it sees (Extended
Protection for Authentication). Through Burp, that is Burp's certificate, so a server that enforces
Extended Protection rejects the logon with HTTP 401. Use `--no-ntlm-cbt` when going through Burp.

Comparing the two runs gives an indication only; confirm the IIS and Exchange Extended Protection
settings with the administrator:

- authentication succeeds directly but fails through Burp unless `--no-ntlm-cbt` is used: consistent
  with Extended Protection being required;
- it succeeds through Burp with the token sent: consistent with Extended Protection being off or not
  required for this path.

Basic authentication and bearer tokens are not affected by interception.

## Saving, decoding, editing and re-encoding WBXML

### From Burp's HTTP history

Select the items, then *Save items* (keep "Base64-encode requests and responses" enabled), and run:

```bash
easprobe inspect saved-items.xml
```

For each item, `inspect` shows:

- the query string, in plain or base64 form;
- the EAS headers;
- the WBXML body as XML;
- every EAS Status with its meaning.

The user name, PolicyKey and other protocol values are shown; credentials, cookies, NTLM data and
message content (bodies, MIME, passwords) are masked. `--mask` also masks the user name, PolicyKey
and personal data; `--unmask` also shows message content.

To get the bodies as files:

```bash
easprobe inspect saved-items.xml --extract work/ --unmask
```

This writes `NNN-<Command>-request.wbxml` and `.xml`, and the same for responses. The `.wbxml`
files are byte-for-byte copies of the captured bodies. The directory is created with mode 0700 and
the files with 0600. Without `--unmask`, message content (bodies, MIME, passwords) in the `.xml`
files is replaced by a placeholder, and with `--mask` personal data and the PolicyKey are replaced
as well; such files are not suitable for re-encoding.

A single body saved from Burp (*Copy to file* on the request or response body) can be decoded
directly:

```bash
easprobe decode body.bin --annotate --status
```

### Editing and re-encoding

Edit the XML, then encode it. `--protocol-version` warns about tags that [MS-ASWBXML] does not list
for that version:

```bash
easprobe encode work/001-FolderSync-request.xml -o edited.wbxml --protocol-version 16.1 --hex
```

The result can be pasted into Burp Repeater (*Paste from file*). It can also be sent by
EASProbe through the safety checks:

```bash
easprobe request --cmd FolderSync --wbxml edited.wbxml --url https://mail.lab.example/Microsoft-Server-ActiveSync -u testuser@lab.example --password-file ~/.eas-pw
```

`request` decodes the body and encodes it again before sending. For a valid document this produces
the same bytes. To replay exact bytes, including deliberately malformed ones, use Burp Repeater.

The decoder keeps what is needed for a lossless round trip:

- carriage returns are written as `&#13;`;
- text containing characters that XML cannot represent is stored base64-encoded with
  `wbxml:string="base64"`;
- OPAQUE data is marked with `wbxml:opaque`.

Leave these attributes in place when editing.

## Manual verification

Tested by hand on Kali Linux (Python 3.14.7, installed with pipx) with Burp Suite Community Edition
v2026.8 and the mock server (EAS 16.1, TLS 1.3, Basic authentication). Steps to reproduce are in
[testing.md](testing.md#manual-test-with-the-mock-server-and-burp-suite).

| Check | Result |
|---|---|
| HTTPS through Burp with Burp's CA (`--ca-bundle`), traffic decrypted in HTTP history | worked |
| `inspect` of items saved from Burp (XML, base64) | worked |
| PKCS#12 client certificate, direct connection | worked |
| No client certificate on a server that requires one: TLS error reported | worked |
| PKCS#12 client certificate configured in Burp, OPTIONS through Burp | worked (see note) |
| Provision phase 1 through Burp with a required client certificate, WBXML decoded | worked |

Note: right after the client certificate was added to Burp, requests through Burp failed. They
worked after enabling *Disable TLS session resume* in Burp's TLS settings. It was not established
whether session resumption was the actual cause. If you see the same failure, try that setting and
check Burp's event log.

When Burp cannot complete its own TLS connection to the server (the event log showed
`certificate_required`), Burp itself can return a response to EASProbe. EASProbe reports an OPTIONS
response without `MS-ASProtocolVersions` as "not an ActiveSync OPTIONS response" with exit code 5,
not as success.

Not tested with Burp: NTLM and channel binding, IIS-specific client-certificate settings, TLS
renegotiation, and any real Exchange server.

## Protecting captured data

Burp projects and saved items contain everything sent and received in clear text:

- Basic credentials;
- cookies;
- mail content.

Store them like the evidence written with `--evidence-level full`: encrypted, access-restricted,
and deleted when the engagement ends. EASProbe's console output masks credentials and message
content, and its default evidence is masked, but the raw `.wbxml` files written by
`inspect --extract` are not.
