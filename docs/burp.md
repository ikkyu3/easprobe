# Using EAS Inspector with Burp Suite (or another HTTP proxy)

## Basic setup

1. In Burp, open *Proxy → Proxy settings* and note the listener (default `127.0.0.1:8080`).
2. Export Burp's CA certificate (*Proxy settings → Import / export CA certificate → Certificate in
   DER format*) and convert it to PEM:

   ```bash
   openssl x509 -inform der -in burp-ca.der -out burp-ca.pem
   ```

3. Run EAS Inspector with an explicit proxy and the CA:

   ```bash
   eas-inspector options --proxy http://127.0.0.1:8080 --ca-bundle burp-ca.pem --url https://mail.lab.example/Microsoft-Server-ActiveSync -u testuser@lab.example --password-file ~/.eas-pw
   ```

`--ca-bundle` **adds** the CA to the system trust store; certificate verification stays enabled.
Do not use `--insecure` for normal proxy work.

EAS Inspector ignores the `HTTP(S)_PROXY` / `ALL_PROXY` environment variables on purpose, so
traffic only goes through a proxy you named on the command line.

Only `http://` proxy URLs (HTTP CONNECT) are supported by the `connect` TLS probe. Proxy
credentials can be given in the URL (`http://user:pass@host:port`); they are masked in all output,
but they do appear in your shell history, so prefer an unauthenticated local listener.

## What changes when TLS is intercepted

When Burp intercepts TLS it terminates the client's TLS session and opens its own session to the
server. Consequences:

| Topic | Effect | What to do |
|---|---|---|
| `connect` TLS details | Version, cipher and certificate describe the **Burp ↔ EAS Inspector** session. | Run `connect` without `--proxy` (or with Burp in pass-through for the host) to see the server's real TLS configuration. |
| TLS client certificates | A certificate given with `--client-cert` is presented to **Burp**, not to the server. Burp only forwards a client certificate it has itself been configured with. | Add the certificate in Burp: *Settings → Network → TLS → Client TLS certificates*, scoped to the target host (Burp accepts PKCS#12 or PEM). Then you can omit `--client-cert`, or keep it if Burp also requests one. |
| NTLM channel binding (EPA) | The channel binding token is derived from the TLS session the client sees (Burp's certificate). A server enforcing Extended Protection rejects it. | Use `--no-ntlm-cbt`. If authentication then works only without channel binding, record that the server does **not** enforce EPA (or that EPA is enforced, if it fails both ways). |
| Client-certificate request detection | `connect` sees Burp's handshake, which usually does not request a certificate. | Probe directly. |
| Redirects / 451 | Reported identically; nothing is followed. | - |

Basic authentication and bearer tokens pass through Burp unchanged.

## Analysing captured traffic offline

Select items in Burp → *Save items* (keep "Base64-encode requests and responses" enabled) and run:

```bash
eas-inspector inspect saved-items.xml
```

For each item, `inspect` shows:

- the query string (decoding both the plain and the base64 forms);
- EAS headers such as `MS-ASProtocolVersion`, `X-MS-PolicyKey` and `X-MS-ASThrottle`;
- the WBXML body decoded to XML;
- every EAS `Status` element with its meaning.

Personal data is masked unless you pass `--unmask`. The Burp XML is parsed with `defusedxml`
(entities and external references are refused).

You can also copy a single raw request or response from Burp into a file and use
`eas-inspector inspect request.txt`.
