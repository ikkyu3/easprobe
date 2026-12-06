# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

First version (0.1.0, not yet released).

### Added

- CLI commands:
  - network: `connect`, `options`, `auth`, `provision`, `folders`, `sync`, `estimate`, `settings`,
    `fetch`, `send-mail`, `request`, `autodiscover`;
  - offline: `encode`, `decode`, `inspect`, `codepages`, `cert-info`, `state`.
- WBXML encoder/decoder for all [MS-ASWBXML] code pages with lossless XML round trips and
  version checks.
- Plain and base64 request query formats; version negotiation for 14.0, 14.1, 16.0 and 16.1.
- Authentication:
  - Basic, NTLM (with channel binding), user-supplied bearer token, none;
  - TLS client certificates in PEM, CRT+KEY and PKCS#12 form.
- Two-phase provisioning with a per-setting policy assessment and truthful acknowledgement.
- Diagnosis of failures, separating observed facts from possible causes.
- Autodiscover against an explicitly given URL.
- `inspect --extract` for Burp captures.
- Per-target protocol state; masked console, JSON and evidence output.
- Safety controls:
  - single origin, no redirects followed;
  - request limit, pacing and timeouts;
  - confirmation for state changes;
  - destructive commands refused.

### Changed

- Responses count as successful only if the root element matches the command and every Status the
  specification requires is present; truncated bodies are never successful.
- Plain `http://` endpoints require `--allow-http`.
- Masking keeps only known protocol values. The user name, PolicyKey, Autodiscover identity data
  and client-certificate subject are masked in evidence; non-WBXML bodies are only stored at `full`.
- Files are reset to mode 0600 when they are overwritten.
- `--max-requests` counts HTTP requests including NTLM round trips and is never exceeded.

### Not verified

- No feature has been verified against a real Microsoft Exchange server or with Burp Suite yet.
