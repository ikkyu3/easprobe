# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project aims to follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Initial implementation (0.1.0, not yet released):
  - CLI commands: `connect`, `options`, `auth`, `provision`, `folders`, `sync`, `estimate`,
    `settings`, `fetch`, `send-mail`, `request`, `encode`, `decode`, `inspect`, `codepages`,
    `cert-info`, `state`.
  - WBXML encoder/decoder with all [MS-ASWBXML] code pages, OPAQUE handling, annotated dumps,
    strict and lenient modes.
  - Plain and base64 query formats ([MS-ASHTTP]); OPTIONS version negotiation for 14.0, 14.1, 16.0
    and 16.1.
  - Authentication: Basic, NTLM (with channel binding), user-supplied bearer token, none; TLS
    client certificates (PEM, CRT+KEY, PKCS#12).
  - Honest two-phase provisioning with policy assessment ([MS-ASPROV]).
  - Per-target protocol state; masked console, JSON and evidence output.
  - Safety controls: single origin, no redirects followed, request budget, pacing, timeouts,
    confirmation for state changes, blocked destructive commands.
  - Test suite with a local TLS mock EAS server, CONNECT proxy and generated PKI.

### Not verified

- No feature has been verified against a real Microsoft Exchange server yet.
