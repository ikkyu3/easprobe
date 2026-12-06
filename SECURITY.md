# Security policy

## Reporting a vulnerability

Please **do not open a public issue** for security problems in EASProbe itself (for example
a secret leaking into output, a bypass of the safety checks, or an XML/WBXML parser issue).

Report it privately through GitHub's *Security → Report a vulnerability* (private vulnerability
reporting) on this repository. Include the version, the command line (with secrets removed) and,
where possible, a minimal reproduction using the local mock server in `tests/`.

We aim to acknowledge reports within 7 days. This is a volunteer project, so there are no
guaranteed fix timelines.

Do **not** send real credentials, certificates, captures from real organisations or personal data
in a report.

## Scope

In scope:

- leakage of passwords, tokens, keys, cookies or masked data through output, evidence, state or
  logs;
- ways to make the tool contact a host other than the configured endpoint, follow redirects, or
  exceed its request limits;
- bypasses of the safety policy (deletion, wipe acknowledgement, unconfirmed state changes);
- parser vulnerabilities (XXE, decompression bombs, resource exhaustion, crashes on crafted WBXML
  or HTTP captures).

Out of scope: vulnerabilities in Microsoft Exchange. Report those to the Microsoft Security
Response Center.

## Responsible use

EASProbe is meant for authorised assessments of systems you own or have written permission to
test. It deliberately has:

- no features for mass authentication attempts, credential spraying or scanning of multiple
  targets;
- no exploitation of known vulnerabilities;
- no authentication bypass, denial of service, or access to other people's mailboxes;
- no false policy-compliance claims and no remote-wipe handling.

Contributions adding such features will not be accepted.

## Handling evidence safely

- The default evidence level `redacted` keeps only known protocol values and replaces everything
  else; [docs/limitations.md](docs/limitations.md#evidence-and-masking) lists what stays readable
  (for example the endpoint, DeviceId and SyncKeys). Review evidence before sharing it.
- `--evidence-level full`, `--show-wbxml` and `request --save-response` produce unmasked data that
  may include Basic-auth credentials (base64, not encrypted), cookies and mailbox content. Store
  them encrypted and delete them when the engagement ends.
- Remove test device partnerships from the server after testing.
