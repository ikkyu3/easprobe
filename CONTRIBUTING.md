# Contributing

Thanks for your interest. Before contributing, read [SECURITY.md](SECURITY.md): features for mass
or unauthorised use are out of scope.

## Development setup

```bash
python3 -m venv .venv && . .venv/bin/activate && pip install -e ".[dev]"
```

Run all checks before opening a pull request:

```bash
ruff check src tests && ruff format --check src tests && mypy && mypy --platform win32 && pytest
```

On Windows, activate the environment with `.venv\Scripts\Activate.ps1`. The tests that use the
Windows certificate store run only with `EASPROBE_TEST_CERT_STORE=1`, because they add and remove
certificates in `CurrentUser\MY` (see [docs/testing.md](docs/testing.md)).

## Rules for protocol code

1. **Cite the specification.** Every protocol behaviour must come from [MS-ASHTTP],
   [MS-ASWBXML], [MS-ASCMD] or [MS-ASPROV]. Put the section number in a docstring or comment and
   add it to `docs/spec-references.md`. Do not implement from guesses or from observing a single
   server.
2. **Do not claim verification you have not done.** If you tested against a real Exchange
   version, say which one (build number) in the pull request and update the verification table in
   the README. Mock-only work must be described as such.
3. **Keep the safety properties:**
   - masking on by default;
   - no secrets in arguments, state or logs;
   - TLS verification on by default;
   - a single origin, with no redirects followed;
   - low default load;
   - explicit confirmation for state changes;
   - no destructive commands.
4. **Tests must not need a real server.** Extend `tests/mock_eas.py` instead. Live tests go only in
   `tests/integration/test_live_exchange.py`, marked `live`.
5. **Never commit:**
   - real host names, company names, user names or DeviceIds;
   - captures, certificates, keys or passwords.

   Use `example`/`.test` names and generated test PKI.

## Commit and pull request style

- Small, focused pull requests with a clear description and tests.
- Update `CHANGELOG.md` under "Unreleased".
- Releases are published by the maintainers: creating a GitHub Release runs
  `.github/workflows/publish.yml`, which uploads to PyPI with Trusted Publishing.
- By contributing you agree that your contribution is licensed under the MIT License.
