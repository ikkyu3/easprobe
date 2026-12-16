"""Secret acquisition.

Secrets are never accepted as plain command-line arguments (they would end
up in shell history and process listings). Supported sources, in order:

1. a file given with ``--password-file`` / ``--cert-password-file`` / ``--token-file``
   (first line is used; the file should be readable only by the user),
2. ``--password-stdin`` (read one line from standard input),
3. environment variables ``EASPROBE_PASSWORD``, ``EASPROBE_CERT_PASSWORD``,
   ``EASPROBE_TOKEN``,
4. an interactive prompt (no echo) when a TTY is available.
"""

from __future__ import annotations

import getpass
import os
import stat
import sys
from dataclasses import dataclass
from pathlib import Path

from .errors import CredentialError
from .textfiles import decode_text, read_text

ENV_PASSWORD = "EASPROBE_PASSWORD"  # noqa: S105 - environment variable name, not a secret
ENV_CERT_PASSWORD = "EASPROBE_CERT_PASSWORD"  # noqa: S105
ENV_TOKEN = "EASPROBE_TOKEN"  # noqa: S105


class Secret:
    """A string wrapper that never reveals its value through repr/str."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        self._value = value

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return "Secret('********')"

    __str__ = __repr__

    def __bool__(self) -> bool:
        return bool(self._value)


@dataclass
class SecretSources:
    password_file: str | None = None
    password_stdin: bool = False
    cert_password_file: str | None = None
    token_file: str | None = None
    interactive: bool = True


def _read_secret_file(path: str, what: str) -> Secret:
    p = Path(path).expanduser()
    try:
        st = p.stat()
    except FileNotFoundError as exc:
        raise CredentialError(f"{what} file not found: {p}") from exc
    if os.name == "posix" and st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        print(
            f"warning: {what} file {p} is accessible by group/others; consider 'chmod 600 {p}'",
            file=sys.stderr,
        )
    try:
        first = read_text(p).splitlines()
    except UnicodeDecodeError as exc:
        raise CredentialError(f"{what} file {p} is not UTF-8 or UTF-16 text") from exc
    if not first:
        raise CredentialError(f"{what} file {p} is empty")
    return Secret(first[0])


def _stdin_line() -> str:
    """One line of standard input decoded as UTF-8, whatever the console code page is."""
    buffer = getattr(sys.stdin, "buffer", None)
    if buffer is None:
        return sys.stdin.readline()
    raw = buffer.readline()
    try:
        return decode_text(raw)
    except UnicodeDecodeError as exc:
        raise CredentialError(
            "--password-stdin: standard input is not UTF-8",
            hint="Use the interactive prompt or --password-file (UTF-8 or UTF-16 text).",
        ) from exc


def get_password(sources: SecretSources, *, username: str | None, required: bool = True) -> Secret | None:
    if sources.password_file:
        return _read_secret_file(sources.password_file, "password")
    if sources.password_stdin:
        line = _stdin_line()
        if not line:
            raise CredentialError("--password-stdin given but standard input is empty")
        return Secret(line.rstrip("\r\n"))
    env = os.environ.get(ENV_PASSWORD)
    if env:
        return Secret(env)
    if sources.interactive and sys.stdin.isatty():
        value = getpass.getpass(f"Password for {username or 'user'}: ")
        return Secret(value)
    if required:
        raise CredentialError(
            "A password is required but none was provided",
            hint=f"Use an interactive terminal, --password-file, --password-stdin or ${ENV_PASSWORD}.",
        )
    return None


def get_cert_password(sources: SecretSources, *, prompt_label: str) -> Secret | None:
    if sources.cert_password_file:
        return _read_secret_file(sources.cert_password_file, "certificate password")
    env = os.environ.get(ENV_CERT_PASSWORD)
    if env is not None:
        return Secret(env)
    if sources.interactive and sys.stdin.isatty():
        return Secret(getpass.getpass(f"Password for {prompt_label} (empty if none): "))
    return None


def get_token(sources: SecretSources) -> Secret:
    if sources.token_file:
        return _read_secret_file(sources.token_file, "token")
    env = os.environ.get(ENV_TOKEN)
    if env:
        return Secret(env)
    if sources.interactive and sys.stdin.isatty():
        return Secret(getpass.getpass("OAuth bearer token: "))
    raise CredentialError("A bearer token is required", hint=f"Use --token-file or ${ENV_TOKEN}.")
