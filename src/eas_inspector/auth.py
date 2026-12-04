"""HTTP authentication handlers.

Implemented:

* ``basic``  - HTTP Basic ([MS-ASHTTP] 2.2.1.1.2.2) via :class:`requests.auth.HTTPBasicAuth`.
* ``ntlm``   - NTLM via ``requests-ntlm`` / ``pyspnego`` (Windows Integrated auth as offered by IIS).
* ``bearer`` - a user-supplied OAuth access token sent as ``Authorization: Bearer``.
  Token acquisition (OAuth flows / Hybrid Modern Authentication) is NOT implemented.
* ``none``   - no Authorization header (e.g. certificate-only authentication; per
  [MS-ASHTTP] 2.2.1.1.2.2 the client MUST NOT send an Authorization header then).

TLS client certificates are configured on the TLS layer (see
:mod:`eas_inspector.certificates`) and can be combined with any method.
"""

from __future__ import annotations

from dataclasses import dataclass

import requests
from requests.auth import AuthBase, HTTPBasicAuth

from .credentials import Secret
from .errors import ConfigError


class BearerAuth(AuthBase):
    def __init__(self, token: Secret) -> None:
        self._token = token

    def __call__(self, r: requests.PreparedRequest) -> requests.PreparedRequest:
        r.headers["Authorization"] = f"Bearer {self._token.reveal()}"
        return r

    def __repr__(self) -> str:
        return "BearerAuth(<redacted>)"


@dataclass
class AuthConfig:
    method: str
    username: str | None = None
    domain: str | None = None
    password: Secret | None = None
    token: Secret | None = None
    ntlm_channel_binding: bool = True

    def principal(self) -> str | None:
        if not self.username:
            return None
        if self.domain and "\\" not in self.username and "@" not in self.username:
            return f"{self.domain}\\{self.username}"
        return self.username

    def __repr__(self) -> str:
        return f"AuthConfig(method={self.method!r}, username={self.username!r}, domain={self.domain!r})"


def build_auth(cfg: AuthConfig) -> AuthBase | None:
    if cfg.method == "none":
        return None
    if cfg.method == "bearer":
        if not cfg.token:
            raise ConfigError("Bearer authentication selected but no token supplied")
        return BearerAuth(cfg.token)
    principal = cfg.principal()
    if not principal:
        raise ConfigError(f"{cfg.method} authentication requires --username")
    if cfg.password is None:
        raise ConfigError(f"{cfg.method} authentication requires a password")
    if cfg.method == "basic":
        return HTTPBasicAuth(principal, cfg.password.reveal())
    if cfg.method == "ntlm":
        from requests_ntlm import HttpNtlmAuth

        return HttpNtlmAuth(principal, cfg.password.reveal(), send_cbt=cfg.ntlm_channel_binding)
    raise ConfigError(f"Unsupported authentication method {cfg.method!r}")


def parse_www_authenticate(values: list[str]) -> list[str]:
    """Return the auth scheme names offered in WWW-Authenticate header values."""
    schemes: list[str] = []
    for value in values:
        # Multiple challenges may be comma separated; scheme tokens are the
        # words not containing '=' at the start of a challenge.
        for part in value.split(","):
            token = part.strip().split(" ", 1)[0]
            if token and "=" not in token and token not in schemes:
                schemes.append(token)
    return schemes
