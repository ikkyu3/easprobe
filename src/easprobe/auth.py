"""HTTP authentication handlers.

Implemented:

* ``basic``  - HTTP Basic ([MS-ASHTTP] 2.2.1.1.2.2) via :class:`requests.auth.HTTPBasicAuth`.
* ``ntlm``   - NTLM via ``requests-ntlm`` / ``pyspnego`` (Windows Integrated auth as offered by IIS).
* ``bearer`` - a user-supplied OAuth access token sent as ``Authorization: Bearer``.
  Token acquisition (OAuth flows / Hybrid Modern Authentication) is NOT implemented.
* ``none``   - no Authorization header (e.g. certificate-only authentication; per
  [MS-ASHTTP] 2.2.1.1.2.2 the client MUST NOT send an Authorization header then).

TLS client certificates are configured on the TLS layer (see
:mod:`easprobe.certificates` and :mod:`easprobe.winstore`) and can be combined with any method.
With the curl transport (:mod:`easprobe.curl`) Basic and Bearer headers are built here as well,
and NTLM is carried out by curl.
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

    def check(self) -> None:
        """Raise ConfigError if the method lacks the credentials it needs."""
        if self.method == "none":
            return
        if self.method == "bearer":
            if not self.token:
                raise ConfigError("Bearer authentication selected but no token supplied")
            return
        if self.method not in ("basic", "ntlm"):
            raise ConfigError(f"Unsupported authentication method {self.method!r}")
        if not self.principal():
            raise ConfigError(f"{self.method} authentication requires --username")
        if self.password is None:
            raise ConfigError(f"{self.method} authentication requires a password")


def build_auth(cfg: AuthConfig) -> AuthBase | None:
    cfg.check()
    if cfg.method == "none":
        return None
    if cfg.method == "bearer":
        assert cfg.token is not None
        return BearerAuth(cfg.token)
    principal = cfg.principal()
    assert principal is not None and cfg.password is not None
    if cfg.method == "basic":
        return HTTPBasicAuth(principal, cfg.password.reveal())
    from requests_ntlm import HttpNtlmAuth

    return HttpNtlmAuth(principal, cfg.password.reveal(), send_cbt=cfg.ntlm_channel_binding)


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
