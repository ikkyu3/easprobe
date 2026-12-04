"""Settings shared by all network commands.

Settings can come from a TOML profile file (``--config``) and are overridden
by command-line options. Secrets (passwords, certificate passwords, tokens)
are deliberately *not* accepted in the profile file or as plain command-line
arguments; see :mod:`eas_inspector.credentials`.
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .errors import ConfigError

SUPPORTED_PROTOCOL_VERSIONS = ("14.0", "14.1", "16.0", "16.1")
AUTH_METHODS = ("basic", "ntlm", "bearer", "none")
QUERY_FORMATS = ("plain", "base64")
EVIDENCE_LEVELS = ("minimal", "redacted", "full")
TLS_VERSIONS = ("default", "1.0", "1.1", "1.2", "1.3")

# Hard safety ceilings that cannot be raised from the command line.
MAX_REQUESTS_CEILING = 500
MAX_RETRIES_CEILING = 3
MIN_DELAY_FLOOR = 0.0

_SECRET_KEYS = {"password", "cert_password", "token", "secret", "proxy_password", "key_password"}


@dataclass
class Settings:
    # Target ---------------------------------------------------------------
    url: str | None = None
    username: str | None = None
    domain: str | None = None
    auth: str = "basic"
    ntlm_channel_binding: bool = True
    # Device identity (must be a test identity managed by the tester) -----
    device_id: str | None = None
    device_type: str = "EASInspector"
    user_agent: str = "EAS-Inspector/0.1"
    device_model: str = "EAS Inspector"
    device_os: str = "EAS Inspector (Python)"
    protocol_version: str = "auto"
    query_format: str = "plain"
    locale: int = 0x0409
    # TLS ------------------------------------------------------------------
    verify_tls: bool = True
    ca_bundle: str | None = None
    tls_min_version: str = "default"
    client_cert: str | None = None
    client_key: str | None = None
    # Proxy ----------------------------------------------------------------
    proxy: str | None = None
    # Limits ---------------------------------------------------------------
    connect_timeout: float = 10.0
    read_timeout: float = 30.0
    max_requests: int = 20
    max_retries: int = 0
    request_delay: float = 0.5
    max_response_bytes: int = 32 * 1024 * 1024
    # Output ---------------------------------------------------------------
    state_dir: str | None = None
    evidence_dir: str | None = None
    evidence_level: str = "redacted"
    extra: dict[str, Any] = field(default_factory=dict)

    def validate(self, *, need_url: bool = True) -> None:
        if need_url:
            if not self.url:
                raise ConfigError(
                    "No endpoint URL configured", hint="Use --url https://host/Microsoft-Server-ActiveSync"
                )
            parts = urlsplit(self.url)
            if parts.scheme not in ("https", "http"):
                raise ConfigError(f"Unsupported URL scheme {parts.scheme!r}; use https://")
            if not parts.hostname:
                raise ConfigError("Endpoint URL has no host name")
            if parts.query or parts.fragment:
                raise ConfigError("Endpoint URL must not contain a query string or fragment")
            if parts.username or parts.password:
                raise ConfigError("Do not embed credentials in the endpoint URL")
        if self.auth not in AUTH_METHODS:
            raise ConfigError(f"Unknown auth method {self.auth!r}; choose from {', '.join(AUTH_METHODS)}")
        if self.protocol_version != "auto" and self.protocol_version not in SUPPORTED_PROTOCOL_VERSIONS:
            raise ConfigError(
                f"Protocol version {self.protocol_version!r} is not supported by this tool",
                hint=f"Supported: {', '.join(SUPPORTED_PROTOCOL_VERSIONS)} or 'auto'",
            )
        if self.query_format not in QUERY_FORMATS:
            raise ConfigError(f"Unknown query format {self.query_format!r}")
        if self.evidence_level not in EVIDENCE_LEVELS:
            raise ConfigError(f"Unknown evidence level {self.evidence_level!r}")
        if self.tls_min_version not in TLS_VERSIONS:
            raise ConfigError(f"Unknown TLS version {self.tls_min_version!r}")
        if not (1 <= self.max_requests <= MAX_REQUESTS_CEILING):
            raise ConfigError(f"max_requests must be between 1 and {MAX_REQUESTS_CEILING}")
        if not (0 <= self.max_retries <= MAX_RETRIES_CEILING):
            raise ConfigError(f"max_retries must be between 0 and {MAX_RETRIES_CEILING}")
        if self.request_delay < MIN_DELAY_FLOOR:
            raise ConfigError("request_delay must not be negative")
        if self.connect_timeout <= 0 or self.read_timeout <= 0:
            raise ConfigError("Timeouts must be positive")
        if self.device_id is not None:
            validate_device_id(self.device_id)
        if not self.device_type or not all(0x21 <= ord(c) <= 0x7E for c in self.device_type):
            raise ConfigError("device_type must be non-empty visible ASCII ([MS-ASHTTP] 2.2.1.1.1.2)")
        if self.proxy:
            p = urlsplit(self.proxy)
            if p.scheme not in ("http", "https") or not p.hostname:
                raise ConfigError("Proxy must be an http:// or https:// URL, e.g. http://127.0.0.1:8080")
        for path_attr in ("ca_bundle", "client_cert", "client_key"):
            value = getattr(self, path_attr)
            if value and not Path(value).expanduser().is_file():
                raise ConfigError(f"{path_attr} file not found: {value}")


def validate_device_id(device_id: str) -> None:
    """[MS-ASHTTP] 2.2.1.1.1.2: device-id = 1*32(ALPHA / DIGIT)."""
    if not (1 <= len(device_id) <= 32) or not device_id.isascii() or not device_id.isalnum():
        raise ConfigError(
            f"Invalid DeviceId {device_id!r}: must be 1-32 ASCII letters/digits ([MS-ASHTTP] 2.2.1.1.1.2)"
        )


def load_profile(path: str | os.PathLike[str]) -> dict[str, Any]:
    p = Path(path).expanduser()
    try:
        with p.open("rb") as fh:
            data = tomllib.load(fh)
    except FileNotFoundError as exc:
        raise ConfigError(f"Config file not found: {p}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"Config file {p} is not valid TOML: {exc}") from exc
    found = _SECRET_KEYS.intersection(k.lower() for k in data)
    if found:
        raise ConfigError(
            f"Config file {p} contains secret key(s) {sorted(found)}; secrets are not read from config files",
            hint="Use an interactive prompt, --password-file, or the EAS_INSPECTOR_PASSWORD environment variable.",
        )
    return data


def apply_mapping(settings: Settings, data: dict[str, Any], *, source: str) -> None:
    names = {f.name for f in fields(Settings)} - {"extra"}
    for key, value in data.items():
        k = key.replace("-", "_")
        if k not in names:
            raise ConfigError(f"Unknown setting {key!r} in {source}")
        setattr(settings, k, value)
