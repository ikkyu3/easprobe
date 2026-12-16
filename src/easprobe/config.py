"""Settings shared by all network commands.

Settings can come from a TOML profile file (``--config``) and are overridden
by command-line options. Secrets (passwords, certificate passwords, tokens)
are deliberately *not* accepted in the profile file or as plain command-line
arguments; see :mod:`easprobe.credentials`.
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, fields
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .errors import ConfigError
from .textfiles import read_text

SUPPORTED_PROTOCOL_VERSIONS = ("14.0", "14.1", "16.0", "16.1")
AUTH_METHODS = ("basic", "ntlm", "bearer", "none")
QUERY_FORMATS = ("plain", "base64")
EVIDENCE_LEVELS = ("minimal", "redacted", "full")
TLS_VERSIONS = ("default", "1.0", "1.1", "1.2", "1.3")
TRANSPORTS = ("auto", "requests", "curl")

# Hard safety ceilings that cannot be raised from the command line.
MAX_REQUESTS_CEILING = 500
MAX_RETRIES_CEILING = 3
MIN_DELAY_FLOOR = 0.0

_SECRET_KEYS = {"password", "cert_password", "token", "secret", "proxy_password", "key_password"}


@dataclass
class Settings:
    url: str | None = None
    username: str | None = None
    domain: str | None = None
    auth: str = "basic"
    ntlm_channel_binding: bool = True
    device_id: str | None = None
    device_type: str = "EASProbe"
    user_agent: str = "EASProbe/0.1"
    device_model: str = "EASProbe"
    device_os: str = "EASProbe (Python)"
    protocol_version: str = "auto"
    query_format: str = "plain"
    locale: int = 0x0409
    verify_tls: bool = True
    allow_http: bool = False
    ca_bundle: str | None = None
    tls_min_version: str = "default"
    client_cert: str | None = None
    client_key: str | None = None
    #: SHA-1 thumbprint of a certificate in the Windows store CurrentUser\MY (curl transport).
    cert_thumbprint: str | None = None
    transport: str = "auto"
    curl_path: str | None = None
    revocation_best_effort: bool = False
    # Paths of files holding secrets; the secrets themselves are never part of the settings.
    password_file: str | None = None
    cert_password_file: str | None = None
    token_file: str | None = None
    proxy: str | None = None
    connect_timeout: float = 10.0
    read_timeout: float = 30.0
    max_requests: int = 20
    max_retries: int = 0
    request_delay: float = 0.5
    max_response_bytes: int = 32 * 1024 * 1024
    state_dir: str | None = None
    evidence_dir: str | None = None
    evidence_level: str = "redacted"

    def validate(self, *, need_url: bool = True) -> None:
        if need_url:
            if not self.url:
                raise ConfigError(
                    "No endpoint URL configured", hint="Use --url https://host/Microsoft-Server-ActiveSync"
                )
            parts = urlsplit(self.url)
            if parts.scheme == "http" and not self.allow_http:
                raise ConfigError(
                    "Refusing a plain http:// endpoint: credentials and mailbox data would be sent unencrypted",
                    hint="Use https://. For an isolated lab only, pass --allow-http.",
                )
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
        if self.transport not in TRANSPORTS:
            raise ConfigError(f"Unknown transport {self.transport!r}; choose from {', '.join(TRANSPORTS)}")
        if self.cert_thumbprint and self.client_cert:
            raise ConfigError("Use either a certificate file (--client-cert) or the Windows store (--cert-thumbprint)")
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
            if p.scheme != "http" or not p.hostname:
                raise ConfigError("Proxy must be an http:// URL (HTTP CONNECT), e.g. http://127.0.0.1:8080")
        for path_attr in ("ca_bundle", "client_cert", "client_key", "curl_path"):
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
        data = tomllib.loads(read_text(p))
    except FileNotFoundError as exc:
        raise ConfigError(f"Config file not found: {p}") from exc
    except OSError as exc:
        raise ConfigError(f"Cannot read config file {p}: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise ConfigError(f"Config file {p} is not UTF-8 or UTF-16 text") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"Config file {p} is not valid TOML: {exc}") from exc
    found = _SECRET_KEYS.intersection(k.lower() for k in data)
    if found:
        raise ConfigError(
            f"Config file {p} contains secret key(s) {sorted(found)}; secrets are not read from config files",
            hint="Use an interactive prompt, --password-file, or the EASPROBE_PASSWORD environment variable.",
        )
    return data


def apply_mapping(settings: Settings, data: dict[str, Any], *, source: str) -> None:
    names = {f.name for f in fields(Settings)}
    for key, value in data.items():
        k = key.replace("-", "_")
        if k not in names:
            raise ConfigError(f"Unknown setting {key!r} in {source}")
        setattr(settings, k, value)
