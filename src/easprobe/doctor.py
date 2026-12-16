"""Local environment report for ``easprobe doctor`` (no network access)."""

from __future__ import annotations

import platform
import ssl
import sys
from dataclasses import dataclass, field
from importlib import metadata
from pathlib import Path
from typing import Any

from . import __version__, winstore
from .curl import CurlInfo, detect_curl
from .errors import EASProbeError
from .session import default_state_dir

DEPENDENCIES = ("requests", "urllib3", "cryptography", "requests-ntlm", "pyspnego", "defusedxml", "sspilib")


@dataclass
class Report:
    sections: dict[str, dict[str, Any]] = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)


def _versions() -> dict[str, str | None]:
    out: dict[str, str | None] = {}
    for name in DEPENDENCIES:
        try:
            out[name] = metadata.version(name)
        except metadata.PackageNotFoundError:
            out[name] = None
    if sys.platform != "win32":
        out.pop("sspilib", None)  # pyspnego uses it on Windows only
    return out


def _home_relative(path: Path) -> str:
    """Show paths below the home directory as ~/..., so that a shared report does not name the account."""
    try:
        return str(Path("~") / path.relative_to(Path.home()))
    except ValueError:
        return str(path)


def collect(curl_path: str | None = None) -> Report:
    r = Report()
    r.sections["easprobe"] = {
        "version": __version__,
        "python": f"{platform.python_implementation()} {platform.python_version()}",
        "platform": platform.platform(),
        "openssl": ssl.OPENSSL_VERSION,
        "state_dir": _home_relative(default_state_dir()),
        "stdout_encoding": getattr(sys.stdout, "encoding", None),
    }
    deps = _versions()
    r.sections["dependencies"] = deps
    for name in ("requests", "cryptography", "defusedxml"):
        if deps.get(name) is None:
            r.problems.append(f"required package {name} is not installed")

    curl: CurlInfo | None = None
    try:
        curl = detect_curl(curl_path)
        r.sections["curl"] = {**curl.as_dict(), "ntlm": curl.has("NTLM")}
    except EASProbeError as exc:
        r.sections["curl"] = {"error": exc.message}
        if curl_path or winstore.available():
            r.problems.append(f"curl: {exc.message}")

    store: dict[str, Any] = {"available": winstore.available()}
    if winstore.available():
        try:
            certs = winstore.list_certificates()
            store["certificates"] = len(certs)
            store["with_private_key"] = sum(1 for c in certs if c.has_private_key)
        except EASProbeError as exc:
            store["error"] = exc.message
            r.problems.append(f"certificate store: {exc.message}")
    r.sections["windows_cert_store"] = store

    store_ready = winstore.available() and curl is not None and curl.schannel
    r.sections["client_certificates"] = {
        "pem_pkcs12_files": "yes (requests transport)",
        "windows_store": "yes (curl transport, Schannel)"
        if store_ready
        else "no: " + ("not Windows" if not winstore.available() else "no Schannel curl found"),
    }
    if winstore.available() and curl is not None and not curl.schannel:
        r.problems.append(
            f"curl at {curl.path} uses {curl.ssl_backend or 'an unknown TLS library'}, not Schannel; "
            "the Windows certificate store cannot be used with it"
        )
    return r
