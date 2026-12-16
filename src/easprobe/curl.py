"""Transport that sends each request with a curl executable.

Its main use is a TLS client certificate in the Windows certificate store: a Schannel build of curl
(``curl.exe`` in ``System32``) selects the certificate by thumbprint (``CurrentUser\\MY\\<thumbprint>``)
and Windows signs the handshake with the stored key, so keys marked non-exportable can be used and are
never exported.

Every option, including the URL and the credentials, reaches curl as a config file on standard input
(``curl -q --config -``): nothing sensitive appears on the command line, no shell is involved, and
``-q`` keeps curl from reading a ``.curlrc``. Values are quoted and must not contain line breaks, so they
cannot add options. The request body is written to a private temporary directory that is curl's working
directory and is removed after the request. Response headers and body are read from curl's standard
output, its diagnostics from standard error.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any

from requests.auth import _basic_auth_str

from .auth import AuthConfig
from .errors import (
    CertificateError,
    ConfigError,
    EASProbeError,
    NetworkError,
    ProxyError,
    SafetyError,
    TLSError,
)
from .masking import home_relative
from .tlsutil import classify_ssl_error
from .transport import HttpExchange, Transport, TransportOptions, classify_connection_error

MIN_CURL_VERSION = (7, 75, 0)  # %{json} with exitcode and errormsg
_MARKER = "@@EASPROBE-CURL@@"
_HEADER_ALLOWANCE = 1024 * 1024
_STDERR_LIMIT = 256 * 1024
_TLS_FLAGS = {"1.0": "tlsv1.0", "1.1": "tlsv1.1", "1.2": "tlsv1.2", "1.3": "tlsv1.3"}
_SSL_BACKENDS = (
    "schannel",
    "openssl",
    "libressl",
    "boringssl",
    "quictls",
    "aws-lc",
    "gnutls",
    "mbedtls",
    "wolfssl",
    "securetransport",
    "rustls",
    "bearssl",
)
#: Environment variables that would change curl's network or trust settings behind the user's back.
_DROPPED_ENV = frozenset(
    {
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
        "ftp_proxy",
        "socks_proxy",
        "curl_ca_bundle",
        "curl_ssl_backend",
        "curl_home",
        "ssl_cert_file",
        "ssl_cert_dir",
    }
)


@dataclass
class CurlInfo:
    path: str
    version: str
    ssl_backend: str | None
    features: list[str] = field(default_factory=list)
    protocols: list[str] = field(default_factory=list)

    @property
    def schannel(self) -> bool:
        return (self.ssl_backend or "").lower().startswith("schannel")

    def has(self, feature: str) -> bool:
        return feature.lower() in (f.lower() for f in self.features)

    def as_dict(self) -> dict[str, Any]:
        return {
            "path": home_relative(self.path),
            "version": self.version,
            "ssl_backend": self.ssl_backend,
            "schannel": self.schannel,
            "features": self.features,
        }


def default_curl_path() -> str | None:
    """System32\\curl.exe on Windows (never a curl.exe found through PATH or the current directory)."""
    if sys.platform == "win32":
        root = os.environ.get("SYSTEMROOT") or r"C:\Windows"
        candidate = Path(root) / "System32" / "curl.exe"
        return str(candidate) if candidate.is_file() else None
    return shutil.which("curl")


def curl_environment() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if k.lower() not in _DROPPED_ENV}


def parse_version_output(path: str, text: str) -> CurlInfo:
    lines = text.splitlines()
    first = lines[0].split() if lines else []
    if len(first) < 2 or first[0] != "curl":
        raise ConfigError(f"{path} does not look like curl (unexpected 'curl -V' output)")
    backend = None
    for tok in first[2:]:
        if tok.startswith("(") or tok.startswith("libcurl/"):
            continue  # "(OpenSSL/3.x)": compiled in but not the active TLS backend
        if tok.split("/", 1)[0].lower() in _SSL_BACKENDS:
            backend = tok
            break
    features: list[str] = []
    protocols: list[str] = []
    for line in lines[1:]:
        key, _, rest = line.partition(":")
        if key == "Features":
            features = rest.split()
        elif key == "Protocols":
            protocols = rest.split()
    return CurlInfo(path=path, version=first[1], ssl_backend=backend, features=features, protocols=protocols)


def _version_tuple(version: str) -> tuple[int, ...]:
    parts = []
    for piece in version.split("-", 1)[0].split("."):
        digits = "".join(ch for ch in piece if ch.isdigit())
        parts.append(int(digits or 0))
    return tuple(parts)


def detect_curl(path: str | None = None) -> CurlInfo:
    """Locate curl and read its version, TLS backend and features (runs ``curl -V``)."""
    chosen = str(Path(path).expanduser()) if path else default_curl_path()
    if not chosen:
        raise ConfigError(
            "curl was not found",
            hint="Install curl or pass its location with --curl. On Windows, System32\\curl.exe is used.",
        )
    if not Path(chosen).is_file():
        raise ConfigError(f"curl executable not found: {chosen}")
    try:
        proc = subprocess.run(
            [chosen, "-V"],
            capture_output=True,
            timeout=15,
            env=curl_environment(),
            check=False,
            stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ConfigError(f"Cannot run {chosen}: {exc}") from exc
    info = parse_version_output(chosen, proc.stdout.decode("utf-8", "replace"))
    if _version_tuple(info.version) < MIN_CURL_VERSION:
        raise ConfigError(
            f"curl {info.version} at {chosen} is too old; {'.'.join(map(str, MIN_CURL_VERSION))} or later is required"
        )
    return info


def quote(value: str) -> str:
    """Quote *value* for a curl config file; refuse control characters that could start a new option."""
    if any((ord(ch) < 0x20 and ch != "\t") or ord(ch) == 0x7F for ch in value):
        raise SafetyError(
            "Refusing to pass a value with a line break or control character to curl",
            hint="Check the user name, password, token, headers and file paths for stray characters.",
        )
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


@dataclass
class CurlTLS:
    #: Client certificate as curl's --cert takes it, e.g. ``CurrentUser\\MY\\<thumbprint>`` (Schannel).
    client_cert: str | None = None
    min_version: str = "default"
    revoke_best_effort: bool = False


def check_auth_support(curl: CurlInfo, method: str, *, ntlm_channel_binding: bool = True) -> None:
    """Refuse an authentication method this curl cannot carry out, before any secret is read or sent."""
    if method != "ntlm":
        return
    if not curl.has("NTLM"):
        raise ConfigError(
            f"curl {curl.version} at {curl.path} was built without NTLM support",
            hint="NTLM needs a curl with NTLM ('easprobe doctor' shows it), or the requests transport "
            "with a certificate file. Basic, bearer and certificate-only (--auth none) work with this curl.",
        )
    if not ntlm_channel_binding:
        raise ConfigError("--no-ntlm-cbt is not available with the curl transport; curl decides about channel binding")


class CurlTransport(Transport):
    name = "curl"

    def __init__(
        self,
        options: TransportOptions,
        curl: CurlInfo,
        *,
        auth: AuthConfig | None = None,
        tls: CurlTLS | None = None,
    ) -> None:
        super().__init__(options, authenticates=auth is not None and auth.method != "none")
        self.curl = curl
        self.auth = auth if auth is not None and auth.method != "none" else None
        self.tls = tls or CurlTLS()
        if self.auth is not None:
            self.auth.check()
            check_auth_support(curl, self.auth.method, ntlm_channel_binding=self.auth.ntlm_channel_binding)
        if self.tls.revoke_best_effort and not curl.schannel:
            raise ConfigError("--revocation-best-effort only applies to Schannel builds of curl")
        if options.proxy and not curl.has("HTTPS-proxy") and options.proxy.startswith("https:"):
            raise ConfigError("This curl build cannot use an https:// proxy")

    # -- config -------------------------------------------------------------------------------
    def config(
        self, method: str, url: str, headers: list[tuple[str, str]], body: bytes | None, authenticate: bool
    ) -> str:
        o = self.options
        lines: list[str] = [
            f"url = {quote(url)}",
            f"request = {quote(method)}",
            "http1.1",
            "silent",
            "show-error",
            'dump-header = "-"',
            f'write-out = "%{{stderr}}\\n{_MARKER}%{{json}}"',
            "suppress-connect-headers",
            f"proto = {quote('=https' if url.lower().startswith('https:') else '=http')}",
            f"connect-timeout = {quote(f'{o.connect_timeout:g}')}",
            # curl's own defaults that the requests transport does not send
            'header = "Accept:"',
            'header = "Expect:"',
        ]
        lines.append(f"proxy = {quote(o.proxy)}" if o.proxy else 'noproxy = "*"')
        for name, value in headers:
            lines.append(f"header = {quote(f'{name}: {value}')}")
        if body is not None:
            if not any(n.lower() == "content-type" for n, _ in headers):
                lines.append('header = "Content-Type:"')
            lines.append('data-binary = "@body.bin"' if body else 'data-binary = ""')
        if url.lower().startswith("https:"):
            if o.ca_bundle:
                lines.append('cacert = "ca.pem"')
            if not o.verify:
                lines.append("insecure")
            if self.tls.min_version in _TLS_FLAGS:
                lines.append(_TLS_FLAGS[self.tls.min_version])
            if self.tls.client_cert:
                lines.append(f"cert = {quote(self.tls.client_cert)}")
            if self.tls.revoke_best_effort:
                lines.append("ssl-revoke-best-effort")
        if authenticate and self.auth is not None:
            lines.extend(self._auth_lines())
        return "\n".join(lines) + "\n"

    def _auth_header(self) -> str | None:
        a = self.auth
        if a is None:
            return None
        if a.method == "basic":
            assert a.password is not None
            return _basic_auth_str(a.principal() or "", a.password.reveal())
        if a.method == "bearer":
            assert a.token is not None
            return f"Bearer {a.token.reveal()}"
        return None

    def _auth_lines(self) -> list[str]:
        a = self.auth
        assert a is not None
        header = self._auth_header()
        if header is not None:
            return [f"header = {quote('Authorization: ' + header)}"]
        if a.method == "ntlm":
            assert a.password is not None
            return ["ntlm", f"user = {quote(f'{a.principal()}:{a.password.reveal()}')}"]
        raise ConfigError(f"Unsupported authentication method {a.method!r} for the curl transport")

    # -- sending ------------------------------------------------------------------------------
    def _send_once(
        self, method: str, url: str, headers: dict[str, str], body: bytes | None, authenticate: bool
    ) -> HttpExchange:
        sent = [("User-Agent", self.options.user_agent), *headers.items()]
        started = dt.datetime.now(dt.UTC).isoformat(timespec="milliseconds")
        with tempfile.TemporaryDirectory(prefix="easprobe-curl-") as tmp:
            if body:
                _write_private(Path(tmp) / "body.bin", body)
            if self.options.ca_bundle and url.lower().startswith("https:"):
                try:
                    ca = Path(self.options.ca_bundle).expanduser().read_bytes()
                except OSError as exc:
                    raise ConfigError(f"Cannot read CA bundle {self.options.ca_bundle}: {exc}") from exc
                _write_private(Path(tmp) / "ca.pem", ca)
            config = self.config(method, url, sent, body, authenticate)
            code, out, err, truncated = self._run(config.encode("utf-8"), tmp)
        messages, info = _split_stderr(err)
        exit_code = info.get("exitcode", code) if not truncated else 0
        if exit_code:
            raise classify_curl_error(int(exit_code), str(info.get("errormsg") or messages or ""), self.options)
        if body is not None:
            sent.append(("Content-Length", str(len(body))))
        auth_header = self._auth_header() if authenticate else None
        if auth_header:
            sent.append(("Authorization", auth_header))
        blocks, payload = split_response(out, None if truncated else info.get("size_download"))
        if not blocks:
            raise NetworkError("curl returned no HTTP response headers", causes=[messages] if messages else None)
        final = blocks[-1]
        if len(payload) > self.options.max_response_bytes:
            payload, truncated = payload[: self.options.max_response_bytes], True
        ex = HttpExchange(
            started_at=started,
            method=method,
            url=url,
            request_headers=sent,
            request_body=body,
            status_code=final.status,
            reason=final.reason,
            response_headers=final.headers,
            response_body=payload,
            elapsed_ms=round(float(info["time_total"]) * 1000.0, 1) if "time_total" in info else None,
            http_version=final.version,
            tls=None,
            auth_round_trips=[b.status for b in blocks[:-1] if b.status >= 200],
            truncated=truncated,
        )
        self.redirect_info(ex, ex.header("Location") or ex.header("X-MS-Location"))
        return ex

    def _run(self, config: bytes, cwd: str) -> tuple[int, bytes, bytes, bool]:
        try:
            proc = subprocess.Popen(
                [self.curl.path, "-q", "--config", "-"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=cwd,
                env=curl_environment(),
            )
        except OSError as exc:
            raise ConfigError(f"Cannot run {self.curl.path}: {exc}") from exc
        try:
            state = self._collect(proc, config)
        except BaseException:
            # Interrupted or failed: never leave curl running (it holds the temporary body file).
            proc.kill()
            proc.wait()
            raise
        return proc.wait(), bytes(state.out), bytes(state.err), state.truncated

    def _collect(self, proc: subprocess.Popen[bytes], config: bytes) -> _Output:
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
        state = _Output(limit=self.options.max_response_bytes + _HEADER_ALLOWANCE)
        stdout = threading.Thread(target=state.read_stdout, args=(proc.stdout, proc), daemon=True)
        stderr = threading.Thread(target=state.read_stderr, args=(proc.stderr,), daemon=True)
        stdout.start()
        stderr.start()
        try:
            proc.stdin.write(config)
            proc.stdin.close()
        except OSError:
            pass  # curl exited before reading its configuration; its exit code tells why
        # curl has no read timeout of its own (--speed-limit averages over the upload as well), so it is
        # enforced here as the time allowed without new response data.
        first = self.options.connect_timeout + self.options.read_timeout
        while stdout.is_alive():
            stdout.join(0.05)
            allowed = self.options.read_timeout if state.out else first
            if stdout.is_alive() and time.monotonic() - state.last_data > allowed:
                proc.kill()
                proc.wait()
                if state.out:
                    raise NetworkError(
                        f"The response stalled: no data for {self.options.read_timeout:g}s (read timeout)",
                        causes=["The server or a gateway is slow or hanging"],
                    )
                raise NetworkError(
                    f"No response within {first:g}s (connect and read timeout)",
                    causes=[
                        "The server or a gateway is slow or hanging",
                        "An inspection device holds the connection",
                        "A firewall drops the traffic (no reset is sent)",
                    ],
                )
        stderr.join(5)
        return state


@dataclass
class _Output:
    """curl's output, filled by reader threads."""

    limit: int
    out: bytearray = field(default_factory=bytearray)
    err: bytearray = field(default_factory=bytearray)
    truncated: bool = False
    last_data: float = field(default_factory=time.monotonic)

    def read_stdout(self, stream: IO[bytes], proc: subprocess.Popen[bytes]) -> None:
        while chunk := stream.read1(65536):  # type: ignore[attr-defined]
            self.out.extend(chunk)
            self.last_data = time.monotonic()
            if len(self.out) > self.limit:
                self.truncated = True
                proc.kill()
                return

    def read_stderr(self, stream: IO[bytes]) -> None:
        while chunk := stream.read(65536):
            if len(self.err) < _STDERR_LIMIT:
                self.err.extend(chunk)


def _write_private(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


def _split_stderr(err: bytes) -> tuple[str, dict[str, Any]]:
    text = err.decode("utf-8", "replace")
    messages, sep, tail = text.rpartition(_MARKER)
    if not sep:
        return text.strip(), {}
    try:
        info = json.loads(tail)
    except json.JSONDecodeError:
        info = {}
    lines = [ln.removeprefix("curl: ") for ln in messages.splitlines() if ln.strip()]
    return "; ".join(lines), info if isinstance(info, dict) else {}


@dataclass
class ResponseHead:
    version: str | None
    status: int
    reason: str
    headers: list[tuple[str, str]]


def _parse_head(block: bytes) -> ResponseHead | None:
    lines = block.decode("latin-1").split("\r\n")
    parts = lines[0].split(" ", 2)
    if len(parts) < 2 or not parts[0].startswith("HTTP/") or not parts[1].isdigit():
        return None
    headers = []
    for line in lines[1:]:
        if not line:
            continue
        name, sep, value = line.partition(":")
        if sep:
            headers.append((name.strip(), value.strip()))
    version = {"HTTP/1.0": "HTTP/1.0", "HTTP/1.1": "HTTP/1.1", "HTTP/2": "HTTP/2"}.get(parts[0])
    return ResponseHead(version, int(parts[1]), parts[2] if len(parts) > 2 else "", headers)


def split_response(data: bytes, body_size: int | None) -> tuple[list[ResponseHead], bytes]:
    """Split curl's ``--dump-header -`` output (every response's headers, then the body).

    *body_size* is curl's ``size_download``; without it (output cut short) header blocks are read as
    long as the data starts with a status line.
    """
    if body_size is not None and 0 <= body_size <= len(data):
        head, payload = data[: len(data) - body_size], data[len(data) - body_size :]
        blocks = [b for b in head.split(b"\r\n\r\n") if b]
        parsed = [_parse_head(b) for b in blocks]
        if parsed and all(p is not None for p in parsed):
            return [p for p in parsed if p is not None], payload
    blocks_out: list[ResponseHead] = []
    rest = data
    while rest.startswith(b"HTTP/"):
        end = rest.find(b"\r\n\r\n")
        if end < 0:
            break
        parsed_head = _parse_head(rest[:end])
        if parsed_head is None:
            break
        blocks_out.append(parsed_head)
        rest = rest[end + 4 :]
        if parsed_head.status >= 200 and parsed_head.status not in (401, 407):
            break
    return blocks_out, rest


# -- error classification ---------------------------------------------------------------------

_SCHANNEL_ERRORS: list[tuple[tuple[str, ...], type[EASProbeError], str, str | None, list[str]]] = [
    (
        ("SEC_E_UNTRUSTED_ROOT", "CERT_E_UNTRUSTEDROOT", "CERT_E_CHAINING"),
        TLSError,
        "Server certificate verification failed (untrusted issuer)",
        "Pass the issuing CA with --ca-bundle, or trust it in the Windows certificate store.",
        ["The server uses a private CA", "A TLS-intercepting proxy re-signs the connection"],
    ),
    (
        ("SEC_E_WRONG_PRINCIPAL", "CERT_E_CN_NO_MATCH"),
        TLSError,
        "Server certificate does not match the host name",
        "Use the host name the certificate was issued for in --url.",
        [],
    ),
    (
        ("SEC_E_CERT_EXPIRED", "CERT_E_EXPIRED"),
        TLSError,
        "A certificate in the chain has expired or is not yet valid",
        None,
        [],
    ),
    (
        ("CRYPT_E_REVOKED",),
        TLSError,
        "The server certificate has been revoked",
        None,
        [],
    ),
    (
        ("CRYPT_E_REVOCATION_OFFLINE", "CRYPT_E_NO_REVOCATION_CHECK"),
        TLSError,
        "Revocation of the server certificate could not be checked",
        "Make the CA's CRL or OCSP responder reachable. --revocation-best-effort accepts certificates "
        "whose revocation status cannot be determined (revoked certificates are still refused).",
        ["The CRL distribution point or OCSP responder is not reachable from here", "A private CA without CRL"],
    ),
    (
        ("SEC_E_ILLEGAL_MESSAGE",),
        TLSError,
        "The server ended the TLS handshake with an alert",
        "Run 'easprobe connect' to see whether the server requests a client certificate.",
        [
            "The server did not accept the client certificate (for example an untrusted issuer, revocation "
            "or a missing clientAuth EKU); the alert does not say which",
            "The server requires a client certificate and none was sent",
            "No common TLS version or cipher suite",
        ],
    ),
    (
        ("SEC_I_INCOMPLETE_CREDENTIALS",),
        TLSError,
        "The server requested a client certificate and none was sent",
        "Give one with --cert-thumbprint; 'easprobe cert-list' shows the certificates with a private key.",
        ["No client certificate was given"],
    ),
    (
        ("SEC_E_CERT_UNKNOWN",),
        TLSError,
        "The TLS peer reported a certificate as unknown (the reason is not given)",
        "Check the certificate with 'easprobe cert-info --cert-thumbprint ...'.",
        ["The issuer of the client certificate is not trusted by the server", "The certificate has expired"],
    ),
    (
        ("SEC_E_ALGORITHM_MISMATCH", "SEC_E_UNSUPPORTED_FUNCTION"),
        TLSError,
        "No TLS version or cipher suite in common with the server",
        "See --tls-min-version and the TLS settings of Windows.",
        ["TLS 1.0/1.1 are disabled in Windows while the server needs them, or the reverse"],
    ),
    (
        ("SEC_E_NO_CREDENTIALS", "SEC_E_INTERNAL_ERROR", "NTE_BAD_KEYSET", "NTE_PERM", "SEC_E_KEY_SET_NOT_FOUND"),
        CertificateError,
        "Windows could not use the private key of the client certificate",
        "Run 'easprobe cert-info --cert-thumbprint ...' to check that the certificate has an accessible private key.",
        ["The key is on a smart card or TPM that is not available", "The key needs a PIN or consent prompt"],
    ),
]


def classify_curl_error(code: int, message: str, options: TransportOptions | None = None) -> EASProbeError:
    """Map a curl exit code and error message to an EASProbe error with the failing layer."""
    msg = message.strip() or f"curl exit code {code}"
    upper = msg.upper()
    proxy = bool(options and options.proxy)
    for markers, cls, summary, hint, causes in _SCHANNEL_ERRORS:
        if any(m in upper for m in markers):
            return cls(f"{summary}: {msg}", hint=hint, causes=causes)
    if code == 58 or "FAILED TO FIND CERTIFICATE" in upper or "CERT STORE" in upper:
        return CertificateError(
            f"curl could not use the client certificate: {msg}",
            hint="Run 'easprobe cert-list' and check the thumbprint and that a private key is present.",
        )
    if code in (5, 97) or (proxy and code == 7):
        return ProxyError(
            f"Proxy connection failed: {msg}",
            hint="Check --proxy and that the proxy is running.",
            causes=["The proxy is not listening on that address", "The proxy refused the CONNECT request"],
        )
    if code == 56 and ("AFTER CONNECT" in upper or "CONNECT PHASE" in upper or "CONNECT TUNNEL" in upper):
        return ProxyError(f"The proxy refused the tunnel: {msg}")
    if code == 6:
        return NetworkError(
            f"DNS resolution failed: {msg}",
            causes=["The host name does not exist in DNS or DNS is not reachable from here"],
        )
    if code == 7:
        summary, causes = classify_connection_error(msg)
        return NetworkError(f"{summary}: {msg}", causes=causes)
    if code == 28:
        connect = options.connect_timeout if options else None
        if "CONNECT" in upper or "RESOLV" in upper:
            return NetworkError(
                f"TCP connection not established within {connect}s: {msg}",
                causes=["A firewall drops the traffic (no reset is sent)", "Wrong host or port", "The host is down"],
            )
        return NetworkError(
            f"Connected, but the response stalled: {msg}",
            causes=["The server or a gateway is slow or hanging", "An inspection device holds the connection"],
        )
    if code in (35, 53, 54, 59, 60, 64, 66, 80, 83, 90, 91, 98):
        # Exit code 60 is a failed server certificate verification whatever the TLS library's wording.
        summary, hint, causes = classify_ssl_error(("certificate verify failed: " if code == 60 else "") + msg)
        return TLSError(f"{summary}: {msg}", hint=hint, causes=causes)
    if code == 77:
        return ConfigError(f"curl could not read the CA bundle: {msg}")
    if code in (52, 55, 56):
        summary, causes = classify_connection_error(msg)
        if summary == "Connection failed":
            summary = "The connection was closed before a complete response arrived"
        return NetworkError(f"{summary}: {msg}", causes=causes)
    if code in (1, 2, 3, 4, 43):
        return ConfigError(f"curl rejected the request settings (exit code {code}): {msg}")
    return NetworkError(f"curl failed (exit code {code}): {msg}")
