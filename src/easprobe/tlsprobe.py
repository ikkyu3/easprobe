"""Low-level TLS probe used by the ``connect`` command.

Reports the negotiated TLS version and cipher, the server certificate,
whether verification succeeds, and whether the server sent a TLS
CertificateRequest (i.e. asked for a client certificate).

CertificateRequest detection uses CPython's ``SSLContext._msg_callback``
debugging hook (present since Python 3.8). It is a private API; if it is not
available the result is reported as ``unknown``. Servers that request client
certificates only after the HTTP request (TLS renegotiation, as IIS does for
per-virtual-directory client certificate settings, or TLS 1.3 post-handshake
auth) are covered by sending one unauthenticated ``OPTIONS`` request over the
probed connection and continuing to observe handshake messages.

The probe presents a client certificate only if one is loaded into the
context (certificate files). A certificate from the Windows store is sent by
curl instead, so for it the probe runs without a certificate and a failed
handshake is recorded (``tolerate_handshake_failure``) rather than raised.
"""

from __future__ import annotations

import base64
import socket
import ssl
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote, urlsplit

from cryptography import x509

from .certificates import CertificateInfo, describe_certificate
from .errors import NetworkError, ProxyError, TLSError
from .masking import redact_url
from .tlsutil import classify_ssl_error
from .transport import classify_connection_error

_HANDSHAKE = 22
_CERTIFICATE_REQUEST = 13
_HELLO_REQUEST = 0


@dataclass
class TLSProbeResult:
    host: str
    port: int
    via_proxy: str | None
    tls_version: str | None = None
    cipher: str | None = None
    alpn: str | None = None
    verified: bool | None = None
    verification_error: str | None = None
    server_certificate: CertificateInfo | None = None
    server_chain_length: int | None = None
    client_cert_requested: str = "unknown"  # "yes", "no", "unknown"
    client_cert_request_phase: str | None = None  # "handshake" or "after-http-request"
    renegotiation_requested: bool = False
    client_cert_sent: bool = False
    #: Whether this probe could present a client certificate if asked.
    with_client_certificate: bool = False
    handshake_error: str | None = None
    handshake_error_causes: list[str] = field(default_factory=list)
    handshake_ms: float | None = None
    http_status_line: str | None = None
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        d = dict(self.__dict__)
        d["server_certificate"] = self.server_certificate.as_dict() if self.server_certificate else None
        return d


def _proxy_connect(proxy: str, host: str, port: int, timeout: float) -> socket.socket:
    p = urlsplit(proxy)
    if p.scheme != "http":
        raise ProxyError("The TLS probe supports only http:// proxies (CONNECT tunnelling)")
    phost = p.hostname or ""
    pport = p.port or 8080
    try:
        sock = socket.create_connection((phost, pport), timeout=timeout)
    except OSError as exc:
        raise ProxyError(f"Cannot connect to proxy {phost}:{pport}: {exc}") from exc
    req = f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n"
    if p.username:
        cred = f"{unquote(p.username)}:{unquote(p.password or '')}".encode()
        req += f"Proxy-Authorization: Basic {base64.b64encode(cred).decode()}\r\n"
    req += "\r\n"
    sock.sendall(req.encode("ascii"))
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
        if len(data) > 65536:
            break
    status_line = data.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    parts = status_line.split()
    if len(parts) < 2 or parts[1] != "200":
        sock.close()
        raise ProxyError(f"Proxy refused CONNECT: {status_line or 'no response'}")
    return sock


def probe(
    url: str,
    ctx: ssl.SSLContext,
    *,
    proxy: str | None = None,
    timeout: float = 10.0,
    send_options: bool = True,
    client_cert_loaded: bool = False,
    tolerate_handshake_failure: bool = False,
) -> TLSProbeResult:
    parts = urlsplit(url)
    host = parts.hostname or ""
    port = parts.port or 443
    path = parts.path or "/"
    result = TLSProbeResult(
        host=host, port=port, via_proxy=redact_url(proxy), with_client_certificate=client_cert_loaded
    )
    if parts.scheme != "https":
        result.notes.append("Endpoint is not HTTPS; no TLS to probe")
        return result

    phase = {"value": "handshake"}
    seen: list[tuple[str, int]] = []

    def _cb(conn: Any, direction: str, version: Any, content_type: Any, msg_type: Any, data: bytes) -> None:
        if direction == "read" and int(content_type) == _HANDSHAKE:
            seen.append((phase["value"], int(msg_type)))

    callback_ok = hasattr(ctx, "_msg_callback")
    if callback_ok:
        try:
            ctx._msg_callback = _cb  # type: ignore[attr-defined]
        except (AttributeError, TypeError):
            callback_ok = False
    try:
        result = _do_probe(
            url, ctx, host, port, path, proxy, timeout, send_options, result, phase, tolerate_handshake_failure
        )
    finally:
        if callback_ok:
            ctx._msg_callback = None  # type: ignore[attr-defined]

    if callback_ok:
        reqs = [p for p, t in seen if t == _CERTIFICATE_REQUEST]
        result.renegotiation_requested = any(t == _HELLO_REQUEST for _, t in seen)
        if reqs:
            result.client_cert_requested = "yes"
            result.client_cert_request_phase = reqs[0]
            result.client_cert_sent = client_cert_loaded
        elif result.tls_version is not None and result.handshake_error is None:
            result.client_cert_requested = "no"
            if not send_options:
                result.notes.append(
                    "Only the handshake was observed; a later (renegotiation) request would not be seen"
                )
    else:
        result.notes.append("Client-certificate request detection unavailable in this Python build")
    return result


def _do_probe(
    url: str,
    ctx: ssl.SSLContext,
    host: str,
    port: int,
    path: str,
    proxy: str | None,
    timeout: float,
    send_options: bool,
    result: TLSProbeResult,
    phase: dict[str, str],
    tolerate_handshake_failure: bool = False,
) -> TLSProbeResult:
    try:
        raw = (
            _proxy_connect(proxy, host, port, timeout)
            if proxy
            else socket.create_connection((host, port), timeout=timeout)
        )
    except ProxyError:
        raise
    except TimeoutError as exc:
        raise NetworkError(
            f"TCP connection to {host}:{port} not established within {timeout}s",
            causes=["A firewall drops the traffic", "Wrong host or port", "The host is down"],
        ) from exc
    except OSError as exc:
        summary, causes = classify_connection_error(str(exc))
        raise NetworkError(f"{summary} ({host}:{port}): {exc}", causes=causes) from exc

    t0 = time.perf_counter()
    try:
        tls = ctx.wrap_socket(raw, server_hostname=host)
    except ssl.SSLCertVerificationError as exc:
        raw.close()
        result.verified = False
        result.verification_error = exc.verify_message or str(exc)
        # Re-run without verification only to describe the certificate the server presented.
        insecure = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        insecure.check_hostname = False
        insecure.verify_mode = ssl.CERT_NONE
        if ctx.minimum_version >= ssl.TLSVersion.TLSv1:
            # Python 3.14 reports the OpenSSL default as SSLv3; copying that value is deprecated.
            insecure.minimum_version = ctx.minimum_version
        if hasattr(ctx, "_msg_callback"):
            insecure._msg_callback = ctx._msg_callback  # type: ignore[attr-defined]
        result.notes.append(
            "Certificate verification failed; certificate details below were collected without verification"
        )
        if result.server_certificate is not None:
            return result
        try:
            return _do_probe(url, insecure, host, port, path, proxy, timeout, False, result, phase)
        except (TLSError, NetworkError) as again:
            result.notes.append(f"Certificate details unavailable: second handshake failed ({again.message})")
            return result
    except ssl.SSLError as exc:
        raw.close()
        summary, hint, causes = classify_ssl_error(str(exc))
        if tolerate_handshake_failure:
            return _handshake_failed(result, f"{summary}: {exc}", causes)
        raise TLSError(f"{summary}: {exc}", hint=hint, causes=causes) from exc
    except OSError as exc:
        raw.close()
        summary, causes = classify_connection_error(str(exc))
        message = f"TLS handshake failed: {summary}: {exc}"
        if tolerate_handshake_failure:
            return _handshake_failed(result, message, causes)
        raise NetworkError(message, causes=causes) from exc

    with tls:
        result.handshake_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        result.tls_version = tls.version()
        c = tls.cipher()
        result.cipher = c[0] if c else None
        result.alpn = tls.selected_alpn_protocol()
        if result.verified is None:
            result.verified = ctx.verify_mode != ssl.CERT_NONE
        der = tls.getpeercert(binary_form=True)
        if der:
            result.server_certificate = describe_certificate(x509.load_der_x509_certificate(der))
        chain_fn = getattr(tls, "get_unverified_chain", None)
        if callable(chain_fn):
            try:
                chain = chain_fn()
                result.server_chain_length = len(chain) if chain else None
            except (ssl.SSLError, ValueError):
                pass
        if send_options:
            phase["value"] = "after-http-request"
            req = f"OPTIONS {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: EASProbe-probe\r\nConnection: close\r\n\r\n"
            try:
                tls.sendall(req.encode("ascii"))
                data = b""
                deadline = time.monotonic() + timeout
                while b"\r\n" not in data and time.monotonic() < deadline:
                    chunk = tls.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                result.http_status_line = data.split(b"\r\n", 1)[0].decode("latin-1", "replace") or None
            except ssl.SSLError as exc:
                summary, _, _ = classify_ssl_error(str(exc))
                result.notes.append(f"TLS error after HTTP request: {summary} ({exc})")
            except OSError as exc:
                result.notes.append(f"Connection error after HTTP request: {exc}")
    if result.verified is False and not result.verification_error:
        result.notes.append("TLS certificate verification is DISABLED (--insecure)")
    return result


def _handshake_failed(result: TLSProbeResult, message: str, causes: list[str]) -> TLSProbeResult:
    result.handshake_error = message
    result.handshake_error_causes = causes
    return result
