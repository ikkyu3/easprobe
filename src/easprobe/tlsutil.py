"""Shared TLS context construction and TLS error classification."""

from __future__ import annotations

import ssl
from pathlib import Path

from .certificates import ClientCertificate
from .errors import ConfigError

_TLS_VERSIONS = {
    "1.0": ssl.TLSVersion.TLSv1,
    "1.1": ssl.TLSVersion.TLSv1_1,
    "1.2": ssl.TLSVersion.TLSv1_2,
    "1.3": ssl.TLSVersion.TLSv1_3,
}


def make_ssl_context(
    *,
    verify: bool = True,
    ca_bundle: str | None = None,
    min_version: str = "default",
    client_cert: ClientCertificate | None = None,
) -> ssl.SSLContext:
    """Build a client SSL context.

    Certificate verification is on by default. ``ca_bundle`` is *added* to the
    system trust store (useful for an interception proxy CA such as Burp's).
    """
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    if ca_bundle:
        try:
            ctx.load_verify_locations(cafile=str(Path(ca_bundle).expanduser()))
        except (ssl.SSLError, OSError) as exc:
            raise ConfigError(f"Cannot load CA bundle {ca_bundle}: {exc}") from exc
    if min_version != "default":
        if min_version not in _TLS_VERSIONS:
            raise ConfigError(f"Unknown TLS version {min_version!r}")
        ctx.minimum_version = _TLS_VERSIONS[min_version]
        if min_version in ("1.0", "1.1"):
            # Legacy protocol versions need the security level lowered in OpenSSL 3.
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if client_cert is not None:
        client_cert.load_into(ctx)
    # Allow TLS 1.3 post-handshake client authentication if the server asks.
    ctx.post_handshake_auth = True
    return ctx


def classify_ssl_error(text: str) -> tuple[str, str | None, list[str]]:
    """Return (summary, hint, possible causes) for an OpenSSL error message."""
    t = text.lower()
    if "certificate_verify_failed" in t or "certificate verify failed" in t:
        if "self-signed" in t or "self signed" in t or "unable to get local issuer" in t:
            return (
                "Server certificate verification failed (untrusted issuer)",
                "Pass the issuing CA with --ca-bundle. Use --insecure only for diagnosis.",
                [
                    "The server uses a private or self-signed CA",
                    "A TLS-intercepting proxy or inspection device re-signs the connection",
                    "The server does not send its intermediate certificates",
                ],
            )
        if "hostname mismatch" in t or "ip address mismatch" in t:
            return (
                "Server certificate does not match the host name",
                "Use the host name the certificate was issued for in --url.",
                ["The URL uses an IP address or alias not in the certificate's SANs", "Wrong virtual host or LB pool"],
            )
        if "expired" in t:
            return ("Server certificate has expired", None, ["Expired certificate on the server or the gateway"])
        return ("Server certificate verification failed", "Use --ca-bundle for private CAs.", [])
    if "certificate required" in t:
        return (
            "The TLS peer sent a certificate_required alert: it expects a client certificate",
            "Provide one with --client-cert (PEM/PKCS#12) or, on Windows, --cert-thumbprint.",
            ["Client certificate authentication is set to 'Require' on IIS or on a TLS-terminating device"],
        )
    if "bad certificate" in t or "unknown ca" in t or "certificate unknown" in t or "unsupported certificate" in t:
        return (
            "The TLS peer answered with a certificate alert (the alert does not give the reason)",
            "Run 'easprobe cert-info' and compare the issuer with the CAs the server trusts.",
            [
                "The client certificate's issuing CA is not trusted by the server",
                "The certificate is expired, revoked or lacks the clientAuth EKU",
                "The chain sent by the client is incomplete",
            ],
        )
    if "wrong version number" in t or "record layer failure" in t:
        return (
            "TLS handshake failed: the peer did not answer with TLS",
            "Check the URL scheme, the port and --proxy.",
            ["The port serves plain HTTP or another protocol", "A proxy returned an HTTP error instead of a tunnel"],
        )
    if "unsupported protocol" in t or "no protocols available" in t or "protocol version" in t:
        return (
            "No mutually supported TLS protocol version",
            "See --tls-min-version.",
            ["The server only supports TLS versions disabled in this OpenSSL build (e.g. TLS 1.0/1.1)"],
        )
    if "handshake failure" in t:
        return (
            "TLS handshake failure",
            None,
            [
                "No common cipher suite or signature algorithm",
                "The server requires a client certificate and none was sent (TLS 1.2)",
            ],
        )
    if "unexpected eof" in t or "eof occurred" in t:
        return (
            "The connection was closed during the TLS handshake",
            "Run 'easprobe connect' to see whether the server requests a client certificate.",
            [
                "A firewall, IPS or load balancer terminated the connection",
                "The server refused the TLS parameters",
                "The server requires a client certificate; with TLS 1.3 its refusal can arrive as a closed "
                "connection instead of an alert",
            ],
        )
    return ("TLS error", None, [])
