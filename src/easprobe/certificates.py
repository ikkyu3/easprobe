"""TLS client certificate loading (PEM, CRT+KEY, DER, PKCS#12).

The private key is kept in memory. Python's :mod:`ssl` module can only load
key material from files, so :func:`ClientCertificate.load_into` writes the
key to a private temporary file **encrypted with a random one-time
passphrase**, loads it, and deletes the file immediately. The plaintext key
never touches the disk.
"""

from __future__ import annotations

import datetime as dt
import os
import secrets
import ssl
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID

from .credentials import Secret
from .errors import CertificateError

PKCS12_SUFFIXES = {".p12", ".pfx"}
_O_BINARY = getattr(os, "O_BINARY", 0)  # Windows opens descriptors in text mode otherwise

PrivateKey = Any  # cryptography private key types

PasswordProvider = Callable[[str], "Secret | None"]


@dataclass
class CertificateInfo:
    subject: str
    issuer: str
    serial: str
    not_before: str
    not_after: str
    sha256: str
    key_type: str
    expired: bool
    not_yet_valid: bool
    client_auth_eku: bool | None
    subject_alt_names: list[str]

    def as_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


def describe_certificate(cert: x509.Certificate) -> CertificateInfo:
    now = dt.datetime.now(dt.UTC)
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        client_auth: bool | None = ExtendedKeyUsageOID.CLIENT_AUTH in eku
    except x509.ExtensionNotFound:
        client_auth = None
    sans: list[str] = []
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        sans = [str(v.value) for v in san]
    except x509.ExtensionNotFound:
        pass
    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        key_type = f"RSA-{pub.key_size}"
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        key_type = f"EC-{pub.curve.name}"
    elif isinstance(pub, ed25519.Ed25519PublicKey):
        key_type = "Ed25519"
    elif isinstance(pub, ed448.Ed448PublicKey):
        key_type = "Ed448"
    else:
        key_type = type(pub).__name__
    return CertificateInfo(
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        serial=format(cert.serial_number, "X"),
        not_before=cert.not_valid_before_utc.isoformat(),
        not_after=cert.not_valid_after_utc.isoformat(),
        sha256=cert.fingerprint(hashes.SHA256()).hex(":").upper(),
        key_type=key_type,
        expired=now > cert.not_valid_after_utc,
        not_yet_valid=now < cert.not_valid_before_utc,
        client_auth_eku=client_auth,
        subject_alt_names=sans,
    )


def certificate_warnings(info: CertificateInfo) -> list[str]:
    out = []
    if info.expired:
        out.append(f"client certificate expired on {info.not_after}")
    if info.not_yet_valid:
        out.append(f"client certificate is not valid before {info.not_before}")
    if info.client_auth_eku is False:
        out.append("client certificate has an Extended Key Usage without clientAuth")
    return out


@dataclass
class ClientCertificate:
    certificate: x509.Certificate
    chain: list[x509.Certificate]
    private_key: PrivateKey
    source: str

    @property
    def info(self) -> CertificateInfo:
        return describe_certificate(self.certificate)

    def warnings(self) -> list[str]:
        return certificate_warnings(self.info)

    def load_into(self, ctx: ssl.SSLContext) -> None:
        """Load certificate chain and key into *ctx* without writing the key in clear."""
        one_time = secrets.token_urlsafe(32).encode("ascii")
        key_pem = self.private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(one_time),
        )
        cert_pem = b"".join(c.public_bytes(serialization.Encoding.PEM) for c in [self.certificate, *self.chain])
        with tempfile.TemporaryDirectory(prefix="easprobe-") as tmp:
            os.chmod(tmp, 0o700)
            cert_path = Path(tmp) / "cert.pem"
            key_path = Path(tmp) / "key.pem"
            fd = os.open(cert_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_BINARY, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(cert_pem)
            fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_BINARY, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(key_pem)
            try:
                ctx.load_cert_chain(str(cert_path), str(key_path), password=one_time)
            except ssl.SSLError as exc:
                raise CertificateError(f"OpenSSL rejected the client certificate/key: {exc}") from exc
            finally:
                key_path.unlink(missing_ok=True)
                cert_path.unlink(missing_ok=True)


def _read(path: str) -> bytes:
    p = Path(path).expanduser()
    try:
        return p.read_bytes()
    except FileNotFoundError as exc:
        raise CertificateError(f"File not found: {p}") from exc
    except OSError as exc:
        raise CertificateError(f"Cannot read {p}: {exc}") from exc


def _pw(secret: Secret | None) -> bytes | None:
    if secret is None or not secret.reveal():
        return None
    return secret.reveal().encode("utf-8")


def _load_key(data: bytes, password: Secret | None, label: str) -> PrivateKey:
    loader = serialization.load_pem_private_key if b"-----BEGIN" in data else serialization.load_der_private_key
    try:
        return loader(data, password=_pw(password))
    except TypeError as exc:
        # Raised when the key is encrypted but no password was supplied, or vice versa.
        raise CertificateError(
            f"{label}: {exc}", hint="Provide the key password via prompt, --cert-password-file or env."
        ) from exc
    except ValueError as exc:
        raise CertificateError(
            f"{label}: cannot load private key (wrong password or unsupported format): {exc}"
        ) from exc


def _load_certs(data: bytes, label: str) -> list[x509.Certificate]:
    try:
        if b"-----BEGIN CERTIFICATE-----" in data:
            return x509.load_pem_x509_certificates(data)
        return [x509.load_der_x509_certificate(data)]
    except ValueError as exc:
        raise CertificateError(f"{label}: cannot parse certificate: {exc}") from exc


def _public_bytes(obj: Any) -> bytes:
    return bytes(obj.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))


def load_client_certificate(
    cert_path: str,
    key_path: str | None = None,
    *,
    password_provider: PasswordProvider | None = None,
) -> ClientCertificate:
    """Load a client certificate.

    * ``.p12``/``.pfx`` -> PKCS#12 (``key_path`` must be omitted)
    * PEM file containing certificate(s) and key -> combined PEM
    * certificate file (PEM/DER ``.crt``/``.cer``) + separate key file (PEM/DER)

    ``password_provider(label)`` is called only when a password is needed.
    """
    data = _read(cert_path)
    suffix = Path(cert_path).suffix.lower()
    is_p12 = suffix in PKCS12_SUFFIXES or (
        key_path is None and b"-----BEGIN" not in data and not _looks_like_der_cert(data)
    )
    if is_p12:
        if key_path:
            raise CertificateError("A separate key file cannot be combined with a PKCS#12 bundle")
        password: Secret | None = None
        key: Any = None
        cert: x509.Certificate | None = None
        extra: list[x509.Certificate] = []
        for attempt in range(2):
            try:
                key, cert, extra_certs = pkcs12.load_key_and_certificates(data, _pw(password))
                extra = list(extra_certs or [])
                break
            except ValueError as exc:
                if attempt == 0 and password_provider is not None:
                    password = password_provider(f"PKCS#12 file {Path(cert_path).name}")
                    if password is not None:
                        continue
                raise CertificateError(
                    f"Cannot open PKCS#12 file {cert_path}: wrong password or corrupt file ({exc})"
                ) from exc
        if cert is None or key is None:
            raise CertificateError(f"PKCS#12 file {cert_path} does not contain both a certificate and a private key")
        return ClientCertificate(cert, extra, key, source=f"pkcs12:{cert_path}")

    certs = _load_certs(data, cert_path)
    if key_path:
        key_data = _read(key_path)
        label = key_path
    else:
        if b"PRIVATE KEY-----" not in data:
            raise CertificateError(
                f"{cert_path} contains no private key",
                hint="Pass the key with --client-key, or use a combined PEM / PKCS#12 file.",
            )
        key_data = data
        label = cert_path
    key = _try_key(key_data, label, password_provider)
    leaf = _match_leaf(certs, key, label)
    chain = [c for c in certs if c is not leaf]
    return ClientCertificate(leaf, chain, key, source=f"pem:{cert_path}" + (f"+{key_path}" if key_path else ""))


def _looks_like_der_cert(data: bytes) -> bool:
    try:
        x509.load_der_x509_certificate(data)
        return True
    except ValueError:
        return False


def _try_key(data: bytes, label: str, provider: PasswordProvider | None) -> PrivateKey:
    encrypted = b"ENCRYPTED" in data
    if not encrypted:
        try:
            return _load_key(data, None, label)
        except CertificateError:
            if provider is None or b"-----BEGIN" in data:
                raise
    password = provider(f"private key {Path(label).name}") if provider else None
    if password is None:
        raise CertificateError(f"{label}: private key is encrypted but no password was provided")
    return _load_key(data, password, label)


def _match_leaf(certs: list[x509.Certificate], key: PrivateKey, label: str) -> x509.Certificate:
    key_pub = _public_bytes(key.public_key())
    for c in certs:
        if _public_bytes(c.public_key()) == key_pub:
            return c
    raise CertificateError(f"{label}: the private key does not match any certificate in the file")
