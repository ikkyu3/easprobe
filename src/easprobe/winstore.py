"""Read-only access to the Windows certificate store ``CurrentUser\\MY`` (Windows only, via ctypes).

Lists certificates with their SHA-1 thumbprint and reports whether a private key is associated and
whether Windows allows exporting it. A key is opened silently (no PIN or consent prompt) only to read
its export policy; it is never exported or used here. The TLS handshake that uses the key is done by
Schannel inside curl (see :mod:`easprobe.curl`).
"""

from __future__ import annotations

import hashlib
import string
import sys
from dataclasses import dataclass
from typing import Any

from cryptography import x509

from .certificates import CertificateInfo, certificate_warnings, describe_certificate
from .errors import CertificateError, ConfigError

STORE_LOCATION = "CurrentUser\\MY"
# Characters that copying a thumbprint from the Windows certificate dialog or PowerShell brings along.
_IGNORED = frozenset(" \t:\u200e\u200f\u202a\u202c\ufeff")


def normalize_thumbprint(value: str) -> str:
    cleaned = "".join(ch for ch in value if ch not in _IGNORED).upper()
    if len(cleaned) != 40 or any(ch not in string.hexdigits for ch in cleaned):
        raise ConfigError(
            "A certificate thumbprint must be the 40 hexadecimal digits of the SHA-1 hash",
            hint="Run 'easprobe cert-list' to see the thumbprints in CurrentUser\\MY.",
        )
    return cleaned


@dataclass
class StoreCertificate:
    der: bytes
    has_private_key: bool
    key_exportable: bool | None = None  # None: unknown (key not accessible without a prompt)
    key_provider: str | None = None
    location: str = STORE_LOCATION

    @property
    def thumbprint(self) -> str:
        return hashlib.sha1(self.der, usedforsecurity=False).hexdigest().upper()

    @property
    def certificate(self) -> x509.Certificate:
        return x509.load_der_x509_certificate(self.der)

    @property
    def info(self) -> CertificateInfo:
        return describe_certificate(self.certificate)

    @property
    def curl_spec(self) -> str:
        """The value curl's ``--cert`` takes for this certificate with Schannel."""
        return f"{self.location}\\{self.thumbprint}"

    def as_dict(self) -> dict[str, Any]:
        return {
            **self.info.as_dict(),
            "thumbprint": self.thumbprint,
            "store": self.location,
            "private_key": self.has_private_key,
            "key_exportable": self.key_exportable,
            "key_provider": self.key_provider,
        }

    def warnings(self) -> list[str]:
        out = certificate_warnings(self.info)
        if not self.has_private_key:
            out.insert(0, "no private key is associated with this certificate")
        return out


def available() -> bool:
    return sys.platform == "win32"


def list_certificates() -> list[StoreCertificate]:
    if sys.platform != "win32":
        raise ConfigError(
            "The Windows certificate store is only available on Windows",
            hint="On other systems use a certificate file with --client-cert (PEM or PKCS#12).",
        )
    return _enumerate()


def find_certificate(thumbprint: str) -> StoreCertificate:
    wanted = normalize_thumbprint(thumbprint)
    for cert in list_certificates():
        if cert.thumbprint == wanted:
            return cert
    raise CertificateError(
        f"No certificate with thumbprint {wanted} in {STORE_LOCATION}",
        hint="Run 'easprobe cert-list' to see the certificates in the store.",
    )


if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    _CERT_STORE_PROV_SYSTEM_W = 10
    _CERT_SYSTEM_STORE_CURRENT_USER = 1 << 16
    _CERT_STORE_OPEN_EXISTING_FLAG = 0x4000
    _CERT_STORE_READONLY_FLAG = 0x8000
    _CERT_KEY_PROV_INFO_PROP_ID = 2
    _CRYPT_ACQUIRE_SILENT_FLAG = 0x40
    _CRYPT_ACQUIRE_PREFER_NCRYPT_KEY_FLAG = 0x20000
    _CERT_NCRYPT_KEY_SPEC = 0xFFFFFFFF
    _NCRYPT_ALLOW_EXPORT_FLAG = 0x1
    _NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG = 0x2
    _KP_PERMISSIONS = 6
    _CRYPT_EXPORT = 0x4

    class _CertContext(ctypes.Structure):
        _fields_ = [
            ("dwCertEncodingType", wintypes.DWORD),
            ("pbCertEncoded", ctypes.POINTER(ctypes.c_ubyte)),
            ("cbCertEncoded", wintypes.DWORD),
            ("pCertInfo", ctypes.c_void_p),
            ("hCertStore", ctypes.c_void_p),
        ]

    class _KeyProvInfo(ctypes.Structure):
        _fields_ = [
            ("pwszContainerName", wintypes.LPWSTR),
            ("pwszProvName", wintypes.LPWSTR),
            ("dwProvType", wintypes.DWORD),
            ("dwFlags", wintypes.DWORD),
            ("cProvParam", wintypes.DWORD),
            ("rgProvParam", ctypes.c_void_p),
            ("dwKeySpec", wintypes.DWORD),
        ]

    _PCCERT = ctypes.POINTER(_CertContext)
    _HANDLE = ctypes.c_size_t  # HCRYPTPROV / NCRYPT_KEY_HANDLE / HCRYPTKEY are ULONG_PTR

    _crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    _ncrypt = ctypes.WinDLL("ncrypt", use_last_error=True)
    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    _crypt32.CertOpenStore.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
    ]
    _crypt32.CertOpenStore.restype = ctypes.c_void_p
    _crypt32.CertCloseStore.argtypes = [ctypes.c_void_p, wintypes.DWORD]
    _crypt32.CertCloseStore.restype = wintypes.BOOL
    _crypt32.CertEnumCertificatesInStore.argtypes = [ctypes.c_void_p, _PCCERT]
    _crypt32.CertEnumCertificatesInStore.restype = _PCCERT
    _crypt32.CertFreeCertificateContext.argtypes = [_PCCERT]
    _crypt32.CertFreeCertificateContext.restype = wintypes.BOOL
    _crypt32.CertGetCertificateContextProperty.argtypes = [
        _PCCERT,
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD),
    ]
    _crypt32.CertGetCertificateContextProperty.restype = wintypes.BOOL
    _crypt32.CryptAcquireCertificatePrivateKey.argtypes = [
        _PCCERT,
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.POINTER(_HANDLE),
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.BOOL),
    ]
    _crypt32.CryptAcquireCertificatePrivateKey.restype = wintypes.BOOL
    _ncrypt.NCryptGetProperty.argtypes = [
        _HANDLE,
        wintypes.LPCWSTR,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.DWORD,
    ]
    _ncrypt.NCryptGetProperty.restype = ctypes.c_long
    _ncrypt.NCryptFreeObject.argtypes = [_HANDLE]
    _ncrypt.NCryptFreeObject.restype = ctypes.c_long
    _advapi32.CryptGetUserKey.argtypes = [_HANDLE, wintypes.DWORD, ctypes.POINTER(_HANDLE)]
    _advapi32.CryptGetUserKey.restype = wintypes.BOOL
    _advapi32.CryptGetKeyParam.argtypes = [
        _HANDLE,
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.DWORD,
    ]
    _advapi32.CryptGetKeyParam.restype = wintypes.BOOL
    _advapi32.CryptDestroyKey.argtypes = [_HANDLE]
    _advapi32.CryptDestroyKey.restype = wintypes.BOOL
    _advapi32.CryptReleaseContext.argtypes = [_HANDLE, wintypes.DWORD]
    _advapi32.CryptReleaseContext.restype = wintypes.BOOL

    def _provider(ctx: Any) -> tuple[bool, str | None]:
        size = wintypes.DWORD(0)
        if not _crypt32.CertGetCertificateContextProperty(ctx, _CERT_KEY_PROV_INFO_PROP_ID, None, ctypes.byref(size)):
            return False, None
        buf = ctypes.create_string_buffer(size.value)
        if not _crypt32.CertGetCertificateContextProperty(ctx, _CERT_KEY_PROV_INFO_PROP_ID, buf, ctypes.byref(size)):
            return True, None
        info = ctypes.cast(buf, ctypes.POINTER(_KeyProvInfo)).contents
        return True, info.pwszProvName

    def _cng_exportable(handle: int) -> bool | None:
        policy = wintypes.DWORD(0)
        got = wintypes.DWORD(0)
        status = _ncrypt.NCryptGetProperty(
            handle, "Export Policy", ctypes.byref(policy), ctypes.sizeof(policy), ctypes.byref(got), 0
        )
        if status != 0:
            return None
        return bool(policy.value & (_NCRYPT_ALLOW_EXPORT_FLAG | _NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG))

    def _capi_exportable(handle: int, key_spec: int) -> bool | None:
        key = _HANDLE(0)
        if not _advapi32.CryptGetUserKey(handle, key_spec, ctypes.byref(key)):
            return None
        try:
            perms = wintypes.DWORD(0)
            size = wintypes.DWORD(ctypes.sizeof(perms))
            if not _advapi32.CryptGetKeyParam(key.value, _KP_PERMISSIONS, ctypes.byref(perms), ctypes.byref(size), 0):
                return None
            return bool(perms.value & _CRYPT_EXPORT)
        finally:
            _advapi32.CryptDestroyKey(key.value)

    def _exportable(ctx: Any) -> bool | None:
        handle = _HANDLE(0)
        key_spec = wintypes.DWORD(0)
        caller_frees = wintypes.BOOL(False)
        flags = _CRYPT_ACQUIRE_SILENT_FLAG | _CRYPT_ACQUIRE_PREFER_NCRYPT_KEY_FLAG
        if not _crypt32.CryptAcquireCertificatePrivateKey(
            ctx, flags, None, ctypes.byref(handle), ctypes.byref(key_spec), ctypes.byref(caller_frees)
        ):
            return None
        cng = key_spec.value == _CERT_NCRYPT_KEY_SPEC
        try:
            return _cng_exportable(handle.value) if cng else _capi_exportable(handle.value, key_spec.value)
        finally:
            if caller_frees.value:
                if cng:
                    _ncrypt.NCryptFreeObject(handle.value)
                else:
                    _advapi32.CryptReleaseContext(handle.value, 0)

    def _enumerate() -> list[StoreCertificate]:
        name = ctypes.c_wchar_p("MY")
        flags = _CERT_SYSTEM_STORE_CURRENT_USER | _CERT_STORE_OPEN_EXISTING_FLAG | _CERT_STORE_READONLY_FLAG
        store = _crypt32.CertOpenStore(
            ctypes.c_void_p(_CERT_STORE_PROV_SYSTEM_W), 0, None, flags, ctypes.cast(name, ctypes.c_void_p)
        )
        if not store:
            raise CertificateError(f"Cannot open {STORE_LOCATION}: {ctypes.FormatError(ctypes.get_last_error())}")
        out: list[StoreCertificate] = []
        ctx = None
        try:
            ctx = _crypt32.CertEnumCertificatesInStore(store, None)
            while ctx:
                c = ctx.contents
                der = ctypes.string_at(c.pbCertEncoded, c.cbCertEncoded)
                has_key, provider = _provider(ctx)
                exportable = _exportable(ctx) if has_key else None
                out.append(StoreCertificate(der, has_key, exportable, provider))
                ctx = _crypt32.CertEnumCertificatesInStore(store, ctx)
        finally:
            if ctx:
                _crypt32.CertFreeCertificateContext(ctx)
            _crypt32.CertCloseStore(store, 0)
        return out

else:

    def _enumerate() -> list[StoreCertificate]:
        raise ConfigError("The Windows certificate store is only available on Windows")
