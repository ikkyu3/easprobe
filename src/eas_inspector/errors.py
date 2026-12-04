"""Error hierarchy.

Every error raised by EAS Inspector carries a *category* so that the CLI can
tell the user where a problem happened (TLS, certificate, authentication,
HTTP, EAS status, WBXML conversion, ...), instead of a bare "failed".
"""

from __future__ import annotations

from enum import StrEnum


class ErrorCategory(StrEnum):
    """Where in the stack an error originated."""

    CONFIG = "config"
    CREDENTIALS = "credentials"
    CERTIFICATE = "certificate"
    NETWORK = "network"
    PROXY = "proxy"
    TLS = "tls"
    AUTHENTICATION = "authentication"
    HTTP = "http"
    EAS_STATUS = "eas-status"
    WBXML = "wbxml"
    XML = "xml"
    STATE = "state"
    SAFETY = "safety"
    LIMIT = "limit"
    PROTOCOL = "protocol"
    USAGE = "usage"


class EASInspectorError(Exception):
    """Base class for all errors raised by this package."""

    category: ErrorCategory = ErrorCategory.PROTOCOL

    def __init__(self, message: str, *, hint: str | None = None, causes: list[str] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint
        #: Possible explanations. Not verified: the message states what was observed.
        self.causes = causes or []

    def __str__(self) -> str:
        return self.message


class ConfigError(EASInspectorError):
    category = ErrorCategory.CONFIG


class CredentialError(EASInspectorError):
    category = ErrorCategory.CREDENTIALS


class CertificateError(EASInspectorError):
    category = ErrorCategory.CERTIFICATE


class NetworkError(EASInspectorError):
    category = ErrorCategory.NETWORK


class ProxyError(EASInspectorError):
    category = ErrorCategory.PROXY


class TLSError(EASInspectorError):
    category = ErrorCategory.TLS


class AuthenticationError(EASInspectorError):
    category = ErrorCategory.AUTHENTICATION


class HTTPStatusError(EASInspectorError):
    category = ErrorCategory.HTTP

    def __init__(self, message: str, *, status_code: int, hint: str | None = None) -> None:
        super().__init__(message, hint=hint)
        self.status_code = status_code


class EASStatusError(EASInspectorError):
    category = ErrorCategory.EAS_STATUS

    def __init__(self, message: str, *, status: int, hint: str | None = None) -> None:
        super().__init__(message, hint=hint)
        self.status = status


class WBXMLError(EASInspectorError):
    category = ErrorCategory.WBXML


class WBXMLDecodeError(WBXMLError):
    def __init__(self, message: str, *, offset: int | None = None, hint: str | None = None) -> None:
        if offset is not None:
            message = f"{message} (at byte offset {offset} / 0x{offset:X})"
        super().__init__(message, hint=hint)
        self.offset = offset


class WBXMLEncodeError(WBXMLError):
    pass


class XMLInputError(EASInspectorError):
    category = ErrorCategory.XML


class StateError(EASInspectorError):
    category = ErrorCategory.STATE


class SafetyError(EASInspectorError):
    """An operation was refused by a safety guard."""

    category = ErrorCategory.SAFETY


class LimitExceededError(EASInspectorError):
    category = ErrorCategory.LIMIT


class ProtocolError(EASInspectorError):
    category = ErrorCategory.PROTOCOL


class UsageError(EASInspectorError):
    category = ErrorCategory.USAGE
