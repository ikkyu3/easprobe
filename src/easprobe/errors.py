"""Error types. The category tells the user which layer failed and selects the exit code."""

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


class EASProbeError(Exception):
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


class ConfigError(EASProbeError):
    category = ErrorCategory.CONFIG


class CredentialError(EASProbeError):
    category = ErrorCategory.CREDENTIALS


class CertificateError(EASProbeError):
    category = ErrorCategory.CERTIFICATE


class NetworkError(EASProbeError):
    category = ErrorCategory.NETWORK


class ProxyError(EASProbeError):
    category = ErrorCategory.PROXY


class TLSError(EASProbeError):
    category = ErrorCategory.TLS


class AuthenticationError(EASProbeError):
    category = ErrorCategory.AUTHENTICATION


class WBXMLError(EASProbeError):
    category = ErrorCategory.WBXML


class WBXMLDecodeError(WBXMLError):
    def __init__(self, message: str, *, offset: int | None = None, hint: str | None = None) -> None:
        if offset is not None:
            message = f"{message} (at byte offset {offset} / 0x{offset:X})"
        super().__init__(message, hint=hint)
        self.offset = offset


class WBXMLEncodeError(WBXMLError):
    pass


class XMLInputError(EASProbeError):
    category = ErrorCategory.XML


class StateError(EASProbeError):
    category = ErrorCategory.STATE


class SafetyError(EASProbeError):
    """An operation was refused by a safety guard."""

    category = ErrorCategory.SAFETY


class LimitExceededError(EASProbeError):
    category = ErrorCategory.LIMIT


class ProtocolError(EASProbeError):
    category = ErrorCategory.PROTOCOL


class UsageError(EASProbeError):
    category = ErrorCategory.USAGE
