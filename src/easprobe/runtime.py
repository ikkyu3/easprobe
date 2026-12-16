"""Builds settings, credentials, transport and client from parsed CLI arguments."""

from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass
from typing import Any

from . import winstore
from .auth import AuthConfig, build_auth
from .certificates import ClientCertificate, load_client_certificate
from .client import EASClient
from .config import Settings, apply_mapping, load_profile
from .credentials import Secret, SecretSources, get_cert_password, get_password, get_token
from .curl import CurlInfo, CurlTLS, CurlTransport, check_auth_support, detect_curl
from .errors import ConfigError
from .evidence import FULL_WARNING, EvidenceRecorder
from .masking import mask_identity, redact_url
from .masking import token as mask_token
from .session import DeviceState, StateStore
from .tlsutil import make_ssl_context
from .transport import RequestsTransport, Transport, TransportOptions
from .winstore import StoreCertificate

# CLI destination name -> Settings attribute
_CLI_TO_SETTINGS = {
    "url": "url",
    "username": "username",
    "domain": "domain",
    "auth": "auth",
    "ntlm_cbt": "ntlm_channel_binding",
    "device_id": "device_id",
    "device_type": "device_type",
    "user_agent": "user_agent",
    "protocol_version": "protocol_version",
    "query_format": "query_format",
    "ca_bundle": "ca_bundle",
    "tls_min_version": "tls_min_version",
    "client_cert": "client_cert",
    "client_key": "client_key",
    "cert_thumbprint": "cert_thumbprint",
    "transport": "transport",
    "curl_path": "curl_path",
    "proxy": "proxy",
    "connect_timeout": "connect_timeout",
    "read_timeout": "read_timeout",
    "max_requests": "max_requests",
    "max_retries": "max_retries",
    "request_delay": "request_delay",
    "state_dir": "state_dir",
    "evidence_dir": "evidence_dir",
    "evidence_level": "evidence_level",
    "password_file": "password_file",
    "cert_password_file": "cert_password_file",
    "token_file": "token_file",
}


def settings_from_args(args: argparse.Namespace) -> Settings:
    s = Settings()
    if getattr(args, "config", None):
        apply_mapping(s, load_profile(args.config), source=args.config)
    for cli_name, attr in _CLI_TO_SETTINGS.items():
        value = getattr(args, cli_name, None)
        if value is not None:
            setattr(s, attr, value)
    if getattr(args, "insecure", False):
        s.verify_tls = False
    if getattr(args, "allow_http", False):
        s.allow_http = True
    if getattr(args, "revocation_best_effort", False):
        s.revocation_best_effort = True
    return s


def select_transport(settings: Settings) -> str:
    """The transport for *settings*: ``auto`` takes curl for a Windows store certificate, else requests."""
    kind = settings.transport
    if settings.revocation_best_effort and not settings.verify_tls:
        raise ConfigError(
            "--revocation-best-effort has no effect with --insecure, which turns off all server certificate "
            "checks including revocation"
        )
    if kind == "auto":
        kind = "curl" if settings.cert_thumbprint else "requests"
    if kind == "requests":
        if settings.cert_thumbprint:
            raise ConfigError(
                "A certificate from the Windows store needs the curl transport (Schannel); "
                "the requests transport uses OpenSSL, which cannot use keys held by Windows",
                hint="Leave --transport at auto, or use a PEM/PKCS#12 file with --client-cert.",
            )
        if settings.revocation_best_effort:
            raise ConfigError("--revocation-best-effort applies to the curl transport with Schannel only")
    else:
        if settings.client_cert:
            raise ConfigError(
                "Certificate files (--client-cert) are used by the requests transport",
                hint="Use --transport requests for PEM/PKCS#12 files, or --cert-thumbprint for the Windows store.",
            )
        if settings.cert_thumbprint and not winstore.available():
            raise ConfigError(
                "--cert-thumbprint uses the Windows certificate store and is only available on Windows",
                hint="On this system use a PEM or PKCS#12 file with --client-cert.",
            )
    return kind


def check_curl_for_store(curl: CurlInfo) -> None:
    if not curl.schannel:
        raise ConfigError(
            f"curl at {curl.path} uses {curl.ssl_backend or 'an unknown TLS library'}, not Schannel; "
            "certificates from the Windows store need a Schannel build",
            hint="Use the curl.exe that ships with Windows (System32), or omit --curl.",
        )


@dataclass
class Runtime:
    settings: Settings
    transport: Transport
    client: EASClient
    store: StateStore
    state: DeviceState
    evidence: EvidenceRecorder | None
    client_cert: ClientCertificate | None
    persist: bool
    ssl_context: Any
    store_cert: StoreCertificate | None = None
    curl: CurlInfo | None = None

    @property
    def has_client_cert(self) -> bool:
        return self.client_cert is not None or self.store_cert is not None

    def save_state(self) -> None:
        if self.persist:
            self.store.save(self.state, requested_device_id=self.settings.device_id)

    def close(self) -> None:
        self.transport.close()


def _secret_sources(args: argparse.Namespace, settings: Settings) -> SecretSources:
    return SecretSources(
        password_file=settings.password_file,
        password_stdin=getattr(args, "password_stdin", False),
        cert_password_file=settings.cert_password_file,
        token_file=settings.token_file,
        interactive=not getattr(args, "no_prompt", False),
    )


def load_cert(settings: Settings, sources: SecretSources) -> ClientCertificate | None:
    if not settings.client_cert:
        return None

    def provider(label: str) -> Secret | None:
        return get_cert_password(sources, prompt_label=label)

    cert = load_client_certificate(settings.client_cert, settings.client_key, password_provider=provider)
    for w in cert.warnings():
        print(f"warning: {w}", file=sys.stderr)
    return cert


def build_runtime(args: argparse.Namespace, *, need_auth: bool = True) -> Runtime:
    settings = settings_from_args(args)
    settings.validate(need_url=True)
    assert settings.url is not None
    sources = _secret_sources(args, settings)

    if not settings.verify_tls:
        print("warning: TLS certificate verification is DISABLED (--insecure)", file=sys.stderr)
    if settings.url.startswith("http://"):
        print("warning: plain HTTP: credentials and mailbox data are sent unencrypted (--allow-http)", file=sys.stderr)

    kind = select_transport(settings)
    client_cert = None
    store_cert = None
    curl = None
    if kind == "curl":
        curl = detect_curl(settings.curl_path)
        if need_auth:
            check_auth_support(curl, settings.auth, ntlm_channel_binding=settings.ntlm_channel_binding)
        if settings.cert_thumbprint:
            check_curl_for_store(curl)
            store_cert = winstore.find_certificate(settings.cert_thumbprint)
            if not store_cert.has_private_key:
                raise ConfigError(
                    f"The certificate {store_cert.thumbprint} has no private key in {store_cert.location}",
                    hint="Import the certificate together with its key (PFX), or enrol it on this account.",
                )
            for w in store_cert.warnings():
                print(f"warning: {w}", file=sys.stderr)
    else:
        client_cert = load_cert(settings, sources)
    # For curl this context only serves the TLS probe of 'connect'; it never holds the store certificate.
    ctx = make_ssl_context(
        verify=settings.verify_tls,
        ca_bundle=settings.ca_bundle,
        min_version=settings.tls_min_version,
        client_cert=client_cert,
    )

    auth_cfg = None
    if need_auth and settings.auth != "none":
        password = None
        token = None
        if settings.auth in ("basic", "ntlm"):
            if not settings.username:
                raise ConfigError(f"--username is required for {settings.auth} authentication")
            password = get_password(sources, username=settings.username)
        elif settings.auth == "bearer":
            token = get_token(sources)
        auth_cfg = AuthConfig(
            method=settings.auth,
            username=settings.username,
            domain=settings.domain,
            password=password,
            token=token,
            ntlm_channel_binding=settings.ntlm_channel_binding,
        )

    options = TransportOptions(
        base_url=settings.url,
        verify=settings.verify_tls,
        ca_bundle=settings.ca_bundle,
        proxy=settings.proxy,
        connect_timeout=settings.connect_timeout,
        read_timeout=settings.read_timeout,
        max_requests=settings.max_requests,
        max_retries=settings.max_retries,
        request_delay=settings.request_delay,
        max_response_bytes=settings.max_response_bytes,
        user_agent=settings.user_agent,
        auth_requests=3 if settings.auth == "ntlm" else 1,
    )
    transport: Transport
    if curl is not None:
        transport = CurlTransport(
            options,
            curl,
            auth=auth_cfg,
            tls=CurlTLS(
                client_cert=store_cert.curl_spec if store_cert else None,
                min_version=settings.tls_min_version,
                revoke_best_effort=settings.revocation_best_effort,
            ),
        )
    else:
        transport = RequestsTransport(options, ctx, auth=build_auth(auth_cfg) if auth_cfg else None)

    store = StateStore(settings.state_dir)
    state = store.load(settings.url, settings.username or "", settings.device_id, settings.device_type)
    state.device_type = settings.device_type
    persist = not getattr(args, "no_state", False)

    evidence = None
    cert_info = store_cert.as_dict() if store_cert else (client_cert.info.as_dict() if client_cert else None)
    if settings.evidence_dir:
        evidence = EvidenceRecorder(settings.evidence_dir, settings.evidence_level)
        if settings.evidence_level == "full":
            print(f"warning: {FULL_WARNING}", file=sys.stderr)
        full = settings.evidence_level == "full"
        evidence.write_manifest(
            {
                "command": getattr(args, "command", None),
                "endpoint": settings.url,
                "username": settings.username
                if full
                else (mask_token(settings.username, "user") if settings.username else None),
                "auth": settings.auth,
                "device_id": state.device_id,
                "device_type": state.device_type,
                "protocol_version_setting": settings.protocol_version,
                "proxy": redact_url(settings.proxy),
                "tls_verification": settings.verify_tls,
                "transport": transport.name,
                "curl": curl.as_dict() if curl else None,
                "client_certificate": None if cert_info is None else (cert_info if full else mask_identity(cert_info)),
            }
        )

    client = EASClient(settings, transport, state, evidence=evidence)
    return Runtime(
        settings, transport, client, store, state, evidence, client_cert, persist, ctx, store_cert=store_cert, curl=curl
    )
