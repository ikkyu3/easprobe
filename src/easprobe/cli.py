"""Command-line interface for EASProbe."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import __version__, winstore
from .client import CommandResult
from .commands import folders as folders_cmd
from .commands import misc, provision, sendmail
from .commands import sync as sync_cmd
from .config import (
    AUTH_METHODS,
    EVIDENCE_LEVELS,
    QUERY_FORMATS,
    SUPPORTED_PROTOCOL_VERSIONS,
    TLS_VERSIONS,
    TRANSPORTS,
)
from .diagnose import diagnose_http, diagnose_options
from .errors import EASProbeError, ErrorCategory, SafetyError, UsageError
from .evidence import write_private
from .masking import (
    MaskMode,
    console_headers,
    console_text,
    console_url,
    console_value,
    console_xml,
    home_relative,
    mask_identity,
    redact_url,
    xml_label,
)
from .render import (
    Printer,
    diagnosis_dict,
    exchange_summary,
    print_diagnosis,
    print_exchange,
    print_result,
    result_json,
)
from .runtime import Runtime, build_runtime, load_cert, settings_from_args
from .safety import CONFIRM, classify
from .session import StateStore
from .status import HTTP_STATUS_MEANINGS, analyze
from .textfiles import read_text
from .tlsprobe import TLSProbeResult, probe
from .tlsutil import make_ssl_context
from .wbxml import annotated, decode, encode, hexdump, parse_xml, to_xml, unsupported_tags
from .wbxml.codepages import PAGES_BY_NUMBER, page_for_namespace

EXIT_CODES = {
    ErrorCategory.USAGE: 2,
    ErrorCategory.CONFIG: 2,
    ErrorCategory.CREDENTIALS: 2,
    ErrorCategory.CERTIFICATE: 3,
    ErrorCategory.NETWORK: 3,
    ErrorCategory.PROXY: 3,
    ErrorCategory.TLS: 3,
    ErrorCategory.AUTHENTICATION: 4,
    ErrorCategory.HTTP: 5,
    ErrorCategory.EAS_STATUS: 6,
    ErrorCategory.PROTOCOL: 6,
    ErrorCategory.WBXML: 7,
    ErrorCategory.XML: 7,
    ErrorCategory.STATE: 7,
    ErrorCategory.SAFETY: 8,
    ErrorCategory.LIMIT: 9,
}
#: Device policy / provisioning prevents the command (EAS Status 139-145 or HTTP 449).
EXIT_POLICY = 10

DEVICE_NOTICE = (
    "note: POST commands register/update an ActiveSync device partnership for DeviceId {dev} "
    "(DeviceType {dtype}) on the server; it is visible to the mailbox owner and administrators."
)


def _common_output(p: argparse.ArgumentParser) -> None:
    g = p.add_argument_group("output")
    g.add_argument("--json", action="store_true", help="print machine-readable JSON instead of text")
    g.add_argument("-v", "--verbose", action="count", default=0, help="show HTTP headers (credentials masked)")
    g.add_argument(
        "--show-xml", action="store_true", help="print request/response XML (message content and passwords masked)"
    )
    g.add_argument("--show-wbxml", action="store_true", help="print raw WBXML as a hex dump (NOT masked)")
    _mask_options(g)


def _mask_options(g: argparse._ArgumentGroup | argparse.ArgumentParser) -> None:
    m = g.add_mutually_exclusive_group()
    m.add_argument(
        "--mask",
        action="store_true",
        help="also mask the user name, PolicyKey, addresses, subjects and other personal data, "
        "as in evidence files (console and --json)",
    )
    m.add_argument(
        "--unmask",
        action="store_true",
        help="also show message bodies, MIME and passwords in printed XML (credentials, cookies "
        "and NTLM data stay masked; use with care)",
    )


def _network_options(p: argparse.ArgumentParser) -> None:
    t = p.add_argument_group("target")
    t.add_argument("--config", metavar="FILE", help="TOML profile with default settings (no secrets)")
    t.add_argument("--url", help="ActiveSync endpoint URL, e.g. https://mail.example.com/Microsoft-Server-ActiveSync")
    t.add_argument("-u", "--username", help="account name (UPN, DOMAIN\\user or user)")
    t.add_argument("--domain", help="NT domain (prepended as DOMAIN\\user if the username has no domain)")
    t.add_argument("--auth", choices=AUTH_METHODS, help="HTTP authentication method (default: basic)")
    t.add_argument(
        "--no-ntlm-cbt",
        dest="ntlm_cbt",
        action="store_false",
        default=None,
        help="do not send NTLM channel binding tokens (EPA)",
    )
    s = p.add_argument_group("secrets (never passed as plain arguments)")
    s.add_argument("--password-file", metavar="FILE", help="read the password from the first line of FILE")
    s.add_argument("--password-stdin", action="store_true", help="read the password from standard input")
    s.add_argument("--token-file", metavar="FILE", help="read an OAuth bearer token from FILE (--auth bearer)")
    s.add_argument("--cert-password-file", metavar="FILE", help="read the client key/PKCS#12 password from FILE")
    s.add_argument("--no-prompt", action="store_true", help="never prompt interactively")
    c = p.add_argument_group("TLS / client certificate")
    c.add_argument(
        "--client-cert", metavar="FILE", help="client certificate: PEM (cert+key), CRT/CER, or PKCS#12 (.pfx/.p12)"
    )
    c.add_argument(
        "--client-key", metavar="FILE", help="private key file when --client-cert holds only the certificate"
    )
    c.add_argument(
        "--cert-thumbprint",
        metavar="SHA1",
        help="client certificate in the Windows store CurrentUser\\MY, by thumbprint (Windows; sent by curl "
        "with Schannel, so non-exportable keys work)",
    )
    c.add_argument(
        "--ca-bundle",
        metavar="FILE",
        help="trusted CA certificate(s) in PEM, e.g. Burp's CA (requests: added to the system store; curl: replaces it)",
    )
    c.add_argument("--insecure", action="store_true", help="disable TLS certificate verification (diagnosis only)")
    c.add_argument(
        "--allow-http", action="store_true", help="allow a plain http:// endpoint (unencrypted; isolated labs only)"
    )
    c.add_argument("--tls-min-version", choices=TLS_VERSIONS, help="minimum TLS version (default: the TLS library's)")
    c.add_argument(
        "--revocation-best-effort",
        action="store_true",
        help="curl with Schannel: accept a server certificate whose revocation status cannot be checked "
        "(revoked certificates are still refused)",
    )
    d = p.add_argument_group("device identity (use a test identity you manage)")
    d.add_argument("--device-id", help="DeviceId (1-32 alphanumerics); default: random EASP... id stored in state")
    d.add_argument("--device-type", help="DeviceType (default: EASProbe)")
    d.add_argument("--user-agent", help="User-Agent header (default: EASProbe/0.1)")
    d.add_argument(
        "--protocol-version",
        choices=["auto", *SUPPORTED_PROTOCOL_VERSIONS],
        help="EAS protocol version (default: auto = highest common version from OPTIONS)",
    )
    d.add_argument("--query-format", choices=QUERY_FORMATS, help="request URI query format (default: plain)")
    n = p.add_argument_group("network / safety limits")
    n.add_argument(
        "--transport",
        choices=TRANSPORTS,
        help="how requests are sent: requests (Python/OpenSSL) or curl; default auto = curl with "
        "--cert-thumbprint, otherwise requests",
    )
    n.add_argument(
        "--curl",
        dest="curl_path",
        metavar="PATH",
        help="curl executable for the curl transport (default: System32\\curl.exe on Windows, curl in PATH elsewhere)",
    )
    n.add_argument("--proxy", metavar="URL", help="HTTP(S) proxy, e.g. http://127.0.0.1:8080 (Burp)")
    n.add_argument("--timeout", dest="connect_timeout", type=float, metavar="SEC", help="connect timeout (default 10)")
    n.add_argument("--read-timeout", type=float, metavar="SEC", help="read timeout (default 30)")
    n.add_argument("--max-requests", type=int, metavar="N", help="maximum HTTP requests per run (default 20, max 500)")
    n.add_argument("--max-retries", type=int, metavar="N", help="retries on HTTP 503 (default 0, max 3)")
    n.add_argument(
        "--delay", dest="request_delay", type=float, metavar="SEC", help="delay between requests (default 0.5)"
    )
    o = p.add_argument_group("state / evidence")
    o.add_argument("--state-dir", metavar="DIR", help="directory for protocol state (default: XDG state dir)")
    o.add_argument("--no-state", action="store_true", help="do not save protocol state after this run")
    o.add_argument("--evidence-dir", metavar="DIR", help="write an evidence trail (JSON/XML/WBXML) to DIR")
    o.add_argument(
        "--evidence-level",
        choices=EVIDENCE_LEVELS,
        help="minimal | redacted (default) | full (raw, may contain secrets)",
    )
    _common_output(p)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="easprobe",
        description=(
            "Exchange ActiveSync protocol inspection and WBXML tooling.\n"
            "Use only against systems you are explicitly authorised to test."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    def add(name: str, help_text: str, network: bool = True) -> argparse.ArgumentParser:
        sp = sub.add_parser(name, help=help_text, description=help_text)
        if network:
            _network_options(sp)
        return sp

    add(
        "connect",
        "TLS/HTTP connection check without credentials (TLS version, certificate, client-cert request, "
        "auth schemes, redirects, timing)",
    )
    sp = add("options", "HTTP OPTIONS: supported EAS protocol versions and commands")
    sp.add_argument("--anonymous", action="store_true", help="send OPTIONS without credentials")
    sp = add("auth", "check authentication (anonymous vs authenticated OPTIONS; optional mailbox check)")
    sp.add_argument(
        "--mailbox-check",
        action="store_true",
        help="also send FolderSync (SyncKey 0) to verify mailbox access (creates a device partnership)",
    )
    sp = add("provision", "retrieve and assess the EAS device policy (MS-ASPROV)")
    sp.add_argument(
        "--acknowledge",
        action="store_true",
        help="send the acknowledgement phase; Status 1 only if the tool meets every requirement, else 3",
    )
    sp = add("folders", "FolderSync: list folders of the test mailbox")
    sp.add_argument("--reset", action="store_true", help="start from SyncKey 0 instead of the stored key")
    sp = add("sync", "Sync: download item changes from one folder (read-only)")
    _folder_sel(sp)
    sp.add_argument("--window-size", type=int, default=5, help="items per response (1-100, default 5)")
    sp.add_argument("--filter-type", type=int, choices=range(0, 9), metavar="0-8", help="FilterType (time window)")
    sp.add_argument("--body-type", choices=list(sync_cmd.BODY_TYPES), default="plain", help="body preference type")
    sp.add_argument("--truncation", type=int, default=1024, help="body truncation size in bytes (default 1024)")
    sp.add_argument(
        "--pages", type=int, default=1, help="follow MoreAvailable for up to N responses (default 1, max 20)"
    )
    sp.add_argument("--reset", action="store_true", help="re-prime the collection with SyncKey 0")
    sp.add_argument("--show-body", action="store_true", help="print (truncated) body text in the console")
    sp = add("estimate", "GetItemEstimate: number of items to synchronise in a folder")
    _folder_sel(sp)
    sp.add_argument("--filter-type", type=int, choices=range(0, 9), metavar="0-8")
    sp = add("settings", "Settings: read user information (and optionally set device information)")
    sp.add_argument("--oof", action="store_true", help="also read Out-of-Office settings")
    sp.add_argument("--set-device-info", action="store_true", help="send Settings DeviceInformation Set (state change)")
    sp.add_argument("--confirm", action="store_true", help="confirm state-changing operations non-interactively")
    sp = add("fetch", "ItemOperations Fetch: retrieve one item of the test mailbox")
    _folder_sel(sp)
    sp.add_argument("--server-id", required=True, help="ServerId of the item (from 'sync')")
    sp.add_argument("--body-type", choices=list(sync_cmd.BODY_TYPES), default="plain")
    sp.add_argument("--truncation", type=int, default=5120)
    sp.add_argument("--show-body", action="store_true")
    sp = add("send-mail", "SendMail: send ONE message to explicitly given test recipient(s) (state change)")
    sp.add_argument("--to", action="append", required=True, metavar="ADDR", help="recipient (repeat, max 5)")
    sp.add_argument("--subject", default="EASProbe test message")
    body = sp.add_mutually_exclusive_group()
    body.add_argument("--body", default="This is a test message sent by EASProbe.")
    body.add_argument("--body-file", metavar="FILE")
    sp.add_argument("--no-save-in-sent", action="store_true", help="do not set SaveInSentItems")
    sp.add_argument("--confirm", action="store_true", help="confirm sending non-interactively")
    sp = add("request", "send a hand-crafted XML/WBXML command body (allowed commands only, safety-checked)")
    sp.add_argument("--cmd", required=True, help="EAS command name, e.g. FolderSync")
    src = sp.add_mutually_exclusive_group(required=True)
    src.add_argument("--xml", metavar="FILE", help="request body as XML")
    src.add_argument("--wbxml", metavar="FILE", help="request body as WBXML")
    src.add_argument("--empty", action="store_true", help="send without a body")
    sp.add_argument("--param", action="append", default=[], metavar="NAME=VALUE", help="extra URI parameter")
    sp.add_argument("--confirm", action="store_true")
    sp.add_argument("--save-response", metavar="FILE", help="write the raw response body to FILE")

    sp = add(
        "autodiscover",
        "Autodiscover (MS-ASCMD 2.2.1.1) against the explicitly given URL; redirects are reported, not followed",
    )
    sp.add_argument("--email", required=True, help="SMTP address of the test account")

    sp = add("encode", "convert XML to WBXML (offline)", network=False)
    sp.add_argument("input", help="XML file ('-' for stdin)")
    sp.add_argument("-o", "--output", help="output WBXML file (default: hex dump to stdout)")
    sp.add_argument("--hex", action="store_true", help="also print a hex dump")
    sp.add_argument(
        "--protocol-version",
        choices=SUPPORTED_PROTOCOL_VERSIONS,
        help="warn about tags [MS-ASWBXML] does not list for this protocol version",
    )
    sp = add("decode", "convert WBXML to XML (offline)", network=False)
    sp.add_argument("input", help="WBXML file ('-' for stdin); use --from-hex for hex text")
    sp.add_argument("-o", "--output", help="write XML to FILE")
    sp.add_argument("--from-hex", action="store_true", help="input is hexadecimal text")
    sp.add_argument("--lenient", action="store_true", help="do not stop at unknown tokens")
    sp.add_argument("--annotate", action="store_true", help="print a token-by-token annotated dump")
    sp.add_argument("--hex", action="store_true", help="print a hex dump of the input")
    sp.add_argument("--status", action="store_true", help="interpret EAS Status elements")
    sp = add(
        "inspect", "analyse saved traffic: raw HTTP message, Burp 'Save items' XML, or WBXML (offline)", network=False
    )
    sp.add_argument("input", help="file to analyse")
    _mask_options(sp)
    sp.add_argument("--json", action="store_true")
    sp.add_argument(
        "--extract",
        metavar="DIR",
        help="write each WBXML body as .wbxml (raw) and .xml (message content masked unless --unmask) for editing",
    )
    sp = add("codepages", "list WBXML code pages and tokens (offline)", network=False)
    sp.add_argument("--namespace", help="show the tokens of one namespace (e.g. AirSync)")
    sp = add(
        "cert-info",
        "show details of a client certificate file or a certificate in the Windows store (offline)",
        network=False,
    )
    which = sp.add_mutually_exclusive_group(required=True)
    which.add_argument("--client-cert", metavar="FILE")
    which.add_argument("--cert-thumbprint", metavar="SHA1", help="certificate in CurrentUser\\MY (Windows)")
    sp.add_argument("--client-key", metavar="FILE")
    sp.add_argument("--cert-password-file", metavar="FILE")
    sp.add_argument("--no-prompt", action="store_true")
    sp.add_argument("--json", action="store_true")
    _mask_options(sp)
    sp = add(
        "cert-list",
        "list the certificates in the Windows store CurrentUser\\MY with thumbprint, validity and private key "
        "(Windows, offline)",
        network=False,
    )
    sp.add_argument("--json", action="store_true")
    _mask_options(sp)
    sp = add(
        "doctor",
        "check the local setup: Python, dependencies, curl and Schannel, Windows certificate store (offline)",
        network=False,
    )
    sp.add_argument("--curl", dest="curl_path", metavar="PATH", help="curl executable to check")
    sp.add_argument("--json", action="store_true")
    sp = add("state", "show or reset stored protocol state", network=False)
    sp.add_argument("action", choices=["list", "show", "reset"])
    sp.add_argument("--state-dir")
    sp.add_argument("--url")
    sp.add_argument("-u", "--username")
    sp.add_argument("--device-id")
    sp.add_argument("--config")
    return parser


def _folder_sel(sp: argparse.ArgumentParser) -> None:
    g = sp.add_mutually_exclusive_group(required=True)
    g.add_argument("--folder", help="folder display name or ServerId (from 'folders')")
    g.add_argument("--collection-id", help="CollectionId (ServerId of the folder)")


def _confirm(args: argparse.Namespace, what: str) -> bool:
    if getattr(args, "confirm", False):
        return True
    if sys.stdin.isatty():
        print(f"About to: {what}", file=sys.stderr)
        answer = input("Type 'yes' to proceed: ")
        return answer.strip().lower() == "yes"
    return False


def _device_notice(rt: Runtime, p: Printer) -> None:
    if not p.json_mode:
        print(DEVICE_NOTICE.format(dev=rt.state.device_id, dtype=rt.state.device_type), file=sys.stderr)


def _resolve_collection(rt: Runtime, args: argparse.Namespace) -> tuple[str, str | None]:
    if args.collection_id:
        f = rt.state.folders.get(args.collection_id)
        return args.collection_id, folders_cmd.FOLDER_CLASS.get(f.type) if f else None
    f = rt.state.find_folder(args.folder)
    if f is None:
        raise UsageError(
            f"Folder {args.folder!r} not found in stored state (or ambiguous)",
            hint="Run 'easprobe folders' first, or use --collection-id.",
        )
    return f.server_id, folders_cmd.FOLDER_CLASS.get(f.type)


def _show(p: Printer, args: argparse.Namespace, res: CommandResult, key: str) -> None:
    print_result(p, res, show_xml=args.show_xml, show_wbxml=args.show_wbxml)
    p.data.setdefault("results", []).append(result_json(res, include_xml=args.show_xml, mode=p.mode))


def _read_input(path: str) -> bytes:
    if path == "-":
        return sys.stdin.buffer.read()
    try:
        return Path(path).expanduser().read_bytes()
    except OSError as exc:
        raise UsageError(f"Cannot read {path}: {exc}") from exc


def _write_output(path: str, data: bytes | str) -> None:
    """Write output files owner-only (0600 on POSIX): they may contain mailbox data."""
    write_private(Path(path).expanduser(), data)


def _client_cert_source(rt: Runtime) -> str:
    if rt.store_cert is not None:
        return "certificate from the Windows store"
    if rt.client_cert is not None:
        return "certificate file"
    return "no client certificate"


def cmd_connect(args: argparse.Namespace, p: Printer) -> int:
    rt = build_runtime(args, need_auth=False)
    try:
        s = rt.settings
        assert s.url is not None
        p.heading(f"Target {s.url}")
        p.kv("Proxy", redact_url(s.proxy) or "none (direct)")
        curl = rt.curl.as_dict() if rt.curl else None
        p.kv("Transport", rt.transport.name + (f" ({curl['path']}, {curl['ssl_backend']})" if curl else ""))
        p.kv("Client certificate", _client_cert_source(rt))
        p.put("transport", {"name": rt.transport.name, "curl": curl})
        # The probe runs in Python. A store certificate cannot be loaded there, so the probe goes without it
        # and a failed handshake does not stop the request that curl sends with the certificate.
        probe_without_store_cert = rt.store_cert is not None
        tls = None
        if s.url.startswith("https://"):
            rt.transport.reserve(1)
            tls = probe(
                s.url,
                rt.ssl_context,
                proxy=s.proxy,
                timeout=s.connect_timeout,
                client_cert_loaded=rt.client_cert is not None,
                tolerate_handshake_failure=probe_without_store_cert,
            )
            rt.transport.http_requests += 1  # the probe sends one OPTIONS of its own
            print_tls_probe(p, tls, rt)
            if s.proxy:
                p.line(
                    "  ! Through a proxy, TLS details describe the proxy's TLS session if it intercepts (e.g. Burp)."
                )
            p.put("tls", tls.as_dict())
        cert_label = _client_cert_source(rt)
        try:
            result = rt.client.options(authenticate=False, label="connect-options")
        except EASProbeError as exc:
            p.heading(f"HTTP (unauthenticated OPTIONS; {rt.transport.name}, {cert_label})")
            p.line("  The request failed; the error follows.")
            if tls is not None and tls.handshake_error is not None:
                p.line("  ! Both connections failed: the probe without and this request with the " + cert_label + ".")
            p.put("failed_step", "http")
            exc.message = f"Unauthenticated OPTIONS ({rt.transport.name}, {cert_label}) failed: {exc.message}"
            raise
        ex = result.exchange
        p.heading(f"HTTP (unauthenticated OPTIONS; {rt.transport.name}, {cert_label})")
        print_exchange(p, ex, show_headers=args.verbose > 0)
        from .auth import parse_www_authenticate

        schemes = parse_www_authenticate(ex.headers_all("WWW-Authenticate"))
        p.kv("Offered auth schemes", schemes or None)
        p.kv("MS-Server-ActiveSync", ex.header("MS-Server-ActiveSync"))
        p.kv("Server header", ex.header("Server"))
        p.kv("Protocol versions", result.versions or None)
        if tls is not None and tls.handshake_error is not None:
            p.line(
                "  ! The handshake without a client certificate failed, and this request with the "
                + cert_label
                + " got an HTTP response."
            )
        summary = exchange_summary(ex, p.mode)
        summary["transport"] = rt.transport.name
        summary["client_certificate"] = rt.has_client_cert
        p.put("http", summary)
        p.put("auth_schemes", schemes)
        p.put("protocol_versions", result.versions)
        return 0
    finally:
        rt.save_state()
        rt.close()


def print_tls_probe(p: Printer, tls: TLSProbeResult, rt: Runtime) -> None:
    if tls.with_client_certificate:
        p.heading("TLS probe (Python, with the client certificate file)")
    elif rt.store_cert is not None:
        p.heading("TLS probe (Python, WITHOUT the client certificate)")
        p.line("  The certificate from the Windows store is sent only by curl, in the HTTP request below.")
    else:
        p.heading("TLS probe (Python, no client certificate)")
    if tls.handshake_error is not None:
        p.kv("Handshake", "failed")
        p.kv("Error", tls.handshake_error)
        for cause in tls.handshake_error_causes:
            p.line(f"  possible cause (not verified): {cause}")
    p.kv("TLS version", tls.tls_version)
    p.kv("Cipher", tls.cipher)
    p.kv("Handshake time", f"{tls.handshake_ms} ms" if tls.handshake_ms is not None else None)
    p.kv("Certificate verified", tls.verified)
    p.kv("Verification error", tls.verification_error)
    if tls.server_certificate:
        c = tls.server_certificate
        p.kv("Server cert subject", c.subject)
        p.kv("Server cert issuer", c.issuer)
        p.kv("Server cert validity", f"{c.not_before} .. {c.not_after}" + ("  [EXPIRED]" if c.expired else ""))
        p.kv("Server cert SANs", c.subject_alt_names)
        p.kv("Server cert SHA-256", c.sha256)
        p.kv("Server key", c.key_type)
    p.kv(
        "Client cert requested",
        tls.client_cert_requested + (f" ({tls.client_cert_request_phase})" if tls.client_cert_request_phase else ""),
    )
    p.kv("Renegotiation requested", tls.renegotiation_requested or None)
    p.kv("Probe HTTP status line", tls.http_status_line)
    for n in tls.notes:
        p.line(f"  ! {n}")
    if rt.curl is not None and tls.verified is not None and rt.settings.verify_tls:
        p.line(
            "  ! 'Certificate verified' is the probe's result (OpenSSL, revocation not checked). curl verifies the "
            "server certificate again for the request below, with its own trust store and revocation check."
        )
    if tls.handshake_error is not None and rt.store_cert is not None:
        p.line(
            "  ! This failure concerns the connection without a client certificate. It does not show whether "
            "the server accepts the certificate from the Windows store; the request below does."
        )


def cmd_options(args: argparse.Namespace, p: Printer) -> int:
    rt = build_runtime(args, need_auth=not args.anonymous)
    try:
        result = rt.client.options(authenticate=not args.anonymous)
        ex = result.exchange
        p.heading("OPTIONS " + ("(anonymous)" if args.anonymous else f"(auth: {rt.settings.auth})"))
        print_exchange(p, ex, show_headers=args.verbose > 0)
        p.kv("MS-Server-ActiveSync", result.server_version)
        p.kv("Protocol versions", result.versions or "(header absent)")
        p.kv("Commands", result.commands or "(header absent)")
        p.kv("Version selected by tool", result.selected_version or "none in common")
        unsupported = [v for v in result.versions if v not in SUPPORTED_PROTOCOL_VERSIONS]
        p.kv("Versions not implemented here", unsupported or None)
        p.line("  ! An OPTIONS response does not prove that authentication or mailbox access succeeded.")
        if ex.status_code == 200 and not result.is_activesync:
            p.line("  ! HTTP 200, but MS-ASProtocolVersions is missing: this is not an ActiveSync OPTIONS response.")
            diag = diagnose_options(ex, via_proxy=bool(rt.settings.proxy))
            print_diagnosis(p, diag)
            p.put("diagnosis", diagnosis_dict(diag, p.mode))
        elif ex.status_code != 200:
            diag = diagnose_http(ex, auth_method=rt.settings.auth, client_cert=rt.has_client_cert)
            print_diagnosis(p, diag)
            p.put("diagnosis", diagnosis_dict(diag, p.mode))
        elif not result.commands:
            p.line("  ! MS-ASProtocolCommands is missing ([MS-ASHTTP] 2.2.4.1.2 lists it in OPTIONS responses).")
        p.put(
            "options",
            {
                "http": exchange_summary(ex, p.mode),
                "versions": result.versions,
                "commands": result.commands,
                "server_version": result.server_version,
                "selected_version": result.selected_version,
                "activesync_response": result.is_activesync,
            },
        )
        if result.is_activesync and result.selected_version and rt.settings.protocol_version == "auto":
            rt.state.protocol_version = result.selected_version
        if result.is_activesync:
            return 0
        return 4 if ex.status_code in (401, 403) else 5
    finally:
        rt.save_state()
        rt.close()


def cmd_auth(args: argparse.Namespace, p: Printer) -> int:
    rt = build_runtime(args, need_auth=True)
    verdict: dict[str, Any] = {}
    try:
        anon = rt.client.options(authenticate=False, label="auth-anonymous-options")
        from .auth import parse_www_authenticate

        p.heading("1. Anonymous OPTIONS")
        print_exchange(p, anon.exchange, show_headers=args.verbose > 0)
        schemes = parse_www_authenticate(anon.exchange.headers_all("WWW-Authenticate"))
        p.kv("Offered auth schemes", schemes or None)
        verdict["anonymous_http_status"] = anon.exchange.status_code
        verdict["offered_schemes"] = schemes
        offered = {s.lower() for s in schemes}
        if rt.settings.auth in ("basic", "ntlm") and schemes and rt.settings.auth not in offered:
            if rt.settings.auth == "ntlm" and "negotiate" in offered:
                p.line("  Server offers Negotiate but not NTLM directly; NTLM is sent inside Negotiate.")
            else:
                p.line(f"  ! Server did not offer '{rt.settings.auth}' (offered: {', '.join(schemes)})")

        authd = rt.client.options(authenticate=True, label="auth-authenticated-options")
        p.heading(
            f"2. Authenticated OPTIONS (auth: {rt.settings.auth}"
            + (", client certificate" if rt.has_client_cert else "")
            + ")"
        )
        print_exchange(p, authd.exchange, show_headers=args.verbose > 0)
        code = authd.exchange.status_code
        verdict["authenticated_http_status"] = code
        accepted = authd.is_activesync
        if accepted:
            msg = "Authenticated OPTIONS returned an ActiveSync response (HTTP 200): the credentials were accepted."
        elif code == 200:
            msg = "HTTP 200 without ActiveSync headers: authentication is not confirmed."
        else:
            msg = f"Authenticated OPTIONS returned HTTP {code}: {HTTP_STATUS_MEANINGS.get(code or 0, '')}"
        p.kv("Result", msg)
        verdict["http_auth"] = msg
        verdict["activesync_response"] = accepted
        if not accepted:
            if code == 200:
                diag = diagnose_options(authd.exchange, via_proxy=bool(rt.settings.proxy))
            else:
                diag = diagnose_http(authd.exchange, auth_method=rt.settings.auth, client_cert=rt.has_client_cert)
            print_diagnosis(p, diag)
            verdict["diagnosis"] = diagnosis_dict(diag, p.mode)
        if accepted and authd.selected_version and rt.settings.protocol_version == "auto":
            rt.state.protocol_version = authd.selected_version

        if args.mailbox_check:
            if not accepted:
                p.line("  ! Skipping mailbox check because authentication was not confirmed.")
            else:
                _device_notice(rt, p)
                p.heading("3. Mailbox check (FolderSync SyncKey 0)")
                res = rt.client.command("FolderSync", folders_cmd.build("0"), label="auth-foldersync")
                _show(p, args, res, "foldersync")
                if res.ok:
                    parsed = folders_cmd.parse(res.response_root)
                    folders_cmd.apply(rt.state, parsed, initial=True)
                    mb = f"Mailbox access confirmed: FolderSync Status 1, {len(parsed.added)} folders."
                elif res.needs_provisioning:
                    mb = (
                        "Authenticated and mailbox reachable, but the server requires provisioning "
                        f"(EAS Status {res.top_status()}). Run 'provision'."
                    )
                else:
                    mb = f"Mailbox access NOT confirmed (outcome {res.outcome})."
                p.kv("Mailbox", mb)
                verdict["mailbox"] = mb
        else:
            p.line("  ! Use --mailbox-check to verify mailbox access (OPTIONS alone does not prove it).")
        p.put("auth", verdict)
        if accepted:
            return 0
        return 4 if code in (401, 403) else 5
    finally:
        rt.save_state()
        rt.close()


def cmd_provision(args: argparse.Namespace, p: Printer) -> int:
    rt = build_runtime(args)
    try:
        _device_notice(rt, p)
        version = rt.client.protocol_version()
        p.heading(f"Provision phase 1: request policy (protocol {version})")
        res = rt.client.command(
            "Provision",
            provision.build_initial(version, _device_information(rt)),
            label="provision-initial",
            policy_key="0",
        )
        # [MS-ASPROV] 3.1.5.1.1: the current policy key is reset to 0 for the initial request.
        rt.state.policy_key = None
        rt.state.policy_acknowledged_status = None
        _show(p, args, res, "provision-initial")
        parsed = provision.parse_response(res.response_root)
        if parsed.remote_wipe or parsed.account_only_remote_wipe:
            p.line("  !!! The server issued a REMOTE WIPE directive for this DeviceId.")
            p.line("  !!! EASProbe does not acknowledge wipe directives. Stop and contact the administrator.")
            p.put("remote_wipe_directive", True)
            return 6
        if not res.ok:
            return _rc(res)
        if not parsed.policies:
            p.line("  The server returned no policy.")
            return 0
        pol = parsed.policies[0]
        if pol.status == 2:
            p.line("  Policy Status 2: no policy is defined for this client ([MS-ASPROV] 3.1.5.2); nothing to apply.")
            p.put("policy", {"type": pol.policy_type, "status": pol.status})
            return 0
        if pol.policy_type != provision.POLICY_TYPE_WBXML:
            p.line(f"  ! Ignoring policy of unsupported type {pol.policy_type!r} ([MS-ASPROV] 3.1.5.1.2.1)")
            return 6
        assessments = provision.assess_policy(pol.settings)
        unmet = [a for a in assessments if a.verdict == provision.UNMET]
        ack_status = provision.honest_ack_status(assessments)
        _print_policy(p, assessments)
        p.kv("Unmet requirements", len(unmet))
        p.kv(
            "Acknowledgement status",
            f"{ack_status} ("
            + ("policy applied: nothing unmet" if ack_status == 1 else "the client did not apply the policy")
            + ")",
        )
        p.put(
            "policy",
            {
                "type": pol.policy_type,
                "status": pol.status,
                "settings": pol.settings,
                "assessment": [a.as_dict() for a in assessments],
                "acknowledgement_status": ack_status,
            },
        )
        if unmet:
            p.line("  EASProbe will not report compliance with these settings. If the server refuses clients")
            p.line("  that cannot apply its policy, mailbox commands fail with EAS Status 139-144; that is a")
            p.line("  policy decision, not an authentication failure.")
        if not args.acknowledge:
            p.line("  Policy retrieved only (phase 1). Use --acknowledge to send the acknowledgement (phase 2).")
            return 0
        if not pol.policy_key:
            p.line("  ! No temporary PolicyKey in the response; cannot acknowledge.")
            return 6
        p.heading(f"Provision phase 2: acknowledgement with Status {ack_status}")
        ack = rt.client.command(
            "Provision",
            provision.build_acknowledgement(pol.policy_key, ack_status),
            label="provision-ack",
            policy_key=pol.policy_key,
        )
        _show(p, args, ack, "provision-ack")
        ack_parsed = provision.parse_response(ack.response_root)
        final = ack_parsed.policies[0] if ack_parsed.policies else None
        if ack.ok and final and final.policy_key:
            rt.state.policy_key = final.policy_key
            rt.state.policy_acknowledged_status = ack_status
            p.kv("Final PolicyKey stored", "yes")
            if ack_status != provision.ACK_SUCCESS:
                review = provision.not_applied_but_accepted()
                p.line("  Review (Status 3 acknowledgement accepted):")
                p.line("    Observed:")
                for item in review.observed:
                    p.line(f"      - {item}")
                p.line(f"    Server behaviour: {review.server_behaviour}")
                p.line("    Possible configuration (not verified):")
                for item in review.possible_configuration:
                    p.line(f"      - {item}")
                p.line("    To confirm with the administrator:")
                for item in review.administrator_checks:
                    p.line(f"      - {item}")
                p.line(f"    Next step: {review.next_step}")
                p.put("acknowledgement_review", review.as_dict())
            return 0
        p.kv("Final PolicyKey", "not issued")
        if ack.ok:
            p.line("  ! Acknowledgement answered without a final PolicyKey.")
        return EXIT_POLICY if ack_status != provision.ACK_SUCCESS else _rc(ack) or 6
    finally:
        rt.save_state()
        rt.close()


def _device_information(rt: Runtime) -> dict[str, str]:
    return {
        "Model": rt.settings.device_model,
        "FriendlyName": "EASProbe test client",
        "OS": rt.settings.device_os,
        "UserAgent": rt.settings.user_agent,
    }


def _print_policy(p: Printer, assessments: list[provision.Assessment]) -> None:
    def shown(v: object) -> str:
        if isinstance(v, list):
            return f"{len(v)} entries"
        return "(empty)" if v in ("", None) else str(v)

    p.heading(f"Policy settings ({len(assessments)})")
    p.table(
        ["Setting", "Value", "Assessment", "Meaning"],
        [[a.name, shown(a.value), a.verdict, a.meaning] for a in assessments],
    )
    unmet = [a for a in assessments if a.verdict == provision.UNMET]
    if unmet:
        p.line("")
        p.line("  Requirements EASProbe does not meet:")
        for a in unmet:
            p.line(f"    - {a.name}={shown(a.value)}: {a.reason}" + (f" ({a.section})" if a.section else ""))


def _rc(res: CommandResult) -> int:
    if res.ok:
        return 0
    if res.http_status in (401, 403):
        return 4
    if res.needs_provisioning:
        return EXIT_POLICY
    return 6 if res.outcome in ("eas-error", "incomplete-response") else 5


def cmd_folders(args: argparse.Namespace, p: Printer) -> int:
    rt = build_runtime(args)
    try:
        _device_notice(rt, p)
        key = "0" if args.reset else rt.state.folder_sync_key
        res = rt.client.command("FolderSync", folders_cmd.build(key), label="foldersync")
        p.heading(f"FolderSync (SyncKey {key})")
        _show(p, args, res, "foldersync")
        if not res.ok:
            if any(s.namespace == "FolderHierarchy" and s.value == 9 for s in res.statuses):
                rt.state.folder_sync_key = "0"
                p.line("  ! Invalid FolderSync key: stored key reset to 0; re-run to resynchronise the hierarchy.")
            return _rc(res)
        parsed = folders_cmd.parse(res.response_root)
        folders_cmd.apply(rt.state, parsed, initial=key == "0")
        p.kv("Changes", f"{len(parsed.added)} added, {len(parsed.updated)} updated, {len(parsed.deleted)} deleted")
        rows = [
            [f.server_id, f.parent_id, f.display_name, f"{f.type} {folders_cmd.FOLDER_TYPES.get(f.type, '')}"]
            for f in sorted(rt.state.folders.values(), key=lambda f: (f.type, f.display_name))
        ]
        p.heading("Folders (stored state)")
        p.table(["ServerId", "ParentId", "DisplayName", "Type"], rows)
        p.put("folders", [f.__dict__ for f in rt.state.folders.values()])
        return 0
    finally:
        rt.save_state()
        rt.close()


def cmd_sync(args: argparse.Namespace, p: Printer) -> int:
    rt = build_runtime(args)
    try:
        if not 1 <= args.pages <= 20:
            raise UsageError("--pages must be between 1 and 20")
        _device_notice(rt, p)
        cid, eas_class = _resolve_collection(rt, args)
        col = rt.state.collection(cid)
        version = rt.client.protocol_version()
        if args.reset or col.sync_key == "0":
            p.heading(f"Sync prime (CollectionId {cid}, SyncKey 0)")
            res = rt.client.command("Sync", sync_cmd.build_initial(cid), label="sync-initial")
            _show(p, args, res, "sync-initial")
            cols = sync_cmd.parse(res.response_root)
            if not res.ok or not cols or not cols[0].sync_key:
                return _rc(res) or 6
            col.sync_key = cols[0].sync_key
            col.eas_class = eas_class
        items_all: list[dict[str, Any]] = []
        for page in range(1, args.pages + 1):
            req = sync_cmd.build_get_changes(
                cid,
                col.sync_key,
                window_size=args.window_size,
                filter_type=args.filter_type,
                body_type=args.body_type,
                truncation_size=args.truncation,
                eas_class=eas_class,
                version=version,
            )
            p.heading(f"Sync GetChanges page {page} (CollectionId {cid}, SyncKey {col.sync_key})")
            res = rt.client.command("Sync", req, label=f"sync-page{page}")
            _show(p, args, res, f"sync-page{page}")
            if not res.ok:
                if any(s.namespace == "AirSync" and s.value == 3 for s in res.statuses):
                    col.sync_key = "0"
                    p.line("  ! Invalid SyncKey: stored key reset to 0; re-run to re-prime.")
                if any(s.namespace == "AirSync" and s.value == 12 for s in res.statuses):
                    p.line("  ! Folder hierarchy changed: run 'easprobe folders' first.")
                return _rc(res)
            cols = sync_cmd.parse(res.response_root)
            if not cols:
                p.line("  No changes (empty Sync response).")
                break
            c = cols[0]
            if c.sync_key:
                col.sync_key = c.sync_key
            col.last_status = c.status
            rows = []
            for it in c.items:
                subj = it.fields.get("Subject") or it.fields.get("FileAs") or ""
                sender = it.fields.get("From", "")
                rows.append(
                    [
                        it.action,
                        it.server_id,
                        console_value(subj, p.mode) or "",
                        console_value(sender, p.mode) or "",
                        it.fields.get("DateReceived", ""),
                        it.body_size if it.body_size is not None else "",
                    ]
                )
                d: dict[str, Any] = {
                    "action": it.action,
                    "server_id": it.server_id,
                    "body_size": it.body_size,
                    "date_received": it.fields.get("DateReceived"),
                }
                if p.mode != "mask":
                    d["fields"] = it.fields
                if args.show_body:
                    d["body"] = it.body_text
                items_all.append(d)
            p.table(["Action", "ServerId", "Subject", "From", "DateReceived", "BodySize"], rows)
            if args.show_body:
                for it in c.items:
                    if it.body_text:
                        p.line(f"  --- body of {it.server_id} (truncated: {it.body_truncated}) ---")
                        p.line(it.body_text[:2000])
            if not c.more_available:
                break
            p.line("  MoreAvailable: yes")
        p.put("items", items_all)
        return 0
    finally:
        rt.save_state()
        rt.close()


def cmd_estimate(args: argparse.Namespace, p: Printer) -> int:
    rt = build_runtime(args)
    try:
        _device_notice(rt, p)
        cid, eas_class = _resolve_collection(rt, args)
        col = rt.state.collection(cid)
        if col.sync_key == "0":
            raise UsageError(
                "GetItemEstimate needs a primed sync state for this collection",
                hint="Run 'easprobe sync' for the folder first (MS-ASCMD: Status 3 'not primed').",
            )
        version = rt.client.protocol_version()
        req = misc.build_estimate(cid, col.sync_key, version=version, eas_class=eas_class, filter_type=args.filter_type)
        res = rt.client.command("GetItemEstimate", req, label="getitemestimate")
        p.heading(f"GetItemEstimate (CollectionId {cid})")
        _show(p, args, res, "estimate")
        for e in misc.parse_estimate(res.response_root):
            p.kv(f"Estimate for {e.collection_id}", e.estimate)
        p.put("estimates", [e.__dict__ for e in misc.parse_estimate(res.response_root)])
        return _rc(res)
    finally:
        rt.save_state()
        rt.close()


def cmd_settings(args: argparse.Namespace, p: Printer) -> int:
    rt = build_runtime(args)
    try:
        _device_notice(rt, p)
        rc = 0
        res = rt.client.command("Settings", misc.build_settings_get_user_information(), label="settings-userinfo")
        p.heading("Settings UserInformation Get")
        _show(p, args, res, "settings")
        parsed = misc.parse_settings(res.response_root)
        _print_sections(p, parsed)
        rc = rc or _rc(res)
        if args.oof:
            res = rt.client.command("Settings", misc.build_settings_get_oof(), label="settings-oof")
            p.heading("Settings Oof Get")
            _show(p, args, res, "settings-oof")
            _print_sections(p, misc.parse_settings(res.response_root))
            rc = rc or _rc(res)
        if args.set_device_info:
            info = _device_information(rt)
            if not _confirm(args, f"send Settings DeviceInformation Set for DeviceId {rt.state.device_id}"):
                raise SafetyError("Settings Set not confirmed", hint="Use --confirm.")
            res = rt.client.command(
                "Settings",
                misc.build_settings_set_device_information(info),
                label="settings-deviceinfo-set",
                confirmed=True,
            )
            p.heading("Settings DeviceInformation Set")
            _show(p, args, res, "settings-set")
            rc = rc or _rc(res)
        return rc
    finally:
        rt.save_state()
        rt.close()


def _print_sections(p: Printer, parsed: misc.SettingsResult) -> None:
    p.kv("Settings Status", parsed.status)
    for name, values in parsed.sections.items():
        p.line(f"  [{name}]")
        for k, v in values.items():
            if k in ("SMTPAddress", "PrimarySmtpAddress", "UserDisplayName", "AccountName"):
                v = [console_value(x, p.mode) for x in v] if isinstance(v, list) else console_value(str(v), p.mode)
            p.kv(k, v, indent=4)


def cmd_fetch(args: argparse.Namespace, p: Printer) -> int:
    rt = build_runtime(args)
    try:
        _device_notice(rt, p)
        cid, _ = _resolve_collection(rt, args)
        req = misc.build_fetch(cid, args.server_id, body_type=args.body_type, truncation_size=args.truncation)
        res = rt.client.command("ItemOperations", req, label="itemoperations-fetch")
        p.heading(f"ItemOperations Fetch (CollectionId {cid}, ServerId {args.server_id})")
        _show(p, args, res, "fetch")
        _, fetched = misc.parse_fetch(res.response_root)
        for f in fetched:
            p.kv("Fetch status", f.status)
            p.kv("Body size", f.body_size)
            if args.show_body and f.body_text:
                p.line("  --- body (truncated to 2000 chars) ---")
                p.line(f.body_text[:2000])
        return _rc(res)
    finally:
        rt.save_state()
        rt.close()


def cmd_send_mail(args: argparse.Namespace, p: Printer) -> int:
    try:
        body = read_text(args.body_file) if args.body_file else args.body
    except (OSError, UnicodeDecodeError) as exc:
        raise UsageError(f"Cannot read {args.body_file} as UTF-8 or UTF-16 text: {exc}") from exc
    mime = sendmail.build_mime(to=args.to, subject=args.subject, body=body)
    rt = build_runtime(args)
    try:
        version = rt.client.protocol_version()
        req = sendmail.build(mime, version=version, save_in_sent=not args.no_save_in_sent)
        what = f"send ONE e-mail to {', '.join(args.to)} (subject {args.subject!r}) from {rt.settings.username}"
        if not _confirm(args, what):
            raise SafetyError("SendMail not confirmed", hint="Use --confirm to send non-interactively.")
        _device_notice(rt, p)
        res = rt.client.command("SendMail", req, label="sendmail", confirmed=True)
        p.heading("SendMail")
        _show(p, args, res, "sendmail")
        if res.ok:
            p.kv("Result", "Accepted by the server (empty response). Delivery is not verified by this tool.")
        return _rc(res)
    finally:
        rt.save_state()
        rt.close()


def cmd_request(args: argparse.Namespace, p: Printer) -> int:
    root = None
    if args.xml:
        root = parse_xml(_read_input(args.xml))
    elif args.wbxml:
        root = decode(_read_input(args.wbxml)).root
    verdict = classify(args.cmd, root)
    confirmed = False
    if verdict.level == CONFIRM:
        confirmed = _confirm(args, f"send {args.cmd}: " + "; ".join(verdict.reasons))
    params: dict[str, str | bytes] = {}
    for item in args.param:
        if "=" not in item:
            raise UsageError(f"--param expects NAME=VALUE, got {item!r}")
        k, v = item.split("=", 1)
        params[k] = v
    rt = build_runtime(args)
    try:
        _device_notice(rt, p)
        if root is not None:
            version = rt.client.protocol_version()
            for issue in unsupported_tags(root, version):
                print(f"warning: not defined for protocol {version}: {issue}", file=sys.stderr)
        res = rt.client.command(args.cmd, root, label=f"request-{args.cmd}", parameters=params, confirmed=confirmed)
        p.heading(f"{args.cmd} (hand-crafted)")
        args.show_xml = True if not p.json_mode else args.show_xml
        _show(p, args, res, "request")
        if args.save_response:
            _write_output(args.save_response, res.exchange.response_body)
            p.kv("Raw response saved to", args.save_response)
        return _rc(res)
    finally:
        rt.save_state()
        rt.close()


def cmd_autodiscover(args: argparse.Namespace, p: Printer) -> int:
    from urllib.parse import urlsplit

    from .commands import autodiscover as ad
    from .wbxml import parse_xml as parse

    if "@" not in args.email:
        raise UsageError("--email must be an SMTP address")
    args.no_state = True  # no ActiveSync device state is involved
    rt = build_runtime(args)
    try:
        url = rt.settings.url or ""
        if not urlsplit(url).path.lower().endswith("/autodiscover/autodiscover.xml"):
            p.line("  ! The URL does not end with /autodiscover/autodiscover.xml")
        p.heading("Candidate URLs for this domain ([MS-ASCMD] 4.2; not contacted)")
        for u in ad.candidate_urls(args.email):
            p.line(f"  {u}")
        req = ad.build_request(args.email)
        ex = rt.transport.request("POST", headers={"Content-Type": ad.CONTENT_TYPE}, body=ad.request_body(req))
        p.heading("Autodiscover request")
        print_exchange(p, ex, show_headers=args.verbose > 0)
        resp_root = None
        problem = None
        if ex.status_code == 200 and ex.response_body.lstrip()[:1] == b"<":
            try:
                resp_root = parse(ex.response_body)
            except EASProbeError as exc:
                problem = f"Response is not well-formed XML: {exc}"
        elif ex.status_code == 200:
            problem = "HTTP 200 but the body is not XML"
        if rt.evidence:
            from .evidence import EvidenceRecord

            rt.evidence.record(
                EvidenceRecord(ex, "autodiscover", command="Autodiscover", request_root=req, response_root=resp_root)
            )
        if ex.status_code != 200 or problem:
            if problem:
                p.line(f"  ! {problem}")
            diag = diagnose_http(ex, auth_method=rt.settings.auth, client_cert=rt.has_client_cert)
            print_diagnosis(p, diag)
            p.put("diagnosis", diagnosis_dict(diag, p.mode))
            return 4 if ex.status_code in (401, 403) else 5
        assert resp_root is not None
        if args.show_xml:
            p.line(to_xml(console_xml(resp_root, p.mode)))
        res = ad.parse_response(resp_root)
        p.heading(f"Autodiscover result: {res.kind}")

        def shown(value: str | None) -> str | None:
            return console_value(value, p.mode)

        p.kv("Culture", res.culture)
        p.kv("User display name", shown(res.display_name))
        p.kv("User e-mail", shown(res.email))
        origin = urlsplit(url).hostname
        for srv in res.servers:
            note = ""
            if srv.url and urlsplit(srv.url).hostname != origin:
                note = "  (different host; not contacted)"
            p.kv(f"{srv.type or 'Server'} URL", f"{srv.url}{note}")
            p.kv(f"{srv.type or 'Server'} Name", srv.name, indent=4)
            p.kv(f"{srv.type or 'Server'} ServerData", srv.server_data, indent=4)
        if res.redirect:
            domain = res.redirect.rsplit("@", 1)[-1]
            target = domain if p.mode == "mask" else f"{res.redirect}, {domain}"
            p.kv("Redirect", f"to the Autodiscover service for {target} (not followed)")
        if res.kind in ("error", "framework-error"):
            p.kv(
                "Error Status",
                f"{res.error_status} {ad.STATUS_CODES.get(res.error_status or 0, '')}".strip()
                if res.error_status is not None
                else None,
            )
            code_text = ad.FRAMEWORK_ERROR_CODES.get(res.error_code or 0, "")
            p.kv("ErrorCode", f"{res.error_code} {code_text}".strip() if res.error_code else None)
            p.kv("Message", res.error_message)
            p.kv("DebugData", res.debug_data)
        if res.mobilesync_urls:
            p.line("  Next: run 'easprobe options --url <MobileSync URL>' if that endpoint is in scope.")
        p.put(
            "autodiscover",
            {
                "kind": res.kind,
                "display_name": shown(res.display_name),
                "email": shown(res.email),
                "servers": [s.__dict__ for s in res.servers],
                "redirect_domain": res.redirect.rsplit("@", 1)[-1] if res.redirect else None,
                "error_status": res.error_status,
                "error_code": res.error_code,
                "error_message": res.error_message,
                "http": exchange_summary(ex, p.mode),
            },
        )
        return 0 if res.kind in ("settings", "redirect") else 6
    finally:
        rt.close()


def cmd_encode(args: argparse.Namespace, p: Printer) -> int:
    root = parse_xml(_read_input(args.input))
    blob = encode(root)
    if args.protocol_version:
        for issue in unsupported_tags(root, args.protocol_version):
            print(f"warning: not defined for protocol {args.protocol_version}: {issue}", file=sys.stderr)
    if args.output:
        _write_output(args.output, blob)
        p.line(f"Wrote {len(blob)} bytes of WBXML to {args.output}")
    if not args.output or args.hex:
        p.line(hexdump(blob))
    return 0


def cmd_decode(args: argparse.Namespace, p: Printer) -> int:
    data = _read_input(args.input)
    if args.from_hex:
        text = data.decode("ascii", "replace")
        cleaned = "".join(ch for ch in text if ch in "0123456789abcdefABCDEF")
        if len(cleaned) % 2:
            raise UsageError("Hex input has an odd number of digits")
        data = bytes.fromhex(cleaned)
    if args.hex:
        p.line(hexdump(data))
        p.line()
    result = decode(data, strict=not args.lenient, trace=args.annotate)
    for w in result.warnings:
        print(f"warning: {w}", file=sys.stderr)
    if args.annotate:
        p.line(annotated(result.trace))
        p.line()
    xml = to_xml(result.root)
    if args.output:
        _write_output(args.output, xml)
        p.line(f"Wrote XML to {args.output}")
    else:
        p.line(xml.rstrip())
    if args.status:
        for s in analyze(result.root):
            p.line(f"[{'ok ' if s.ok else 'ERR'}] {s.path} = {s.raw}  {s.name + ' - ' if s.name else ''}{s.meaning}")
    return 0


def cmd_inspect(args: argparse.Namespace, p: Printer) -> int:
    from .httpmsg import load_capture
    from .query import parse_query

    data = _read_input(args.input)
    extract = Path(args.extract).expanduser() if args.extract else None
    if extract is not None:
        extract.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(extract, 0o700)
        print(f"warning: raw .wbxml files in {extract} are not masked", file=sys.stderr)
    if data[:1] == b"\x03" and data[2:3] == b"\x6a":
        doc: dict[str, Any] = {}
        p.heading(f"WBXML document {args.input}")
        _inspect_body(p, data, None, doc, "response", None, extract, Path(args.input).stem)
        p.put("document", doc)
        return 0
    items = load_capture(data, args.input)
    out: list[dict[str, Any]] = []
    for index, item in enumerate(items, 1):
        item_url = console_url(item.url, p.mode)
        entry: dict[str, Any] = {"source": item.source, "url": item_url}
        p.heading(f"{item.source}" + (f"  {item_url}" if item_url else ""))
        command = None
        if item.request:
            r = item.request
            target = console_url(r.target, p.mode)
            p.line(f"  Request: {r.method} {target}")
            entry["request"] = {"method": r.method, "target": target, "headers": console_headers(r.headers, p.mode)}
            if r.query:
                try:
                    q = parse_query(r.query)
                    command = q.command
                    policy_key = q.policy_key if q.policy_key is not None else r.header("X-MS-PolicyKey")
                    user = console_value(q.user, p.mode, "user")
                    policy_key = console_value(str(policy_key) if policy_key is not None else None, p.mode, "policykey")
                    p.kv("Query format", q.encoding, 4)
                    p.kv("Cmd", q.command, 4)
                    p.kv("User", user, 4)
                    p.kv("DeviceId", q.device_id, 4)
                    p.kv("DeviceType", q.device_type, 4)
                    p.kv("Protocol version", q.protocol_version or r.header("MS-ASProtocolVersion"), 4)
                    p.kv("PolicyKey", policy_key, 4)
                    p.kv(
                        "Parameters",
                        {k: (v.hex() if isinstance(v, bytes) else v) for k, v in q.parameters.items()} or None,
                        4,
                    )
                    entry["query"] = {
                        "format": q.encoding,
                        "command": q.command,
                        "device_id": q.device_id,
                        "device_type": q.device_type,
                        "protocol_version": q.protocol_version,
                    }
                except EASProbeError as exc:
                    p.line(f"    ! query not parsed: {exc}")
            for k, v in console_headers(r.headers, p.mode):
                if p.verbose:
                    p.line(f"    {k}: {v}")
            _inspect_body(p, r.body, r.header("Content-Type"), entry, "request", command, extract, f"{index:03d}")
        if item.response:
            r = item.response
            meaning = HTTP_STATUS_MEANINGS.get(r.status_code or 0, "")
            p.line(f"  Response: {r.start_line}" + (f"  ({meaning})" if meaning else ""))
            for h in (
                "MS-ASProtocolVersions",
                "MS-ASProtocolCommands",
                "MS-Server-ActiveSync",
                "X-MS-RP",
                "X-MS-Location",
                "X-MS-ASThrottle",
                "WWW-Authenticate",
            ):
                if r.header(h):
                    p.kv(h, dict(console_headers([(h, r.header(h) or "")], p.mode))[h], 4)
            entry["response"] = {"status": r.status_code, "headers": console_headers(r.headers, p.mode)}
            _inspect_body(p, r.body, r.header("Content-Type"), entry, "response", command, extract, f"{index:03d}")
        out.append(entry)
    p.put("items", out)
    return 0


def _inspect_body(
    p: Printer,
    body: bytes,
    ctype: str | None,
    entry: dict[str, Any],
    which: str,
    command: str | None,
    extract: Path | None = None,
    base: str = "",
) -> None:
    if not body:
        p.line(f"    ({which} body empty)")
        return
    if body[:1] != b"\x03":
        p.line(f"    {which} body: {len(body)} bytes, Content-Type {ctype or '-'} (not WBXML)")
        return
    try:
        res = decode(body)
    except EASProbeError as exc:
        p.line(f"    ! {which} WBXML decode error: {exc}")
        entry[f"{which}_error"] = str(exc)
        return
    root = console_xml(res.root, p.mode)
    p.line(f"    --- {which} XML ({xml_label(p.mode)}) ---")
    p.line(to_xml(root, declaration=False).rstrip())
    entry[f"{which}_xml"] = to_xml(root)
    if extract is not None:
        stem = f"{base}-{command or 'item'}-{which}" if base else which
        _write_output(str(extract / f"{stem}.wbxml"), body)
        _write_output(str(extract / f"{stem}.xml"), to_xml(root))
        p.line(f"    saved {stem}.wbxml and {stem}.xml ({xml_label(p.mode)}) to {extract}")
        entry[f"{which}_files"] = [f"{stem}.wbxml", f"{stem}.xml"]
    if which == "response":
        findings = analyze(res.root)
        for s in findings:
            p.line(
                f"    [{'ok ' if s.ok else 'ERR'}] {s.path} = {s.raw}  {s.name + ' - ' if s.name else ''}{s.meaning}"
            )
        entry["eas_statuses"] = [s.as_dict() for s in findings]
        if res.root.tag == "{Provision}Provision":
            parsed = provision.parse_response(res.root)
            for pol in parsed.policies:
                if pol.settings:
                    unmet = [a for a in provision.assess_policy(pol.settings) if a.verdict == provision.UNMET]
                    p.line(f"    Policy: {len(pol.settings)} settings, {len(unmet)} not satisfiable by EASProbe")
    elif command:
        v = classify(command, res.root)
        p.line(
            f"    Safety classification of this request: {v.level}"
            + (f" ({'; '.join(v.reasons)})" if v.reasons else "")
        )


def cmd_codepages(args: argparse.Namespace, p: Printer) -> int:
    if args.namespace:
        page = page_for_namespace(args.namespace)
        if page is None:
            raise UsageError(f"Unknown namespace {args.namespace!r}")
        p.heading(f"Code page {page.number}: {page.namespace}")
        p.table(
            ["Token", "Tag", "Protocol versions"],
            [[f"0x{t:02X}", tag.name, tag.versions] for t, tag in sorted(page.by_token.items())],
        )
        p.put(
            "codepage",
            {
                "number": page.number,
                "namespace": page.namespace,
                "tokens": {f"0x{t:02X}": tag.name for t, tag in page.by_token.items()},
            },
        )
    else:
        p.table(
            ["Page", "Namespace", "Tags"],
            [[n, cp.namespace, len(cp.by_token)] for n, cp in sorted(PAGES_BY_NUMBER.items())],
        )
        p.line("\nSource: [MS-ASWBXML] section 2.1.2.1. Code page 3 (AirNotify) is no longer in use.")
        p.put("codepages", {n: cp.namespace for n, cp in PAGES_BY_NUMBER.items()})
    return 0


def _cert_dict(info: dict[str, Any], mode: MaskMode) -> dict[str, Any]:
    return mask_identity(info) if mode == "mask" else info


def _yes_no(value: bool | None) -> str:
    return "unknown" if value is None else ("yes" if value else "no")


def cmd_cert_info(args: argparse.Namespace, p: Printer) -> int:
    from .config import Settings
    from .credentials import SecretSources

    if args.cert_thumbprint:
        if args.client_key or args.cert_password_file:
            raise UsageError("--client-key and --cert-password-file apply to certificate files only")
        sc = winstore.find_certificate(args.cert_thumbprint)
        info = _cert_dict(sc.as_dict(), p.mode)
        p.heading(f"Client certificate ({sc.location})")
        for k, v in info.items():
            p.kv(k, v)
        for w in sc.warnings():
            p.line(f"  ! {w}")
        if sc.has_private_key and sc.key_exportable is None:
            p.line("  ! The key could not be opened without a prompt (smart card, TPM with PIN or protected key).")
        p.put("certificate", info)
        return 0

    s = Settings(client_cert=args.client_cert, client_key=args.client_key)
    cert = load_cert(s, SecretSources(cert_password_file=args.cert_password_file, interactive=not args.no_prompt))
    assert cert is not None
    info = _cert_dict(cert.info.as_dict(), p.mode)
    p.heading(f"Client certificate ({home_relative(cert.source) if p.mode == 'mask' else cert.source})")
    for k, v in info.items():
        p.kv(k, v)
    p.kv("chain certificates", len(cert.chain))
    for w in cert.warnings():
        p.line(f"  ! {w}")
    # Make sure OpenSSL accepts the pair as well.
    make_ssl_context(client_cert=cert)
    p.kv("OpenSSL load test", "ok (certificate and key loaded into an SSLContext)")
    p.put("certificate", info)
    return 0


def cmd_cert_list(args: argparse.Namespace, p: Printer) -> int:
    certs = winstore.list_certificates()
    p.heading(f"Certificates in {winstore.STORE_LOCATION}")
    rows = []
    entries = []
    for c in certs:
        d = _cert_dict(c.as_dict(), p.mode)
        entries.append(d)
        expiry = d["not_after"][:10] + (" (expired)" if d["expired"] else "")
        eku = "any" if d["client_auth_eku"] is None else _yes_no(d["client_auth_eku"])
        exportable = _yes_no(d["key_exportable"]) if d["private_key"] else "-"
        rows.append([d["thumbprint"], d["subject"], expiry, _yes_no(d["private_key"]), exportable, eku])
    if rows:
        p.table(["Thumbprint", "Subject", "Expires", "Key", "Exportable", "ClientAuth"], rows)
    else:
        p.line("  (no certificates)")
    p.line()
    p.line("  Use a certificate with: --cert-thumbprint <Thumbprint>. 'Key: no' cannot be used for TLS.")
    p.put("store", winstore.STORE_LOCATION)
    p.put("certificates", entries)
    return 0


def cmd_doctor(args: argparse.Namespace, p: Printer) -> int:
    from .doctor import collect

    report = collect(args.curl_path)
    titles = {
        "easprobe": "EASProbe",
        "dependencies": "Python packages",
        "curl": "curl (curl transport)",
        "windows_cert_store": "Windows certificate store (CurrentUser\\MY)",
        "client_certificates": "Client certificate support",
    }
    for key, values in report.sections.items():
        p.heading(titles.get(key, key))
        for k, v in values.items():
            p.kv(k, "not installed" if v is None and key == "dependencies" else v)
    p.heading("Result")
    for problem in report.problems:
        p.line(f"  ! {problem}")
    if not report.problems:
        p.line("  No problems found.")
    p.put("environment", report.sections)
    p.put("problems", report.problems)
    return 0 if not report.problems else 1


def cmd_state(args: argparse.Namespace, p: Printer) -> int:
    s = settings_from_args(args)
    store = StateStore(s.state_dir)
    if args.action == "list":
        rows = [
            [
                st.endpoint,
                st.username,
                st.device_id,
                st.protocol_version or "",
                "yes" if st.policy_key else "no",
                len(st.folders),
            ]
            for st in store.list()
        ]
        p.heading(f"State directory {store.directory}")
        p.table(["Endpoint", "User", "DeviceId", "Version", "PolicyKey", "Folders"], rows)
        return 0
    if not s.url:
        raise UsageError("--url (and --username) are required for show/reset")
    if args.action == "show":
        st = store.load(s.url, s.username or "", s.device_id, s.device_type)
        data = st.to_json()
        if data.get("policy_key"):
            data["policy_key"] = "[present]"
        import json

        p.line(json.dumps(data, indent=2))
        return 0
    removed = store.reset(s.url, s.username or "", s.device_id)
    p.line("State removed." if removed else "No state stored for this target.")
    return 0


COMMANDS: dict[str, Callable[[argparse.Namespace, Printer], int]] = {
    "connect": cmd_connect,
    "options": cmd_options,
    "auth": cmd_auth,
    "provision": cmd_provision,
    "folders": cmd_folders,
    "sync": cmd_sync,
    "estimate": cmd_estimate,
    "settings": cmd_settings,
    "fetch": cmd_fetch,
    "send-mail": cmd_send_mail,
    "request": cmd_request,
    "autodiscover": cmd_autodiscover,
    "encode": cmd_encode,
    "decode": cmd_decode,
    "inspect": cmd_inspect,
    "codepages": cmd_codepages,
    "cert-info": cmd_cert_info,
    "cert-list": cmd_cert_list,
    "doctor": cmd_doctor,
    "state": cmd_state,
}


def _mask_mode(args: argparse.Namespace) -> MaskMode:
    if getattr(args, "mask", False):
        return "mask"
    if getattr(args, "unmask", False):
        return "unmask"
    return "analysis"


def _safe_console() -> None:
    """Never fail on characters the console or a redirected file's encoding cannot represent (Windows code pages)."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(errors="backslashreplace")


def main(argv: list[str] | None = None) -> int:
    _safe_console()
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 2
    p = Printer(
        json_mode=getattr(args, "json", False),
        verbose=getattr(args, "verbose", 0),
        mode=_mask_mode(args),
    )
    for attr in ("show_xml", "show_wbxml"):
        if not hasattr(args, attr):
            setattr(args, attr, False)
    try:
        rc = COMMANDS[args.command](args, p)
        p.flush_json()
        return rc
    except EASProbeError as exc:
        # Error texts can quote URLs (e.g. from urllib3) that contain the User= parameter.
        message, causes = console_text(exc.message, p.mode), [console_text(c, p.mode) for c in exc.causes]
        p.put(
            "error",
            {"category": exc.category.value, "message": message, "possible_causes": causes, "hint": exc.hint},
        )
        p.flush_json()
        print(f"error [{exc.category.value}]: {message}", file=sys.stderr)
        for cause in causes:
            print(f"possible cause (not verified): {cause}", file=sys.stderr)
        if exc.hint:
            print(f"hint: {exc.hint}", file=sys.stderr)
        return EXIT_CODES.get(exc.category, 1)
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130
