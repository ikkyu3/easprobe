"""A small *mock* ActiveSync server for local tests.

This is NOT Exchange. It implements just enough of [MS-ASHTTP]/[MS-ASCMD]/
[MS-ASPROV] behaviour to exercise the client: OPTIONS, Basic/NTLM auth,
optional TLS client certificates, two-phase Provision, FolderSync, Sync,
GetItemEstimate, Settings, ItemOperations Fetch and SendMail. Passing tests
against this server does not mean a real Exchange server behaves the same.
"""

from __future__ import annotations

import base64
import datetime as dt
import ipaddress
import ssl
import threading
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from easprobe.query import parse_query
from easprobe.wbxml import decode, encode

E_ = ET.Element


def el(ns: str, name: str, text: str | None = None, *children: ET.Element) -> ET.Element:
    e = ET.Element(f"{{{ns}}}{name}")
    if text is not None:
        e.text = text
    for c in children:
        e.append(c)
    return e


# ---------------------------------------------------------------------------
# PKI
# ---------------------------------------------------------------------------
@dataclass
class PKI:
    directory: Path
    ca_pem: Path
    server_cert: Path
    server_key: Path
    client_pem_combined: Path  # cert + unencrypted key
    client_crt: Path
    client_key_encrypted: Path  # password "keypass"
    client_p12: Path  # password "p12pass"
    other_ca_client_pem: Path  # client cert signed by an untrusted CA
    ca_key: Path
    crl: Path  # empty CRL (DER), published at crl_url when one is given
    crl_url: str | None = None


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(
    subject: str,
    issuer_name: x509.Name,
    pub: Any,
    signer: Any,
    *,
    ca: bool,
    eku: Any = None,
    san: list[x509.GeneralName] | None = None,
    crl_url: str | None = None,
) -> x509.Certificate:
    now = dt.datetime.now(dt.UTC)
    b = (
        x509.CertificateBuilder()
        .subject_name(_name(subject))
        .issuer_name(issuer_name)
        .public_key(pub)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=not ca,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=ca,
                crl_sign=ca,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    )
    if eku:
        b = b.add_extension(x509.ExtendedKeyUsage(eku), critical=False)
    if san:
        b = b.add_extension(x509.SubjectAlternativeName(san), critical=False)
    if crl_url and not ca:
        point = x509.DistributionPoint([x509.UniformResourceIdentifier(crl_url)], None, None, None)
        b = b.add_extension(x509.CRLDistributionPoints([point]), critical=False)
    return b.sign(signer, hashes.SHA256())


def issue_client_cert(pki: PKI, cn: str = "test-device", key_type: str = "ec") -> tuple[x509.Certificate, Any]:
    """A client certificate (clientAuth) from the test CA, with a new EC P-256 or RSA-2048 key."""
    ca_key = serialization.load_pem_private_key(pki.ca_key.read_bytes(), None)
    ca = x509.load_pem_x509_certificate(pki.ca_pem.read_bytes())
    key: Any = rsa.generate_private_key(65537, 2048) if key_type == "rsa" else ec.generate_private_key(ec.SECP256R1())
    cert = _cert(
        cn,
        ca.subject,
        key.public_key(),
        ca_key,
        ca=False,
        eku=[ExtendedKeyUsageOID.CLIENT_AUTH],
        crl_url=pki.crl_url,
    )
    return cert, key


def make_pki(directory: Path, crl_url: str | None = None) -> PKI:
    """Test CA, server and client certificates. With *crl_url*, leaf certificates name it as their
    CRL distribution point, so that clients that check revocation (Schannel does by default) can."""
    directory.mkdir(parents=True, exist_ok=True)
    pem = serialization.Encoding.PEM
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = _cert("EASProbe Test CA", _name("EASProbe Test CA"), ca_key.public_key(), ca_key, ca=True)
    srv_key = ec.generate_private_key(ec.SECP256R1())
    srv = _cert(
        "localhost",
        ca.subject,
        srv_key.public_key(),
        ca_key,
        ca=False,
        eku=[ExtendedKeyUsageOID.SERVER_AUTH],
        san=[x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))],
        crl_url=crl_url,
    )
    cli_key = ec.generate_private_key(ec.SECP256R1())
    cli = _cert(
        "test-device",
        ca.subject,
        cli_key.public_key(),
        ca_key,
        ca=False,
        eku=[ExtendedKeyUsageOID.CLIENT_AUTH],
        crl_url=crl_url,
    )
    other_ca_key = ec.generate_private_key(ec.SECP256R1())
    other_key = ec.generate_private_key(ec.SECP256R1())
    other = _cert(
        "rogue-device",
        _name("Other CA"),
        other_key.public_key(),
        other_ca_key,
        ca=False,
        eku=[ExtendedKeyUsageOID.CLIENT_AUTH],
    )

    def key_bytes(k: Any, password: bytes | None = None) -> bytes:
        enc = serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption()
        return k.private_bytes(pem, serialization.PrivateFormat.PKCS8, enc)

    p = PKI(
        directory=directory,
        ca_pem=directory / "ca.pem",
        server_cert=directory / "server.pem",
        server_key=directory / "server.key",
        client_pem_combined=directory / "client-combined.pem",
        client_crt=directory / "client.crt",
        client_key_encrypted=directory / "client-enc.key",
        client_p12=directory / "client.p12",
        other_ca_client_pem=directory / "other-client.pem",
        ca_key=directory / "ca.key",
        crl=directory / "ca.crl",
        crl_url=crl_url,
    )
    now = dt.datetime.now(dt.UTC)
    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca.subject)
        .last_update(now - dt.timedelta(minutes=5))
        .next_update(now + dt.timedelta(days=2))
        .add_extension(x509.CRLNumber(1), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    p.crl.write_bytes(crl.public_bytes(serialization.Encoding.DER))
    p.ca_key.write_bytes(key_bytes(ca_key))
    p.ca_pem.write_bytes(ca.public_bytes(pem))
    p.server_cert.write_bytes(srv.public_bytes(pem))
    p.server_key.write_bytes(key_bytes(srv_key))
    p.client_pem_combined.write_bytes(cli.public_bytes(pem) + key_bytes(cli_key))
    p.client_crt.write_bytes(cli.public_bytes(serialization.Encoding.DER))
    p.client_key_encrypted.write_bytes(key_bytes(cli_key, b"keypass"))
    p.client_p12.write_bytes(
        pkcs12.serialize_key_and_certificates(
            b"test", cli_key, cli, [ca], serialization.BestAvailableEncryption(b"p12pass")
        )
    )
    p.other_ca_client_pem.write_bytes(other.public_bytes(pem) + key_bytes(other_key))
    return p


# ---------------------------------------------------------------------------
# Server
# ---------------------------------------------------------------------------
@dataclass
class MockConfig:
    auth: str = "basic"  # basic | ntlm | none
    username: str = "testuser"
    password: str = "Passw0rd!"
    versions: str = "14.0,14.1,16.0,16.1"
    require_provisioning: bool = True
    accept_not_applied_ack: bool = False
    policy: dict[str, str] = field(default_factory=lambda: {"DevicePasswordEnabled": "0", "AllowCamera": "1"})
    redirect_to: str | None = None
    status_override: int | None = None
    slow_seconds: float = 0.0
    set_cookie: bool = False
    no_policy: bool = False  # answer Policy Status 2 ("no policy for this client")
    # Simulate an intermediary or IIS error instead of Exchange for POST requests:
    # "html-200" (gateway login page), "iis-403.7", "challenge-less-401", "empty-200".
    gateway: str | None = None
    autodiscover: str = "settings"  # settings | redirect | error | framework-error
    # OPTIONS variants: "bare-200" (HTTP 200 without ActiveSync headers, as a proxy might answer),
    # "no-commands" (no MS-ASProtocolCommands), "no-server-header" (no optional MS-Server-ActiveSync).
    options_mode: str = "normal"


class MockState:
    def __init__(self, cfg: MockConfig) -> None:
        self.cfg = cfg
        self.requests: list[dict[str, Any]] = []
        self.temp_key = "1111111111"
        self.final_key = "2222222222"
        self.sent_mime: list[bytes] = []
        self.lock = threading.Lock()


def _wbxml_response(handler: BaseHTTPRequestHandler, root: ET.Element | None, status: int = 200) -> None:
    body = encode(root) if root is not None else b""
    handler.send_response(status)
    if body:
        handler.send_header("Content-Type", "application/vnd.ms-sync.wbxml")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: Any

    def log_message(self, format: str, *args: Any) -> None:
        pass

    # -- auth -----------------------------------------------------------
    def _authenticated(self) -> bool:
        cfg: MockConfig = self.server.mock.cfg
        hdr = self.headers.get("Authorization", "")
        if cfg.auth == "none":
            return True
        if cfg.auth == "basic":
            if hdr.startswith("Basic "):
                user, _, pw = base64.b64decode(hdr[6:]).decode().partition(":")
                return user.split("\\")[-1] == cfg.username and pw == cfg.password
            return False
        if cfg.auth == "ntlm":
            import spnego

            if not hdr.startswith("NTLM "):
                return False
            token = base64.b64decode(hdr[5:])
            ctx = getattr(self, "_ntlm", None)
            if ctx is None:
                # Force pyspnego's own NTLM code: on Windows the default is SSPI, which ignores NTLM_USER_FILE.
                ctx = spnego.server(protocol="ntlm", options=spnego.NegotiateOptions.use_ntlm)
                self._ntlm = ctx
            try:
                out = ctx.step(token)
            except Exception:  # noqa: BLE001
                self._ntlm = None
                return False
            if out:
                self._ntlm_challenge = base64.b64encode(out).decode()
                return False
            self._ntlm = None
            return bool(ctx.complete)
        return False

    def _challenge(self) -> None:
        cfg: MockConfig = self.server.mock.cfg
        self.send_response(401)
        if cfg.auth == "basic":
            self.send_header("WWW-Authenticate", 'Basic realm="mock"')
        elif cfg.auth == "ntlm":
            ch = getattr(self, "_ntlm_challenge", None)
            self._ntlm_challenge = None
            self.send_header("WWW-Authenticate", f"NTLM {ch}" if ch else "NTLM")
            self.send_header("WWW-Authenticate", "Negotiate")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _record(self, body: bytes) -> None:
        peer = getattr(self.connection, "getpeercert", None)
        with self.server.mock.lock:
            self.server.mock.requests.append(
                {
                    "method": self.command,
                    "path": self.path,
                    "headers": dict(self.headers.items()),
                    "body": body,
                    "client_cert": peer(binary_form=True) if peer else None,
                }
            )

    # -- handlers -------------------------------------------------------
    def do_OPTIONS(self) -> None:
        self._record(b"")
        cfg: MockConfig = self.server.mock.cfg
        if cfg.options_mode == "bare-200":
            self._raw(200, b"", None, extra=[("Server", "ProxyStub")])
            return
        if not self._authenticated():
            self._challenge()
            return
        self.send_response(200)
        if cfg.options_mode != "no-server-header":
            self.send_header("MS-Server-ActiveSync", "15.20.0000.000-mock")
        self.send_header("MS-ASProtocolVersions", cfg.versions)
        if cfg.options_mode != "no-commands":
            self.send_header(
                "MS-ASProtocolCommands",
                "Sync,SendMail,SmartForward,SmartReply,GetAttachment,FolderSync,FolderCreate,FolderDelete,"
                "FolderUpdate,MoveItems,GetItemEstimate,MeetingResponse,Search,Settings,Ping,ItemOperations,"
                "Provision,ResolveRecipients,ValidateCert,Find",
            )
        if cfg.set_cookie:
            self.send_header("Set-Cookie", "X-MockCookie=abc123; path=/; secure; HttpOnly")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length) if length else b""
        self._record(body)
        mock: MockState = self.server.mock
        cfg = mock.cfg
        if cfg.slow_seconds:
            import time

            time.sleep(cfg.slow_seconds)
        if cfg.gateway == "challenge-less-401":
            self._raw(401, b"", "text/plain", extra=[("Server", "BigIP")])
            return
        if not self._authenticated():
            self._challenge()
            return
        if urlsplit(self.path).path.lower() == "/autodiscover/autodiscover.xml":
            self._autodiscover(body)
            return
        if cfg.gateway == "html-200":
            page = b"<html><head><title>Secure Logon</title></head><body>Please sign in</body></html>"
            self._raw(200, page, "text/html", extra=[("Set-Cookie", "MRHSession=abc; path=/")])
            return
        if cfg.gateway == "iis-403.7":
            page = b"<html><head><title>403 - Forbidden: Access is denied.</title></head><body>HTTP Error 403.7</body>"
            self._raw(403, page, "text/html", extra=[("Server", "Microsoft-IIS/10.0")])
            return
        if cfg.gateway == "empty-200":
            self._raw(200, b"", None, extra=[("request-id", "00000000-0000-0000-0000-000000000000")])
            return
        if cfg.redirect_to:
            self.send_response(451)
            self.send_header("X-MS-Location", cfg.redirect_to)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        q = parse_query(urlsplit(self.path).query)
        if q.encoding == "plain":
            version = self.headers.get("MS-ASProtocolVersion")
            policy_key = self.headers.get("X-MS-PolicyKey")
        else:
            version = q.protocol_version
            policy_key = str(q.policy_key) if q.policy_key is not None else None
        if not q.device_id or not version:
            self.send_response(400)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        root = decode(body).root if body else None
        cmd = q.command
        if cfg.status_override is not None and cmd != "Provision":
            _wbxml_response(
                self,
                el("FolderHierarchy", "FolderSync", None, el("FolderHierarchy", "Status", str(cfg.status_override))),
            )
            return
        if cmd == "Provision":
            self._provision(root, version)
            return
        if cfg.require_provisioning and policy_key != mock.final_key:
            ns = {
                "FolderSync": "FolderHierarchy",
                "Sync": "AirSync",
                "Settings": "Settings",
                "GetItemEstimate": "GetItemEstimate",
                "ItemOperations": "ItemOperations",
                "SendMail": "ComposeMail",
            }.get(cmd, "FolderHierarchy")
            _wbxml_response(self, el(ns, cmd, None, el(ns, "Status", "142")))
            return
        handler = getattr(self, f"_cmd_{cmd}", None)
        if handler is None:
            self.send_response(501)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        handler(root, version)

    def _raw(self, code: int, body: bytes, ctype: str | None, extra: list[tuple[str, str]] | None = None) -> None:
        self.send_response(code)
        for k, v in extra or []:
            self.send_header(k, v)
        if ctype:
            self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _autodiscover(self, body: bytes) -> None:
        kind = self.server.mock.cfg.autodiscover
        ms = "http://schemas.microsoft.com/exchange/autodiscover/mobilesync/responseschema/2006"
        rs = "http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006"
        port = self.server.server_address[1]
        if kind == "framework-error":
            inner = '<Response><Error Time="1" Id="2"><ErrorCode>601</ErrorCode><Message>Provider not found</Message></Error></Response>'
            doc = f'<?xml version="1.0" encoding="utf-8"?><Autodiscover xmlns="{rs}">{inner}</Autodiscover>'
        else:
            if kind == "redirect":
                action = "<Redirect>testuser@other.example.test</Redirect>"
            elif kind == "error":
                action = (
                    "<Error><Status>2</Status><Message>The directory service could not be reached</Message></Error>"
                )
            else:
                action = (
                    f"<Settings><Server><Type>MobileSync</Type><Url>https://localhost:{port}/Microsoft-Server-ActiveSync"
                    "</Url><Name>mail</Name></Server><Server><Type>CertEnroll</Type>"
                    "<Url>https://cert.example.test/CertEnroll</Url><Name/><ServerData>Template</ServerData></Server>"
                    "</Settings>"
                )
            doc = (
                f'<?xml version="1.0" encoding="utf-8"?><Autodiscover xmlns="{rs}"><Response xmlns="{ms}">'
                "<Culture>en:us</Culture><User><DisplayName>Test User</DisplayName>"
                f"<EMailAddress>testuser@example.test</EMailAddress></User><Action>{action}</Action></Response></Autodiscover>"
            )
        self._raw(200, doc.encode(), "text/xml; charset=utf-8")

    def _provision(self, root: ET.Element | None, version: str) -> None:
        mock: MockState = self.server.mock
        assert root is not None
        policy = root.find("{Provision}Policies/{Provision}Policy")
        ack_key = policy.findtext("{Provision}PolicyKey") if policy is not None else None
        has_devinfo = root.find("{Settings}DeviceInformation") is not None
        if ack_key is None and mock.cfg.no_policy:
            pol = el(
                "Provision",
                "Policy",
                None,
                el("Provision", "PolicyType", "MS-EAS-Provisioning-WBXML"),
                el("Provision", "Status", "2"),
            )
            _wbxml_response(
                self,
                el(
                    "Provision",
                    "Provision",
                    None,
                    el("Provision", "Status", "1"),
                    el("Provision", "Policies", None, pol),
                ),
            )
            return
        if ack_key is None:
            if version in ("14.1", "16.0", "16.1") and not has_devinfo:
                _wbxml_response(self, el("Provision", "Provision", None, el("Provision", "Status", "165")))
                return
            if version == "14.0" and has_devinfo:
                _wbxml_response(self, el("Provision", "Provision", None, el("Provision", "Status", "2")))
                return
            doc = el("Provision", "EASProvisionDoc")
            for k, v in mock.cfg.policy.items():
                doc.append(el("Provision", k, v))
            resp = el("Provision", "Provision")
            if has_devinfo:
                resp.append(el("Settings", "DeviceInformation", None, el("Settings", "Status", "1")))
            resp.append(el("Provision", "Status", "1"))
            resp.append(
                el(
                    "Provision",
                    "Policies",
                    None,
                    el(
                        "Provision",
                        "Policy",
                        None,
                        el("Provision", "PolicyType", "MS-EAS-Provisioning-WBXML"),
                        el("Provision", "Status", "1"),
                        el("Provision", "PolicyKey", mock.temp_key),
                        el("Provision", "Data", None, doc),
                    ),
                )
            )
            _wbxml_response(self, resp)
            return
        status = policy.findtext("{Provision}Status") if policy is not None else None
        if ack_key != mock.temp_key:
            _wbxml_response(
                self,
                el(
                    "Provision",
                    "Provision",
                    None,
                    el("Provision", "Status", "1"),
                    el(
                        "Provision",
                        "Policies",
                        None,
                        el(
                            "Provision",
                            "Policy",
                            None,
                            el("Provision", "PolicyType", "MS-EAS-Provisioning-WBXML"),
                            el("Provision", "Status", "5"),
                        ),
                    ),
                ),
            )
            return
        if status != "1" and not mock.cfg.accept_not_applied_ack:
            # Mock behaviour: refuse clients that did not apply the policy (cf. [MS-ASPROV] 3.1.5.2 / 139).
            _wbxml_response(self, el("Provision", "Provision", None, el("Provision", "Status", "139")))
            return
        _wbxml_response(
            self,
            el(
                "Provision",
                "Provision",
                None,
                el("Provision", "Status", "1"),
                el(
                    "Provision",
                    "Policies",
                    None,
                    el(
                        "Provision",
                        "Policy",
                        None,
                        el("Provision", "PolicyType", "MS-EAS-Provisioning-WBXML"),
                        el("Provision", "Status", "1"),
                        el("Provision", "PolicyKey", mock.final_key),
                    ),
                ),
            ),
        )

    def _cmd_FolderSync(self, root: ET.Element | None, version: str) -> None:
        assert root is not None
        key = root.findtext("{FolderHierarchy}SyncKey")
        ns = "FolderHierarchy"
        if key != "0":
            _wbxml_response(
                self,
                el(
                    ns,
                    "FolderSync",
                    None,
                    el(ns, "Status", "1"),
                    el(ns, "SyncKey", "2"),
                    el(ns, "Changes", None, el(ns, "Count", "0")),
                ),
            )
            return
        changes = el(ns, "Changes", None, el(ns, "Count", "3"))
        for sid, name, t in (("1", "Inbox", "2"), ("2", "Sent Items", "5"), ("3", "Calendar", "8")):
            changes.append(
                el(
                    ns,
                    "Add",
                    None,
                    el(ns, "ServerId", sid),
                    el(ns, "ParentId", "0"),
                    el(ns, "DisplayName", name),
                    el(ns, "Type", t),
                )
            )
        _wbxml_response(self, el(ns, "FolderSync", None, el(ns, "Status", "1"), el(ns, "SyncKey", "1"), changes))

    def _cmd_Sync(self, root: ET.Element | None, version: str) -> None:
        assert root is not None
        ns = "AirSync"
        col = root.find("{AirSync}Collections/{AirSync}Collection")
        assert col is not None
        key = col.findtext("{AirSync}SyncKey")
        cid = col.findtext("{AirSync}CollectionId")
        if key == "0" and col.find("{AirSync}GetChanges") is not None:
            # [MS-ASCMD] 2.2.3.84: GetChanges with SyncKey 0 is answered with Status 4.
            _wbxml_response(
                self,
                el(
                    ns,
                    "Sync",
                    None,
                    el(
                        ns,
                        "Collections",
                        None,
                        el(
                            ns,
                            "Collection",
                            None,
                            el(ns, "SyncKey", "0"),
                            el(ns, "CollectionId", cid),
                            el(ns, "Status", "4"),
                        ),
                    ),
                ),
            )
            return
        if key == "0":
            _wbxml_response(
                self,
                el(
                    ns,
                    "Sync",
                    None,
                    el(
                        ns,
                        "Collections",
                        None,
                        el(
                            ns,
                            "Collection",
                            None,
                            el(ns, "SyncKey", "100"),
                            el(ns, "CollectionId", cid),
                            el(ns, "Status", "1"),
                        ),
                    ),
                ),
            )
            return
        if key != "100":
            _wbxml_response(
                self,
                el(
                    ns,
                    "Sync",
                    None,
                    el(
                        ns,
                        "Collections",
                        None,
                        el(
                            ns,
                            "Collection",
                            None,
                            el(ns, "SyncKey", "0"),
                            el(ns, "CollectionId", cid),
                            el(ns, "Status", "3"),
                        ),
                    ),
                ),
            )
            return
        cmds = el(ns, "Commands")
        for i in (1, 2):
            cmds.append(
                el(
                    ns,
                    "Add",
                    None,
                    el(ns, "ServerId", f"{cid}:{i}"),
                    el(
                        ns,
                        "ApplicationData",
                        None,
                        el("Email", "To", '"Test Recipient" <recipient@example.test>'),
                        el("Email", "From", '"Alice Example" <alice@example.test>'),
                        el("Email", "Subject", f"Confidential subject {i}"),
                        el("Email", "DateReceived", "2026-01-01T00:00:00.000Z"),
                        el("Email", "Read", "0"),
                        el(
                            "AirSyncBase",
                            "Body",
                            None,
                            el("AirSyncBase", "Type", "1"),
                            el("AirSyncBase", "EstimatedDataSize", "42"),
                            el("AirSyncBase", "Truncated", "0"),
                            el("AirSyncBase", "Data", f"Secret body text number {i}"),
                        ),
                    ),
                )
            )
        _wbxml_response(
            self,
            el(
                ns,
                "Sync",
                None,
                el(
                    ns,
                    "Collections",
                    None,
                    el(
                        ns,
                        "Collection",
                        None,
                        el(ns, "SyncKey", "101"),
                        el(ns, "CollectionId", cid),
                        el(ns, "Status", "1"),
                        cmds,
                    ),
                ),
            ),
        )

    def _cmd_GetItemEstimate(self, root: ET.Element | None, version: str) -> None:
        assert root is not None
        ns = "GetItemEstimate"
        col = root.find("{GetItemEstimate}Collections/{GetItemEstimate}Collection")
        assert col is not None
        cls_in_options = col.find("{AirSync}Options/{AirSync}Class") is not None
        cid = col.findtext("{GetItemEstimate}CollectionId")
        status = "1" if col.find("{AirSync}SyncKey") is not None else "2"
        resp = el(
            ns,
            "Response",
            None,
            el(ns, "Status", status),
            el(ns, "Collection", None, el(ns, "CollectionId", cid), el(ns, "Estimate", "2" if cls_in_options else "0")),
        )
        _wbxml_response(self, el(ns, "GetItemEstimate", None, resp))

    def _cmd_Settings(self, root: ET.Element | None, version: str) -> None:
        ns = "Settings"
        _wbxml_response(
            self,
            el(
                ns,
                "Settings",
                None,
                el(ns, "Status", "1"),
                el(
                    ns,
                    "UserInformation",
                    None,
                    el(ns, "Status", "1"),
                    el(ns, "Get", None, el(ns, "EmailAddresses", None, el(ns, "SMTPAddress", "testuser@example.test"))),
                ),
            ),
        )

    def _cmd_ItemOperations(self, root: ET.Element | None, version: str) -> None:
        assert root is not None
        ns = "ItemOperations"
        sid = root.findtext("{ItemOperations}Fetch/{AirSync}ServerId")
        _wbxml_response(
            self,
            el(
                ns,
                "ItemOperations",
                None,
                el(ns, "Status", "1"),
                el(
                    ns,
                    "Response",
                    None,
                    el(
                        ns,
                        "Fetch",
                        None,
                        el(ns, "Status", "1"),
                        el("AirSync", "ServerId", sid),
                        el(
                            ns,
                            "Properties",
                            None,
                            el("Email", "Subject", "Fetched"),
                            el(
                                "AirSyncBase",
                                "Body",
                                None,
                                el("AirSyncBase", "Type", "1"),
                                el("AirSyncBase", "EstimatedDataSize", "11"),
                                el("AirSyncBase", "Data", "Hello world"),
                            ),
                        ),
                    ),
                ),
            ),
        )

    def _cmd_SendMail(self, root: ET.Element | None, version: str) -> None:
        assert root is not None
        mime = root.find("{ComposeMail}Mime")
        self.server.mock.sent_mime.append((mime.text or "").encode() if mime is not None else b"")
        _wbxml_response(self, None)


class FileServer:
    """Plain HTTP server on 127.0.0.1 that serves fixed files, e.g. a CRL."""

    def __init__(self) -> None:
        files: dict[str, bytes] = {}
        self.files = files

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                pass

            def do_GET(self) -> None:
                data = files.get(urlsplit(self.path).path)
                self.send_response(200 if data is not None else 404)
                self.send_header("Content-Type", "application/pkix-crl")
                self.send_header("Content-Length", str(len(data or b"")))
                self.end_headers()
                self.wfile.write(data or b"")

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.httpd.daemon_threads = True
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def write_store_pfx(pki: PKI) -> Path:
    """The client certificate without the CA, encrypted with SHA-1/3DES, which every Windows version imports."""
    key = serialization.load_pem_private_key(pki.client_pem_combined.read_bytes(), password=None)
    cert = x509.load_der_x509_certificate(pki.client_crt.read_bytes())
    encryption = (
        serialization.PrivateFormat.PKCS12.encryption_builder()
        .kdf_rounds(2048)
        .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
        .hmac_hash(hashes.SHA1())  # noqa: S303 - test PFX format, not a security decision
        .build(b"p12pass")
    )
    out = pki.client_p12.with_name("client-store.pfx")
    out.write_bytes(pkcs12.serialize_key_and_certificates(b"EASProbe mock client", key, cert, None, encryption))  # type: ignore[arg-type]
    return out


class MockServer:
    def __init__(
        self,
        cfg: MockConfig,
        pki: PKI | None,
        *,
        require_client_cert: bool = False,
        tls: bool = True,
        port: int = 0,
        tls_max: str | None = None,
    ) -> None:
        self.mock = MockState(cfg)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.httpd.mock = self.mock  # type: ignore[attr-defined]
        self.httpd.daemon_threads = True
        if tls:
            assert pki is not None
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(pki.server_cert, pki.server_key)
            if tls_max == "1.2":
                # With TLS 1.2 a missing client certificate fails the handshake itself.
                ctx.maximum_version = ssl.TLSVersion.TLSv1_2
            if require_client_cert:
                ctx.verify_mode = ssl.CERT_REQUIRED
                ctx.load_verify_locations(pki.ca_pem)
            self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        scheme = "https" if tls else "http"
        self.url = f"{scheme}://localhost:{self.port}/Microsoft-Server-ActiveSync"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self) -> MockServer:
        self.thread.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def main() -> None:
    """Run the mock server by hand, e.g. to test EASProbe through Burp Suite (see docs/testing.md)."""
    import argparse
    import time

    ap = argparse.ArgumentParser(description="Local mock ActiveSync server for EASProbe tests (not Exchange).")
    ap.add_argument("--port", type=int, default=8443, help="port on 127.0.0.1 (default 8443)")
    ap.add_argument("--pki-dir", default="mock-pki", help="where to write the generated test CA and certificates")
    ap.add_argument("--require-client-cert", action="store_true", help="require a TLS client certificate")
    ap.add_argument("--no-provisioning", action="store_true", help="do not require Provision before other commands")
    ap.add_argument(
        "--tls12-port",
        type=int,
        help="also listen on this port with TLS 1.2 at most (a missing client certificate then fails the handshake)",
    )
    ap.add_argument(
        "--store-pfx", action="store_true", help="also write the client certificate as a PFX for Import-PfxCertificate"
    )
    args = ap.parse_args()
    # The certificates name a CRL served on 127.0.0.1, so that Schannel's revocation check can succeed.
    crl_server = FileServer()
    pki = make_pki(Path(args.pki_dir), crl_url=f"{crl_server.base}/ca.crl")
    crl_server.files["/ca.crl"] = pki.crl.read_bytes()
    cfg = MockConfig(require_provisioning=not args.no_provisioning)
    servers = [MockServer(cfg, pki, require_client_cert=args.require_client_cert, port=args.port)]
    if args.tls12_port:
        servers.append(
            MockServer(cfg, pki, require_client_cert=args.require_client_cert, port=args.tls12_port, tls_max="1.2")
        )
    for srv in servers:
        srv.__enter__()
    try:
        print(f"URL:                {servers[0].url}")
        if len(servers) > 1:
            print(f"URL (TLS 1.2 max):  {servers[1].url}")
        print(f"User / password:    {cfg.username} / {cfg.password}")
        print(f"Test CA:            {pki.ca_pem}")
        print(f"Client certificate: {pki.client_p12} (password p12pass), {pki.client_pem_combined}")
        if args.store_pfx:
            print(f"For the Windows store: {write_store_pfx(pki)} (password p12pass)")
        print(f"Client cert needed: {'yes' if args.require_client_cert else 'no'}")
        print("Press Ctrl+C to stop.", flush=True)
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    finally:
        for srv in servers:
            srv.__exit__(None, None, None)
        crl_server.close()


if __name__ == "__main__":
    main()
