"""Builds ActiveSync requests ([MS-ASHTTP]) and classifies the responses."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from .config import SUPPORTED_PROTOCOL_VERSIONS, Settings
from .diagnose import Diagnosis, diagnose_result
from .errors import AuthenticationError, ProtocolError, WBXMLError
from .evidence import EvidenceRecord, EvidenceRecorder
from .query import EASQuery, build_query
from .safety import classify, enforce
from .session import DeviceState
from .status import HTTP_STATUS_MEANINGS, StatusFinding, analyze, needs_provisioning
from .transport import HttpExchange, Transport
from .wbxml import decode, encode

WBXML_CONTENT_TYPE = "application/vnd.ms-sync.wbxml"
WBXML_CONTENT_TYPES = (WBXML_CONTENT_TYPE, "application/vnd.ms-sync")

#: Commands whose successful response may have no body: SendMail, SmartForward and SmartReply
#: ([MS-ASCMD] 2.2.1.17, 2.2.1.19, 2.2.1.20) and the empty Sync response (2.2.1.21.2). The spec does
#: not limit these to particular protocol versions.
EMPTY_RESPONSE_OK = frozenset({"SendMail", "SmartForward", "SmartReply", "Sync"})


#: Root element of each command's response ([MS-ASCMD] 2.2.1.x, [MS-ASPROV] 2.2.2.44).
RESPONSE_ROOTS = {
    "FolderSync": "{FolderHierarchy}FolderSync",
    "Sync": "{AirSync}Sync",
    "GetItemEstimate": "{GetItemEstimate}GetItemEstimate",
    "ItemOperations": "{ItemOperations}ItemOperations",
    "Settings": "{Settings}Settings",
    "Provision": "{Provision}Provision",
    "SendMail": "{ComposeMail}SendMail",
    "SmartForward": "{ComposeMail}SmartForward",
    "SmartReply": "{ComposeMail}SmartReply",
    "MoveItems": "{Move}MoveItems",
    "Ping": "{Ping}Ping",
}


def _has_status(elem: ET.Element, ns: str) -> bool:
    return elem.find(f"{{{ns}}}Status") is not None


def missing_status(command: str, root: ET.Element) -> list[str]:
    """Required Status elements that are absent, per the Status (command) sections of [MS-ASCMD] 2.2.3.177."""
    missing: list[str] = []

    def need(elem: ET.Element, ns: str, where: str) -> None:
        if not _has_status(elem, ns):
            missing.append(where)

    if command == "FolderSync":
        need(root, "FolderHierarchy", "FolderSync/Status")  # 2.2.3.177.5
    elif command == "Sync":
        # 2.2.3.177.17: required in each Collection; optional at the top for errors that apply to the request.
        cols = root.findall("{AirSync}Collections/{AirSync}Collection")
        if not cols and not _has_status(root, "AirSync"):
            missing.append("Sync/Status or Sync/Collections/Collection/Status")
        for col in cols:
            need(col, "AirSync", "Sync/Collections/Collection/Status")
    elif command == "GetItemEstimate":
        # 2.2.3.177.7: required in each Response; optional at the top.
        responses = root.findall("{GetItemEstimate}Response")
        if not responses and not _has_status(root, "GetItemEstimate"):
            missing.append("GetItemEstimate/Response/Status")
        for resp in responses:
            need(resp, "GetItemEstimate", "GetItemEstimate/Response/Status")
    elif command == "ItemOperations":
        need(root, "ItemOperations", "ItemOperations/Status")  # 2.2.3.177.8
        for fetch in root.findall("{ItemOperations}Response/{ItemOperations}Fetch"):
            need(fetch, "ItemOperations", "ItemOperations/Response/Fetch/Status")
    elif command == "Settings":
        need(root, "Settings", "Settings/Status")  # 2.2.3.177.15
        for section in root:
            if len(section) and section.tag.startswith("{Settings}"):
                need(section, "Settings", f"Settings/{section.tag.split('}')[1]}/Status")
    elif command == "Provision":
        # [MS-ASPROV] 2.2.2.54.2 requires Provision/Status, but the example in 4.1.2 omits it while carrying
        # Policy/Status, so either is accepted.
        if (
            not _has_status(root, "Provision")
            and root.find("{Provision}Policies/{Provision}Policy/{Provision}Status") is None
        ):
            missing.append("Provision/Status")
    elif command in ("SendMail", "SmartForward", "SmartReply", "Ping"):
        # A body is only returned to report a status (2.2.3.177.11, .14, .16).
        need(root, "ComposeMail" if command != "Ping" else "Ping", f"{command}/Status")
    return missing


def empty_response_ok(command: str, request_root: ET.Element | None) -> bool:
    if command not in EMPTY_RESPONSE_OK:
        return False
    if command == "Sync" and request_root is not None:
        # An empty Sync response reports "no changes" (2.2.1.21.2); a request with SyncKey 0 has to
        # be answered with a new SyncKey.
        return all(k.text != "0" for k in request_root.iter("{AirSync}SyncKey"))
    return True


def parse_csv_header(value: str | None) -> list[str]:
    if not value:
        return []
    return [v.strip() for v in value.replace("​", "").split(",") if v.strip()]


def _version_key(v: str) -> tuple[int, ...]:
    try:
        return tuple(int(p) for p in v.split("."))
    except ValueError:
        return (0,)


def choose_version(server_versions: list[str]) -> str | None:
    common = [v for v in server_versions if v in SUPPORTED_PROTOCOL_VERSIONS]
    return max(common, key=_version_key) if common else None


@dataclass
class OptionsResult:
    exchange: HttpExchange
    versions: list[str]
    commands: list[str]
    server_version: str | None
    selected_version: str | None

    @property
    def is_activesync(self) -> bool:
        """HTTP 200 carrying MS-ASProtocolVersions ([MS-ASHTTP] 2.2.4.1.2). MS-Server-ActiveSync is
        optional (2.2.2.1.2.5) and not required here."""
        return self.exchange.status_code == 200 and bool(self.versions)


@dataclass
class CommandResult:
    command: str
    protocol_version: str
    exchange: HttpExchange
    request_root: ET.Element | None
    response_root: ET.Element | None
    statuses: list[StatusFinding] = field(default_factory=list)
    decode_error: str | None = None
    outcome: str = "unknown"
    messages: list[str] = field(default_factory=list)
    needs_provisioning: bool = False
    diagnosis: Diagnosis | None = None

    @property
    def http_status(self) -> int | None:
        return self.exchange.status_code

    @property
    def ok(self) -> bool:
        return self.outcome == "success"

    def top_status(self) -> int | None:
        return self.statuses[0].value if self.statuses else None


class EASClient:
    def __init__(
        self,
        settings: Settings,
        transport: Transport,
        state: DeviceState,
        *,
        evidence: EvidenceRecorder | None = None,
    ) -> None:
        self.settings = settings
        self.transport = transport
        self.state = state
        self.evidence = evidence

    def options(self, *, authenticate: bool = True, label: str = "options") -> OptionsResult:
        ex = self.transport.request("OPTIONS", authenticate=authenticate)
        versions = parse_csv_header(ex.header("MS-ASProtocolVersions"))
        commands = parse_csv_header(ex.header("MS-ASProtocolCommands"))
        selected = choose_version(versions)
        if ex.status_code == 200 and versions:
            self.state.server_versions = versions
            self.state.server_commands = commands
        messages = []
        if ex.status_code == 200 and not versions:
            messages.append("HTTP 200 without MS-ASProtocolVersions: not an ActiveSync OPTIONS response")
        elif ex.status_code == 200 and not commands:
            messages.append("MS-ASProtocolCommands header is missing")
        if self.evidence:
            self.evidence.record(EvidenceRecord(ex, label, command="OPTIONS", messages=messages))
        return OptionsResult(
            exchange=ex,
            versions=versions,
            commands=commands,
            server_version=ex.header("MS-Server-ActiveSync"),
            selected_version=selected,
        )

    def protocol_version(self) -> str:
        if self.settings.protocol_version != "auto":
            return self.settings.protocol_version
        if self.state.protocol_version:
            return self.state.protocol_version
        result = self.options(label="options-negotiate")
        if result.exchange.status_code in (401, 403):
            raise AuthenticationError(
                f"Version negotiation failed: OPTIONS returned HTTP {result.exchange.status_code} "
                "(credentials rejected or access denied)",
                hint="Check the user name/domain/password or auth method (see 'auth').",
            )
        if result.exchange.status_code != 200:
            raise ProtocolError(
                f"Version negotiation failed: OPTIONS returned HTTP {result.exchange.status_code}",
                hint="Specify --protocol-version explicitly, or fix authentication first (see 'auth').",
            )
        if not result.versions:
            raise ProtocolError(
                "Version negotiation failed: OPTIONS returned HTTP 200 without MS-ASProtocolVersions, "
                "so the response did not come from an ActiveSync endpoint",
                hint="Run 'easprobe options' for details, or set --protocol-version explicitly.",
                causes=[
                    "An intercepting proxy answered itself, e.g. after failing the upstream TLS handshake",
                    "A gateway, login page or another web server answered instead of Exchange",
                ],
            )
        if not result.selected_version:
            raise ProtocolError(
                f"No common protocol version (server offers {result.versions or 'none'}; "
                f"this tool supports {', '.join(SUPPORTED_PROTOCOL_VERSIONS)})"
            )
        self.state.protocol_version = result.selected_version
        return result.selected_version

    def build_request(
        self,
        command: str,
        version: str,
        *,
        parameters: dict[str, str | bytes] | None = None,
        policy_key: str | None = None,
        has_body: bool = True,
    ) -> tuple[str, dict[str, str]]:
        pk = policy_key if policy_key is not None else self.state.policy_key
        q = EASQuery(
            command=command,
            user=self.state.username or None,
            device_id=self.state.device_id,
            device_type=self.state.device_type,
            protocol_version=version,
            policy_key=int(pk) if pk is not None else None,
            locale=self.settings.locale,
            parameters=dict(parameters or {}),
            encoding=self.settings.query_format,
        )
        query = build_query(q)
        headers: dict[str, str] = {}
        if has_body:
            headers["Content-Type"] = WBXML_CONTENT_TYPE
        if self.settings.query_format == "plain":
            # [MS-ASHTTP] 2.2.1.1.2.6 / 2.2.1.1.2.8: headers only with the plain text query.
            headers["MS-ASProtocolVersion"] = version
            if pk is not None:
                headers["X-MS-PolicyKey"] = str(pk)
        return query, headers

    def command(
        self,
        command: str,
        root: ET.Element | None,
        *,
        label: str | None = None,
        parameters: dict[str, str | bytes] | None = None,
        policy_key: str | None = None,
        confirmed: bool = False,
        version: str | None = None,
    ) -> CommandResult:
        enforce(classify(command, root), confirmed=confirmed)
        ver = version or self.protocol_version()
        body = encode(root) if root is not None else None
        query, headers = self.build_request(
            command, ver, parameters=parameters, policy_key=policy_key, has_body=body is not None
        )
        ex = self.transport.request("POST", query=query, headers=headers, body=body)
        result = self.interpret(command, ver, ex, root)
        if ex.header("X-MS-RP"):
            # The server's supported versions changed; negotiate again next time.
            self.state.protocol_version = None
        result.diagnosis = diagnose_result(
            result,
            auth_method=self.settings.auth,
            client_cert=bool(self.settings.client_cert or self.settings.cert_thumbprint),
        )
        if self.evidence:
            self.evidence.record(
                EvidenceRecord(
                    ex,
                    label or command,
                    command=command,
                    protocol_version=ver,
                    request_root=root,
                    response_root=result.response_root,
                    statuses=result.statuses,
                    outcome=result.outcome,
                    messages=result.messages,
                    diagnosis=result.diagnosis,
                )
            )
        return result

    @staticmethod
    def interpret(command: str, version: str, ex: HttpExchange, request_root: ET.Element | None) -> CommandResult:
        res = CommandResult(command, version, ex, request_root, None)
        status = ex.status_code or 0
        ctype = (ex.header("Content-Type") or "").split(";")[0].strip().lower()
        if ex.header("X-MS-RP"):
            res.messages.append(
                f"X-MS-RP: {ex.header('X-MS-RP')} - the server requires the client to discard local data and "
                "resynchronise ([MS-ASHTTP] 2.2.2.1.2.9)"
            )
        if ex.header("X-MS-ASThrottle"):
            res.messages.append(f"Server indicates throttling: X-MS-ASThrottle={ex.header('X-MS-ASThrottle')}")
        if ex.redirect_location:
            res.messages.append(
                f"Redirect to {ex.redirect_location} not followed"
                + (" (different origin)" if ex.redirect_cross_origin else "")
            )
        if ex.truncated:
            res.messages.append("Response body truncated at the size limit; it is not evaluated as a response")

        looks_wbxml = ex.response_body[:1] == b"\x03"
        if ex.response_body and (ctype in WBXML_CONTENT_TYPES or (200 <= status < 300 and looks_wbxml)):
            try:
                res.response_root = decode(ex.response_body).root
                if ctype not in WBXML_CONTENT_TYPES:
                    res.messages.append(f"Content-Type was {ctype or 'missing'} but the body decoded as WBXML")
            except WBXMLError as exc:
                res.decode_error = str(exc)

        res.statuses = analyze(res.response_root)
        res.needs_provisioning = needs_provisioning(res.statuses, status)

        expected_root = RESPONSE_ROOTS.get(command)
        missing = missing_status(command, res.response_root) if res.response_root is not None else []

        if not 200 <= status < 300:
            res.outcome = "http-error"
            res.messages.insert(0, f"HTTP {status}: {HTTP_STATUS_MEANINGS.get(status, ex.reason or '')}")
        elif ex.truncated:
            res.outcome = "truncated"
        elif res.decode_error:
            res.outcome = "decode-error"
            res.messages.insert(0, f"Response body could not be decoded: {res.decode_error}")
        elif ex.response_body and res.response_root is None:
            res.outcome = "unexpected-content"
            res.messages.insert(0, f"HTTP {status} with a non-WBXML body (Content-Type {ctype or 'missing'})")
        elif not ex.response_body:
            if empty_response_ok(command, request_root):
                res.outcome = "success"
                res.messages.append("Empty response body (defined as success for this command in [MS-ASCMD])")
            else:
                res.outcome = "empty-response"
                res.messages.insert(0, f"HTTP {status} with an empty body; {command} responses carry WBXML")
        elif expected_root and res.response_root is not None and res.response_root.tag != expected_root:
            res.outcome = "unexpected-content"
            res.messages.insert(
                0,
                f"Response root {res.response_root.tag} does not match the {command} request (expected {expected_root})",
            )
        elif res.statuses and not all(s.ok for s in res.statuses):
            res.outcome = "eas-error"
            bad = [s for s in res.statuses if not s.ok]
            res.messages.insert(
                0,
                f"HTTP {status} but EAS Status indicates failure: "
                + "; ".join(f"{s.path}={s.raw} ({s.name or s.meaning})" for s in bad[:3]),
            )
        elif missing:
            res.outcome = "incomplete-response"
            res.messages.insert(0, "Required Status element missing: " + ", ".join(sorted(set(missing))))
        else:
            res.outcome = "success"
        if res.needs_provisioning:
            res.messages.append("Server requires (re-)provisioning: run 'easprobe provision'")
        return res
