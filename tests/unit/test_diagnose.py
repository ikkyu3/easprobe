"""Response classification and diagnosis of failures seen in front of real Exchange servers."""

from __future__ import annotations

import pytest

from easprobe.client import EASClient
from easprobe.diagnose import diagnose_http, diagnose_result, intermediary_markers
from easprobe.transport import HttpExchange, classify_connection_error
from easprobe.wbxml import encode, parse_xml

WBXML = "application/vnd.ms-sync.wbxml"


def ex(status: int, body: bytes = b"", headers: list[tuple[str, str]] | None = None) -> HttpExchange:
    return HttpExchange(
        started_at="",
        method="POST",
        url="https://mail.example.test/eas",
        request_headers=[],
        request_body=b"",
        status_code=status,
        reason="",
        response_headers=headers or [],
        response_body=body,
    )


def wbxml(xml: str) -> bytes:
    return encode(parse_xml(xml))


def test_http_200_html_page_is_not_success() -> None:
    page = b"<html><head><title>Secure Logon</title></head></html>"
    res = EASClient.interpret(
        "FolderSync", "16.1", ex(200, page, [("Content-Type", "text/html"), ("Set-Cookie", "MRHSession=1")]), None
    )
    assert res.outcome == "unexpected-content" and not res.ok
    d = diagnose_result(res)
    assert d is not None
    text = " ".join(d.observed)
    assert "Secure Logon" in text and "Exchange response headers: none" in text and "F5 BIG-IP APM" in text


@pytest.mark.parametrize(
    ("command", "ok"),
    [("SendMail", True), ("Sync", True), ("FolderSync", False), ("Provision", False), ("ItemOperations", False)],
)
def test_empty_200_is_success_only_where_the_spec_says_so(command: str, ok: bool) -> None:
    res = EASClient.interpret(command, "16.1", ex(200), None)
    assert res.ok is ok
    if not ok:
        assert res.outcome == "empty-response"


def test_wbxml_without_content_type_is_decoded() -> None:
    body = wbxml("<FolderSync xmlns='FolderHierarchy'><Status>1</Status><SyncKey>1</SyncKey></FolderSync>")
    res = EASClient.interpret("FolderSync", "16.1", ex(200, body), None)
    assert res.ok and any("Content-Type" in m for m in res.messages)


def test_truncated_body_is_reported() -> None:
    e = ex(200, b"\x03\x01\x6a\x00\x45", [("Content-Type", WBXML)])
    e.truncated = True
    res = EASClient.interpret("Sync", "16.1", e, None)
    assert res.outcome == "decode-error"
    d = diagnose_result(res)
    assert d is not None and any("truncated" in o for o in d.observed)


def test_iis_403_7_points_to_client_certificate() -> None:
    page = b"<html><title>403 - Forbidden</title><body>HTTP Error 403.7 - Forbidden</body></html>"
    d = diagnose_http(ex(403, page, [("Content-Type", "text/html"), ("Server", "Microsoft-IIS/10.0")]))
    assert any("client certificate required" in c for c in d.possible_causes)
    assert any("--client-cert" in s for s in d.next_steps)


def test_401_without_challenge_suggests_an_intermediary() -> None:
    d = diagnose_http(ex(401, b"", [("Server", "BigIP")]), auth_method="basic")
    assert any("No authentication challenge" in c for c in d.possible_causes)
    assert intermediary_markers(ex(401, b"", [("Server", "BigIP")]))


def test_401_with_other_scheme_names_the_mismatch() -> None:
    d = diagnose_http(ex(401, b"", [("WWW-Authenticate", "Negotiate"), ("request-id", "x")]), auth_method="basic")
    assert any("'basic' is not enabled" in c for c in d.possible_causes)
    d = diagnose_http(ex(401, b"", [("WWW-Authenticate", "Negotiate"), ("request-id", "x")]), auth_method="ntlm")
    assert not any("is not enabled" in c for c in d.possible_causes)


@pytest.mark.parametrize(
    ("status", "fragment"),
    [(126, "mailbox access denied"), (177, "mailbox access denied"), (144, "provisioning"), (132, "synchronisation")],
)
def test_eas_status_categories(status: int, fragment: str) -> None:
    body = wbxml(f"<FolderSync xmlns='FolderHierarchy'><Status>{status}</Status></FolderSync>")
    res = EASClient.interpret("FolderSync", "16.1", ex(200, body, [("Content-Type", WBXML)]), None)
    d = diagnose_result(res)
    assert d is not None and fragment in d.summary


def test_sync_key_mismatch_is_identified() -> None:
    body = wbxml(
        "<Sync xmlns='AirSync'><Collections><Collection><SyncKey>0</SyncKey><CollectionId>1</CollectionId>"
        "<Status>3</Status></Collection></Collections></Sync>"
    )
    res = EASClient.interpret("Sync", "16.1", ex(200, body, [("Content-Type", WBXML)]), None)
    d = diagnose_result(res)
    assert d is not None and any("--reset" in s for s in d.next_steps)


def test_x_ms_rp_is_reported() -> None:
    body = wbxml("<FolderSync xmlns='FolderHierarchy'><Status>1</Status><SyncKey>1</SyncKey></FolderSync>")
    res = EASClient.interpret(
        "FolderSync", "16.1", ex(200, body, [("Content-Type", WBXML), ("X-MS-RP", "14.0,14.1,16.0,16.1")]), None
    )
    assert any("X-MS-RP" in m for m in res.messages)


@pytest.mark.parametrize(
    ("text", "summary"),
    [
        ("[Errno -2] Name or service not known", "DNS resolution failed"),
        ("[Errno 111] Connection refused", "TCP connection refused"),
        ("('Connection aborted.', ConnectionResetError(104, 'Connection reset by peer'))", "reset"),
        ("[Errno 101] Network is unreachable", "Network unreachable"),
        ("something else", "Connection failed"),
    ],
)
def test_connection_error_classification(text: str, summary: str) -> None:
    assert summary in classify_connection_error(text)[0]


def test_empty_response_to_initial_sync_is_not_success() -> None:
    initial = parse_xml(
        "<Sync xmlns='AirSync'><Collections><Collection><SyncKey>0</SyncKey><CollectionId>1"
        "</CollectionId></Collection></Collections></Sync>"
    )
    assert EASClient.interpret("Sync", "16.1", ex(200), initial).outcome == "empty-response"
    later = parse_xml(
        "<Sync xmlns='AirSync'><Collections><Collection><SyncKey>5</SyncKey><CollectionId>1"
        "</CollectionId><GetChanges/></Collection></Collections></Sync>"
    )
    assert EASClient.interpret("Sync", "14.0", ex(200), later).ok
