"""HTTP(S) transports with safety guards.

:class:`Transport` holds the guards every transport shares; :class:`RequestsTransport` sends with
``requests`` and an OpenSSL ``SSLContext``, :class:`easprobe.curl.CurlTransport` with a curl executable.

Guards implemented here:

* every request must go to the configured endpoint origin (scheme/host/port);
* redirects are never followed automatically - they are reported;
* a per-run limit on HTTP requests (``max_requests``), counting authentication round trips, and a
  fixed delay between requests;
* retries only for HTTP 503 (honouring ``Retry-After``, capped) and only up to
  ``max_retries`` (default 0);
* response bodies are size-limited;
* environment proxy variables are ignored unless a proxy is explicitly configured.
"""

from __future__ import annotations

import datetime as dt
import time
import warnings
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit

import requests
import urllib3
from requests.adapters import HTTPAdapter

from .errors import LimitExceededError, NetworkError, ProxyError, SafetyError, TLSError
from .tlsutil import classify_ssl_error

RETRY_AFTER_CAP_SECONDS = 60


@dataclass
class TLSDetails:
    version: str | None = None
    cipher: str | None = None


@dataclass
class HttpExchange:
    """One HTTP request/response pair as observed by the client."""

    started_at: str
    method: str
    url: str
    request_headers: list[tuple[str, str]]
    request_body: bytes | None
    status_code: int | None = None
    reason: str | None = None
    response_headers: list[tuple[str, str]] = field(default_factory=list)
    response_body: bytes = b""
    elapsed_ms: float | None = None
    http_version: str | None = None
    tls: TLSDetails | None = None
    redirect_location: str | None = None
    redirect_cross_origin: bool | None = None
    auth_round_trips: list[int] = field(default_factory=list)
    truncated: bool = False
    note: str | None = None

    def header(self, name: str) -> str | None:
        name_l = name.lower()
        for k, v in self.response_headers:
            if k.lower() == name_l:
                return v
        return None

    def headers_all(self, name: str) -> list[str]:
        name_l = name.lower()
        return [v for k, v in self.response_headers if k.lower() == name_l]


def origin_of(url: str) -> tuple[str, str, int]:
    p = urlsplit(url)
    port = p.port or (443 if p.scheme == "https" else 80)
    return (p.scheme.lower(), (p.hostname or "").lower(), port)


class _ContextAdapter(HTTPAdapter):
    """HTTPAdapter that uses our own SSLContext for direct and proxied connections."""

    def __init__(self, ssl_context: Any, **kwargs: Any) -> None:
        self._ssl_context = ssl_context
        super().__init__(**kwargs)

    def init_poolmanager(self, *args: Any, **kwargs: Any) -> None:
        kwargs["ssl_context"] = self._ssl_context
        super().init_poolmanager(*args, **kwargs)

    def proxy_manager_for(self, proxy: str, **kwargs: Any) -> Any:
        kwargs["ssl_context"] = self._ssl_context
        return super().proxy_manager_for(proxy, **kwargs)


@dataclass
class TransportOptions:
    base_url: str
    verify: bool = True
    ca_bundle: str | None = None
    proxy: str | None = None
    connect_timeout: float = 10.0
    read_timeout: float = 30.0
    max_requests: int = 20
    max_retries: int = 0
    request_delay: float = 0.5
    max_response_bytes: int = 32 * 1024 * 1024
    user_agent: str = "EASProbe/0.1"
    #: HTTP requests one authenticated request can take in the worst case (NTLM: 3).
    auth_requests: int = 1


class Transport:
    """Request budget, pacing, origin check and retries; subclasses send one request in :meth:`_send_once`."""

    name = "base"

    def __init__(self, options: TransportOptions, *, authenticates: bool) -> None:
        self.options = options
        self.authenticates = authenticates
        self.base_origin = origin_of(options.base_url)
        self.request_count = 0  # calls to request(), retries included
        self.http_requests = 0  # HTTP requests actually sent, authentication round trips included
        self.exchanges: list[HttpExchange] = []
        self._last_request_at: float | None = None

    def _check_origin(self, url: str) -> None:
        if origin_of(url) != self.base_origin:
            raise SafetyError(
                f"Refusing to send a request to {url}: it is not the configured endpoint origin",
                hint="EASProbe only talks to the single endpoint given with --url.",
            )

    def reserve(self, cost: int) -> None:
        """Refuse to start a request that could exceed the HTTP request limit."""
        if self.http_requests + cost > self.options.max_requests:
            raise LimitExceededError(
                f"Request limit reached: {self.http_requests} of {self.options.max_requests} HTTP requests used; "
                f"the next step could need {cost}",
                hint="Raise --max-requests if this is intended (hard ceiling 500).",
            )

    def _consume_budget(self, authenticate: bool) -> int:
        cost = self.options.auth_requests if authenticate and self.authenticates else 1
        self.reserve(cost)
        self.request_count += 1
        return cost

    def _pace(self) -> None:
        if self._last_request_at is not None and self.options.request_delay > 0:
            wait = self.options.request_delay - (time.monotonic() - self._last_request_at)
            if wait > 0:
                time.sleep(wait)
        self._last_request_at = time.monotonic()

    def url_for(self, query: str | None = None) -> str:
        return self.options.base_url + (f"?{query}" if query else "")

    def request(
        self,
        method: str,
        *,
        query: str | None = None,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        authenticate: bool = True,
    ) -> HttpExchange:
        url = self.url_for(query)
        self._check_origin(url)
        attempt = 0
        while True:
            self._consume_budget(authenticate)
            self._pace()
            exchange = self._send_once(method, url, headers or {}, body, authenticate)
            self.http_requests += 1 + len(exchange.auth_round_trips)
            self.exchanges.append(exchange)
            if exchange.status_code == 503 and attempt < self.options.max_retries:
                attempt += 1
                delay = _retry_after(exchange.header("Retry-After"), default=2.0 * attempt)
                time.sleep(min(delay, RETRY_AFTER_CAP_SECONDS))
                continue
            return exchange

    def _send_once(
        self, method: str, url: str, headers: dict[str, str], body: bytes | None, authenticate: bool
    ) -> HttpExchange:
        raise NotImplementedError

    def redirect_info(self, ex: HttpExchange, location: str | None) -> None:
        """Record a redirect target on *ex*; redirects are never followed."""
        if ex.status_code is None or not (300 <= ex.status_code < 400 or ex.status_code == 451) or not location:
            return
        absolute = urljoin(ex.url, location)
        ex.redirect_location = absolute
        ex.redirect_cross_origin = origin_of(absolute) != self.base_origin
        ex.note = "Redirect not followed (EASProbe never follows redirects automatically)"

    def close(self) -> None:
        pass


class RequestsTransport(Transport):
    """``requests`` with an OpenSSL ``SSLContext``; client certificates come from files (PEM, PKCS#12)."""

    name = "requests"

    def __init__(self, options: TransportOptions, ssl_context: Any, auth: Any = None) -> None:
        super().__init__(options, authenticates=auth is not None)
        self.auth = auth
        self.session = requests.Session()
        self.session.trust_env = False  # never pick up proxies/.netrc from the environment silently
        self.session.headers.clear()
        self.session.headers["User-Agent"] = options.user_agent
        self.session.headers["Accept-Encoding"] = "gzip, deflate"
        if options.proxy:
            self.session.proxies = {"http": options.proxy, "https": options.proxy}
        self.session.verify = options.ca_bundle or True if options.verify else False
        if not options.verify:
            warnings.simplefilter("ignore", urllib3.exceptions.InsecureRequestWarning)
        adapter = _ContextAdapter(ssl_context, max_retries=0, pool_connections=1, pool_maxsize=1)
        self.session.mount("https://", adapter)
        self.session.mount("http://", adapter)

    def _send_once(
        self, method: str, url: str, headers: dict[str, str], body: bytes | None, authenticate: bool
    ) -> HttpExchange:
        started = dt.datetime.now(dt.UTC).isoformat(timespec="milliseconds")
        t0 = time.perf_counter()
        try:
            resp = self.session.request(
                method,
                url,
                headers=headers,
                data=body,
                auth=self.auth if authenticate else None,
                allow_redirects=False,
                timeout=(self.options.connect_timeout, self.options.read_timeout),
                stream=True,
            )
        except requests.exceptions.SSLError as exc:
            summary, hint, causes = classify_ssl_error(str(exc))
            raise TLSError(f"{summary}: {_short(exc)}", hint=hint, causes=causes) from exc
        except requests.exceptions.ProxyError as exc:
            raise ProxyError(
                f"Proxy connection failed: {_short(exc)}",
                hint="Check --proxy and that the proxy is running.",
                causes=["The proxy is not listening on that address", "The proxy refused the CONNECT request"],
            ) from exc
        except requests.exceptions.ConnectTimeout as exc:
            raise NetworkError(
                f"TCP connection not established within {self.options.connect_timeout}s",
                causes=[
                    "A firewall drops the traffic (no reset is sent)",
                    "Wrong host or port, or no route to the host",
                    "The host is down",
                ],
            ) from exc
        except requests.exceptions.ReadTimeout as exc:
            raise NetworkError(
                f"Connected, but no response within {self.options.read_timeout}s (read timeout)",
                causes=["The server or a gateway is slow or hanging", "An inspection device holds the connection"],
            ) from exc
        except requests.exceptions.ConnectionError as exc:
            summary, causes = classify_connection_error(str(exc))
            raise NetworkError(f"{summary}: {_short(exc)}", causes=causes) from exc
        except requests.exceptions.RequestException as exc:
            raise NetworkError(f"HTTP request failed: {_short(exc)}") from exc

        try:
            tls = _tls_details(resp)
            body_bytes, truncated = _read_limited(resp, self.options.max_response_bytes)
        except requests.exceptions.RequestException as exc:
            raise NetworkError(f"Failed while reading the response body: {_short(exc)}") from exc
        finally:
            resp.close()
        elapsed = (time.perf_counter() - t0) * 1000.0

        sent = resp.request
        req_headers = list(sent.headers.items()) if sent is not None else list(headers.items())
        ex = HttpExchange(
            started_at=started,
            method=method,
            url=url,
            request_headers=req_headers,
            request_body=body,
            status_code=resp.status_code,
            reason=resp.reason,
            response_headers=_raw_headers(resp),
            response_body=body_bytes,
            elapsed_ms=round(elapsed, 1),
            http_version=_http_version(resp),
            tls=tls,
            auth_round_trips=[h.status_code for h in resp.history],
            truncated=truncated,
        )
        self.redirect_info(ex, resp.headers.get("Location") or resp.headers.get("X-MS-Location"))
        return ex

    def close(self) -> None:
        self.session.close()


def classify_connection_error(text: str) -> tuple[str, list[str]]:
    t = text.lower()
    if any(
        k in t
        for k in (
            "name or service not known",
            "nodename nor servname",
            "getaddrinfo failed",
            "temporary failure in name resolution",
            "no address associated",
        )
    ):
        return "DNS resolution failed", ["The host name does not exist in DNS or DNS is not reachable from here"]
    if "connection refused" in t:
        return "TCP connection refused", ["Nothing listens on that port", "A firewall actively rejects the traffic"]
    if "connection reset" in t or "connection aborted" in t or "remotedisconnected" in t:
        return "Connection reset or closed (the device that sent it is not known)", [
            "An IPS, firewall, proxy or load balancer reset the connection",
            "The server closed the connection during TLS or HTTP processing",
            "The server requires a TLS client certificate; with TLS 1.3 the refusal can arrive after the "
            "handshake and appear as a reset (see 'easprobe connect')",
        ]
    if "network is unreachable" in t or "no route to host" in t:
        return "Network unreachable", ["No route to the host from this machine (VPN, routing, firewall)"]
    return "Connection failed", []


def _short(exc: BaseException) -> str:
    text = str(exc)
    return text if len(text) < 300 else text[:300] + "..."


def _retry_after(value: str | None, default: float) -> float:
    if value is None:
        return default
    try:
        return max(0.0, float(value))
    except ValueError:
        return default


def _read_limited(resp: requests.Response, limit: int) -> tuple[bytes, bool]:
    buf = bytearray()
    for chunk in resp.iter_content(chunk_size=65536):
        buf += chunk
        if len(buf) > limit:
            return bytes(buf[:limit]), True
    return bytes(buf), False


def _raw_headers(resp: requests.Response) -> list[tuple[str, str]]:
    raw = getattr(resp, "raw", None)
    hdrs = getattr(raw, "headers", None)
    if hdrs is not None and hasattr(hdrs, "items"):
        # urllib3 HTTPHeaderDict.items() yields repeated headers (e.g. Set-Cookie) separately.
        return [(str(k), str(v)) for k, v in hdrs.items()]
    return list(resp.headers.items())


def _http_version(resp: requests.Response) -> str | None:
    v = getattr(getattr(resp, "raw", None), "version", None)
    return {10: "HTTP/1.0", 11: "HTTP/1.1", 20: "HTTP/2"}.get(v) if isinstance(v, int) else None


def _tls_details(resp: requests.Response) -> TLSDetails | None:
    raw = getattr(resp, "raw", None)
    conn = getattr(raw, "_connection", None) or getattr(raw, "connection", None)
    sock = getattr(conn, "sock", None)
    if sock is None or not hasattr(sock, "version"):
        return None
    try:
        cipher = sock.cipher()
        return TLSDetails(version=sock.version(), cipher=cipher[0] if cipher else None)
    except (OSError, ValueError):
        return None
