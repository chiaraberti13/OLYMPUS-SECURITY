"""Typed ports for API/daemon scanner engines (hexagonal boundary).

The engine talks to the outside world only through :class:`HttpTransport`, and is
driven only with a frozen :class:`ApiEngineRequest` — never a mutable config or a
live network handle. Tests wire an in-memory transport double; the CLI wires the
bounded :class:`~olympus.themis.api_engines.transport.UrllibTransport`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable
from urllib.parse import urlsplit

from olympus.core.execution import Cancellation, NeverCancelled

#: Hard cap on a single HTTP response read from an engine daemon. The daemon is
#: trusted infrastructure, but its *report* echoes untrusted target content
#: (titles, bodies, headers), so every read is bounded like any scanner output.
DEFAULT_MAX_RESPONSE_BYTES = 5_000_000


class ApiEngineError(RuntimeError):
    """An API engine call failed in a way that maps to a FAILED scan result."""


class ApiEngineUnavailable(ApiEngineError):
    """The engine daemon/service could not be reached (maps to UNAVAILABLE)."""


@dataclass(frozen=True)
class HttpResponse:
    """A bounded HTTP response: the status, the decoded body text and headers.

    ``headers`` is lowercase-keyed and empty for a plain :meth:`HttpTransport.get`;
    a :meth:`HttpRequester.send` populates it so an engine can read a daemon's
    ``api-version`` / ``feed-version`` without a second call.
    """

    status: int
    body: str
    headers: dict[str, str] = field(default_factory=dict)


@runtime_checkable
class HttpTransport(Protocol):
    """Minimal HTTP client an API engine needs: a single bounded GET.

    Implementations must read at most ``max_bytes`` and never raise for a non-2xx
    status — they return it so the engine can classify it. Transport-level
    failures (DNS, connection refused, TLS) raise :class:`ApiEngineUnavailable`.
    """

    def get(self, url: str, *, timeout: float, max_bytes: int) -> HttpResponse: ...


@runtime_checkable
class HttpRequester(HttpTransport, Protocol):
    """A bounded HTTP client that also issues header-bearing GET/POST requests.

    A superset of :class:`HttpTransport` (so it can be used wherever one is), for
    daemons whose REST API needs a header (e.g. OpenVAS ``X-API-KEY``) and a POST
    body (scan creation / actions) — things a bare GET cannot express. The same
    bounds apply: read at most ``max_bytes``, return a non-2xx status rather than
    raise, and raise :class:`ApiEngineUnavailable` only on a transport-level
    failure. ``body`` is already-encoded bytes (or ``None`` for GET).
    """

    def send(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str],
        body: bytes | None,
        timeout: float,
        max_bytes: int,
    ) -> HttpResponse: ...


@dataclass(frozen=True)
class ApiEngineRequest:
    """One authorized request to an API/daemon engine.

    ``base_url`` and ``api_key`` address the *daemon* (trusted infrastructure);
    ``target`` is the authorized asset to scan and is validated against the scope
    tuples defensively inside the engine, exactly like a subprocess adapter.
    """

    scanner: str
    target: str
    base_url: str
    api_key: str = field(repr=False)
    target_kind: str = "url"
    allowed: tuple[str, ...] = ()
    allowed_domains: tuple[str, ...] = ()
    allowed_cidrs: tuple[str, ...] = ()
    required_cidrs: tuple[str, ...] = ()
    resolved_addresses: tuple[str, ...] = ()
    authorized: bool = False
    live_enabled: bool = False
    simulate: bool = False
    #: Run an active scan after the spider. Active scanning sends attack payloads,
    #: so it is confined to the validated in-scope target and off by default.
    active_scan: bool = True
    timeout_seconds: float = 300.0
    deadline_seconds: float = 900.0
    max_findings: int = 10_000
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES
    cancellation: Cancellation = field(default_factory=NeverCancelled, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not 1 <= len(self.target) <= 2_048:
            raise ValueError("target must be between 1 and 2048 characters")
        if any(character in self.target for character in "\r\n\x00 \t"):
            raise ValueError("target must not contain whitespace or control characters")
        scheme = urlsplit(self.base_url).scheme
        if scheme not in {"http", "https"}:
            raise ValueError("base_url must be an http(s) URL addressing the engine daemon")
        if not 1 <= len(self.api_key) <= 4_096:
            raise ValueError("api_key must be between 1 and 4096 characters")
        if not 0.05 <= self.timeout_seconds <= 3_600:
            raise ValueError("timeout_seconds must be between 0.05 and 3600")
        if not 0.05 <= self.deadline_seconds <= 86_400:
            raise ValueError("deadline_seconds must be between 0.05 and 86400")
        if not 1 <= self.max_findings <= 100_000:
            raise ValueError("max_findings must be between 1 and 100000")
        if not 1 <= self.max_response_bytes <= 100_000_000:
            raise ValueError("max_response_bytes must be between 1 and 100000000")


__all__ = [
    "DEFAULT_MAX_RESPONSE_BYTES",
    "ApiEngineError",
    "ApiEngineRequest",
    "ApiEngineUnavailable",
    "HttpRequester",
    "HttpResponse",
    "HttpTransport",
]
