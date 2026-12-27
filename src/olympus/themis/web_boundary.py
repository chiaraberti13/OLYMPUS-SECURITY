"""Request-origin, sign-in throttling and response-header policy of the web control plane.

Sign-in guessing is bounded per origin and only failures count, so one hostile
client cannot lock everyone else out. A second, server-wide threshold slows
distributed guessing: past it, an origin that has already failed is refused,
while an origin without failures may still present its credential.
"""

from __future__ import annotations

import ipaddress
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Sequence

from starlette.datastructures import MutableHeaders

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

FAILURES_PER_ORIGIN = 10
FAILURES_GLOBAL = 300
WINDOW_SECONDS = 60.0
#: Reads get their own, larger budget: a page view must not eat into submissions.
READ_BUDGET_FACTOR = 5

CONTENT_SECURITY_POLICY = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
    "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
)
#: ``includeSubDomains`` is left out: Olympus does not own its sibling hosts.
STRICT_TRANSPORT_SECURITY = "max-age=31536000"
PERMISSIONS_POLICY = (
    "camera=(), microphone=(), geolocation=(), payment=(), usb=(), "
    "clipboard-read=(), display-capture=()"
)


def parse_trusted_proxies(values: Sequence[str]) -> tuple[IPNetwork, ...]:
    """Parse the operator's proxy allowlist, refusing one that trusts everybody."""
    networks: list[IPNetwork] = []
    for value in values:
        try:
            network = ipaddress.ip_network(value.strip(), strict=False)
        except ValueError as exc:
            raise ValueError(f"trusted proxy is not an IP address or CIDR: {value!r}") from exc
        if network.prefixlen == 0:
            raise ValueError("a trusted proxy range cannot cover every address")
        networks.append(network)
    return tuple(networks)


def _address(value: str) -> IPAddress | None:
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    mapped = getattr(address, "ipv4_mapped", None)
    return mapped if isinstance(mapped, ipaddress.IPv4Address) else address


def _is_trusted(address: IPAddress | None, trusted: Sequence[IPNetwork]) -> bool:
    return address is not None and any(address in network for network in trusted)


def _origin_key(address: IPAddress) -> str:
    # One IPv6 client normally controls a whole /64, so it is one origin.
    if isinstance(address, ipaddress.IPv6Address):
        return str(ipaddress.ip_network((address, 64), strict=False))
    return str(address)


def client_origin(peer: str | None, forwarded_for: str | None, trusted: Sequence[IPNetwork]) -> str:
    """Return the throttling key of a request.

    ``X-Forwarded-For`` is read only when the peer is a trusted proxy, from the
    right: the first hop that is not a trusted proxy is the client. Everything
    further left was supplied by that client and proves nothing.
    """
    address = _address(peer or "")
    if address is None:
        return peer or "unknown"
    if forwarded_for and _is_trusted(address, trusted):
        for hop in reversed(forwarded_for.split(",")):
            candidate = _address(hop)
            if candidate is None:
                break
            address = candidate
            if not _is_trusted(candidate, trusted):
                break
    return _origin_key(address)


def is_https(
    scheme: str, peer: str | None, forwarded_proto: str | None, trusted: Sequence[IPNetwork]
) -> bool:
    """Whether the browser reached the server over HTTPS, directly or via a trusted proxy."""
    if scheme == "https":
        return True
    return _is_trusted(_address(peer or ""), trusted) and forwarded_proto == "https"


def apply_security_headers(headers: MutableHeaders, *, https: bool, hostname: str | None) -> None:
    """Set the hardening headers carried by every response, refusals included."""
    headers["Content-Security-Policy"] = CONTENT_SECURITY_POLICY
    headers["X-Content-Type-Options"] = "nosniff"
    headers["X-Frame-Options"] = "DENY"
    headers["Referrer-Policy"] = "no-referrer"
    headers["Permissions-Policy"] = PERMISSIONS_POLICY
    headers.setdefault("Cache-Control", "no-store")
    # Pinning ``localhost`` would force HTTPS on every other local project.
    if https and hostname != "localhost":
        headers["Strict-Transport-Security"] = STRICT_TRANSPORT_SECURITY


class LoginThrottle:
    """Sliding-window count of failed sign-ins, per origin and server-wide.

    In-process, like the session secret: it bounds one server, not a cluster.
    """

    def __init__(
        self,
        *,
        per_origin: int = FAILURES_PER_ORIGIN,
        overall: int = FAILURES_GLOBAL,
        window_seconds: float = WINDOW_SECONDS,
        max_tracked: int = 10_000,
    ) -> None:
        self._per_origin = per_origin
        self._overall = overall
        self._window = window_seconds
        self._max_tracked = max_tracked
        self._failures: OrderedDict[str, deque[float]] = OrderedDict()
        self._all: deque[float] = deque(maxlen=overall)
        self._lock = threading.Lock()

    def retry_after(self, origin: str, *, now: float | None = None) -> float | None:
        """Seconds to wait before this origin may try again, or ``None`` if it may."""
        moment = time.monotonic() if now is None else now
        with self._lock:
            failures = self._recent(origin, moment)
            if not failures:
                return None
            if len(failures) >= self._per_origin:
                return max(0.0, self._window - (moment - failures[0]))
            while self._all and self._all[0] <= moment - self._window:
                self._all.popleft()
            if len(self._all) >= self._overall:
                return max(0.0, self._window - (moment - failures[-1]))
            return None

    def record_failure(self, origin: str, *, now: float | None = None) -> None:
        moment = time.monotonic() if now is None else now
        with self._lock:
            failures = self._recent(origin, moment)
            if failures is None:
                # Least recently failed first, so the map stays bounded.
                while len(self._failures) >= self._max_tracked:
                    self._failures.popitem(last=False)
                failures = self._failures.setdefault(origin, deque(maxlen=self._per_origin))
            failures.append(moment)
            self._failures.move_to_end(origin)
            self._all.append(moment)

    def _recent(self, origin: str, moment: float) -> deque[float] | None:
        failures = self._failures.get(origin)
        if failures is None:
            return None
        while failures and failures[0] <= moment - self._window:
            failures.popleft()
        if not failures:
            del self._failures[origin]
            return None
        return failures
