"""Scope-gated discovery of an organization's exposed devices (ROADMAP OSINT-7).

Internet-wide scanners (Shodan, Censys and the like) index hosts that answer on
the public internet. For an **authorized** engagement, querying them for the
organization's *own* exposed devices, cameras and IoT is a legitimate way to
shrink the attack surface — but only as a passive, scope-gated enumeration:

* Every query is constrained to an explicit :class:`DeviceScope` — the IP
  networks and domains the engagement is authorized to assess. A record whose
  address is not inside an authorized network (and whose hostname is not under
  an authorized domain) is dropped, so a third party's device is never
  reported.
* **No device content is ever read.** The parser keeps only the exposure
  metadata needed to reduce surface — address, port, transport, service and
  device type — and deliberately ignores banners, response bodies,
  screenshots, certificates and any other payload a scanner may carry.
* The search client is an injected :class:`Protocol` port, so the pure
  scope/parse logic is tested offline against recorded responses, with a thin
  live adapter at the edge.

:func:`assess_devices` is fail-closed: it requires explicit authorization
before a client is ever called.
"""

from __future__ import annotations

import functools
import ipaddress
import re
from dataclasses import dataclass
from typing import Literal, Protocol

from pydantic import Field, field_validator

from olympus.core.enums import Severity, Source
from olympus.core.execution import ExecutionPolicy
from olympus.core.http import HttpClient
from olympus.core.models import EngagementScopedModel, Finding

#: Honest statements about what this enumeration is and is not.
LIMITATIONS = (
    "Authorized, scope-gated passive enumeration: only devices inside the "
    "engagement's declared networks and domains are reported.",
    "No device content is accessed — only exposure metadata (address, port, "
    "service, device type) is kept; banners and payloads are discarded.",
    "Point-in-time view of a third-party index; absence of a result is not "
    "proof a device is not exposed, and presence is not proof it still is.",
)

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+$")
#: Services whose public exposure is high-risk on its own (no content needed).
_RISKY_SERVICES = frozenset(
    {"telnet", "rdp", "vnc", "smb", "ftp", "mongodb", "elasticsearch", "redis", "rtsp"}
)
_RISKY_PORTS = frozenset({23, 3389, 5900, 445, 21, 27017, 9200, 6379, 554})
_MAX_ITEMS = 50_000
_MAX_PAYLOAD_BYTES = 50_000_000
#: Maximum JSON nesting accepted from a third-party index response. Mirrors
#: ``olympus.themis.base.check_json_depth``: CPython's ``json`` decoder recurses
#: on nested containers, so adversarial input must be bounded before it is
#: decoded, or it can exhaust the interpreter stack (``RecursionError``).
_MAX_JSON_DEPTH = 64

_IpNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


@functools.lru_cache(maxsize=256)
def _parse_networks(cidrs: tuple[str, ...]) -> tuple[_IpNetwork, ...]:
    """Parse CIDR strings into networks once, cached by content (validated input)."""
    return tuple(ipaddress.ip_network(cidr, strict=False) for cidr in cidrs)


class DeviceScopeError(ValueError):
    """Raised when a scope, a query or a recorded response is unusable."""


class DeviceScope(EngagementScopedModel):
    """The authorized boundary of an exposed-device enumeration.

    At least one network or domain must be declared. Networks are CIDR strings;
    an address is in scope when it is contained in an authorized network, and a
    record is also in scope when its hostname is under an authorized domain.
    """

    schema_name: Literal["olympus.argus-device-scope"] = "olympus.argus-device-scope"
    schema_version: Literal["1.0.0"] = "1.0.0"
    networks: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)

    @field_validator("networks")
    @classmethod
    def _validate_networks(cls, value: list[str]) -> list[str]:
        seen: dict[str, None] = {}
        for raw in value:
            item = raw.strip()
            if not item:
                continue
            try:
                ipaddress.ip_network(item, strict=False)
            except ValueError as exc:
                raise DeviceScopeError(f"invalid network: {raw!r}") from exc
            seen.setdefault(item, None)
        return list(seen)

    @field_validator("domains")
    @classmethod
    def _validate_domains(cls, value: list[str]) -> list[str]:
        seen: dict[str, None] = {}
        for raw in value:
            item = raw.strip().lower().rstrip(".")
            if not item:
                continue
            if not _DOMAIN_RE.fullmatch(item):
                raise DeviceScopeError(f"invalid domain: {raw!r}")
            seen.setdefault(item, None)
        return list(seen)

    def model_post_init(self, _context: object) -> None:
        if not self.networks and not self.domains:
            raise DeviceScopeError("scope must declare at least one network or domain")

    def _parsed_networks(self) -> tuple[_IpNetwork, ...]:
        # Cached by CIDR content so a large host-search response does not re-parse
        # every network for each of up to ``_MAX_ITEMS`` records.
        return _parse_networks(tuple(self.networks))

    def covers_ip(self, ip: str) -> bool:
        try:
            address = ipaddress.ip_address(ip.strip())
        except ValueError:
            return False
        return any(address in network for network in self._parsed_networks())

    def covers_host(self, host: str) -> bool:
        host = host.strip().lower().rstrip(".")
        return bool(host) and any(
            host == domain or host.endswith(f".{domain}") for domain in self.domains
        )

    def authorizes(self, ip: str, hostnames: list[str]) -> bool:
        return self.covers_ip(ip) or any(self.covers_host(name) for name in hostnames)


class DeviceSearchClient(Protocol):
    """Provider of a raw host-search response for a scope-constrained query."""

    def search(self, query: str) -> str:
        """Return the raw response body for ``query`` (e.g. a Shodan host search)."""
        ...


@dataclass(frozen=True)
class ExposedDevice:
    """Exposure metadata for one in-scope host — never any device content."""

    ip: str
    port: int
    transport: str = "tcp"
    service: str = ""
    product: str = ""
    device_type: str = ""
    hostname: str = ""

    @property
    def risky(self) -> bool:
        return self.service.lower() in _RISKY_SERVICES or self.port in _RISKY_PORTS

    @property
    def severity(self) -> Severity:
        return Severity.HIGH if self.risky else Severity.LOW

    def to_dict(self) -> dict[str, object]:
        return {
            "ip": self.ip,
            "port": self.port,
            "transport": self.transport,
            "service": self.service,
            "product": self.product,
            "device_type": self.device_type,
            "hostname": self.hostname,
            "severity": self.severity.value,
        }


@dataclass(frozen=True)
class DeviceRun:
    """The scoped outcome of an exposed-device enumeration."""

    devices: tuple[ExposedDevice, ...] = ()
    errors: tuple[tuple[str, str], ...] = ()

    @property
    def total(self) -> int:
        return len(self.devices)

    @property
    def risky(self) -> int:
        return sum(1 for device in self.devices if device.risky)

    def manifest(self) -> dict[str, object]:
        return {
            "schema_name": "olympus.argus-device-exposure",
            "schema_version": "1.0.0",
            "devices_found": self.total,
            "risky_devices": self.risky,
            "devices": [device.to_dict() for device in self.devices],
            "errors": [{"source": src, "error": err} for src, err in self.errors],
            "limitations": list(LIMITATIONS),
        }

    def findings(self, asset_id: str, *, engagement_id: str | None = None) -> list[Finding]:
        findings: list[Finding] = []
        for device in self.devices:
            descriptor = device.service or device.product or "service"
            where = f"{device.ip}:{device.port}/{device.transport}"
            evidence = [f"{where} {descriptor}".strip()]
            if device.device_type:
                evidence.append(f"device type: {device.device_type}")
            if device.hostname:
                evidence.append(f"hostname: {device.hostname}")
            findings.append(
                Finding(
                    asset_id=asset_id,
                    engagement_id=engagement_id,
                    source=Source.ARGUS,
                    title=f"Exposed device {where}",
                    severity=device.severity,
                    evidence=evidence,
                    tags=["exposed-device", device.transport],
                )
            )
        return findings


def build_queries(scope: DeviceScope) -> list[str]:
    """Return scope-constrained host-search queries, one per network and domain."""
    queries = [f"net:{cidr}" for cidr in scope.networks]
    queries += [f"hostname:{domain}" for domain in scope.domains]
    return queries


def _guard_payload(payload: str) -> None:
    if len(payload.encode("utf-8")) > _MAX_PAYLOAD_BYTES:
        raise DeviceScopeError("recorded response exceeds the accepted size")
    _reject_deep_json(payload)


def _reject_deep_json(text: str) -> None:
    """Bound JSON nesting before the recursive decoder sees hostile input.

    Only brackets outside string literals are counted, so a value that merely
    contains ``[`` or ``{`` is never mistaken for nesting.
    """
    depth = 0
    in_string = False
    escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > _MAX_JSON_DEPTH:
                raise DeviceScopeError(
                    f"host-search response exceeds the {_MAX_JSON_DEPTH}-level depth limit"
                )
        elif char in "]}":
            depth -= 1


def _hostnames(record: dict[str, object]) -> list[str]:
    raw = record.get("hostnames")
    if not isinstance(raw, list):
        return []
    return [name for name in raw if isinstance(name, str)]


def parse_host_search(scope: DeviceScope, payload: str) -> list[ExposedDevice]:
    """Parse a Shodan-style host-search JSON body, keeping only in-scope hosts.

    Only exposure metadata is read; banners, ``data`` bodies, screenshots and
    certificates are deliberately ignored. See
    https://developer.shodan.io/api for the ``matches[]`` record shape.
    """
    import json

    _guard_payload(payload)
    try:
        document = json.loads(payload)
    except json.JSONDecodeError as exc:
        raise DeviceScopeError("host-search response is not valid JSON") from exc
    if not isinstance(document, dict):
        raise DeviceScopeError("host-search response must be a JSON object")
    matches = document.get("matches", [])
    if not isinstance(matches, list):
        raise DeviceScopeError("host-search 'matches' must be a JSON array")

    devices: list[ExposedDevice] = []
    for record in matches[:_MAX_ITEMS]:
        if not isinstance(record, dict):
            continue
        ip = record.get("ip_str")
        port = record.get("port")
        if not isinstance(ip, str) or not isinstance(port, int) or isinstance(port, bool):
            continue
        hostnames = _hostnames(record)
        if not scope.authorizes(ip, hostnames):
            continue
        devices.append(
            ExposedDevice(
                ip=ip,
                port=port,
                transport=_text(record.get("transport"), "tcp"),
                service=_text(record.get("_shodan", {}), "", key="module"),
                product=_text(record.get("product"), ""),
                device_type=_text(record.get("devicetype"), ""),
                hostname=hostnames[0] if hostnames else "",
            )
        )
    return devices


def _text(value: object, default: str, *, key: str = "") -> str:
    if key:
        if isinstance(value, dict):
            inner = value.get(key)
            return inner.strip() if isinstance(inner, str) else default
        return default
    return value.strip() if isinstance(value, str) else default


def assess_devices(
    scope: DeviceScope,
    *,
    client: DeviceSearchClient | None = None,
    authorized: bool,
    policy: ExecutionPolicy | None = None,
) -> DeviceRun:
    """Run a scope-gated exposed-device enumeration, fail-closed without authorization."""
    effective = policy or ExecutionPolicy(authorized=authorized)
    effective.require_authorization("argus exposed-device enumeration")

    devices: list[ExposedDevice] = []
    errors: list[tuple[str, str]] = []
    seen: set[tuple[str, int]] = set()
    if client is not None:
        for query in build_queries(scope):
            try:
                payload = client.search(query)
                for device in parse_host_search(scope, payload):
                    key = (device.ip, device.port)
                    if key not in seen:
                        seen.add(key)
                        devices.append(device)
            except DeviceScopeError as exc:
                errors.append((query, str(exc)))
            except Exception as exc:
                errors.append((query, f"query failed: {exc}"))
    return DeviceRun(devices=tuple(devices), errors=tuple(errors))


@dataclass(frozen=True)
class ShodanHostSearchClient:
    """Live adapter over an injected :class:`HttpClient` for a host-search API.

    The API key is supplied by the operator (never hard-coded). The default URL
    targets Shodan's documented host-search endpoint; a compatible provider can
    be pointed to with ``base_url``. See https://developer.shodan.io/api.
    """

    http: HttpClient
    api_key: str
    base_url: str = "https://api.shodan.io/shodan/host/search"

    def search(self, query: str) -> str:
        from urllib.parse import urlencode

        # The API key travels in the query string, so a transport error whose
        # message echoes the request URL would leak it. Never surface the URL:
        # re-raise with only the exception type, dropping the chained cause.
        params = urlencode({"key": self.api_key, "query": query})
        try:
            response = self.http.get(f"{self.base_url}?{params}")
        except Exception as exc:  # sanitize any URL-bearing transport error
            raise DeviceScopeError(f"host search request failed ({type(exc).__name__})") from None
        if response.status_code != 200:
            raise DeviceScopeError(f"host search returned HTTP {response.status_code}")
        return response.body


def load_scope(raw: str) -> DeviceScope:
    """Parse and validate a :class:`DeviceScope` from a JSON document."""
    import json

    try:
        document = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise DeviceScopeError("scope is not valid JSON") from exc
    if not isinstance(document, dict):
        raise DeviceScopeError("scope must be a JSON object")
    try:
        return DeviceScope.model_validate(document)
    except DeviceScopeError:
        raise
    except Exception as exc:
        raise DeviceScopeError(f"invalid scope: {exc}") from exc


def analyze_recorded(scope: DeviceScope, payload: str) -> DeviceRun:
    """Parse a single recorded host-search response offline, for the Web viewer."""
    return DeviceRun(devices=tuple(parse_host_search(scope, payload)))
