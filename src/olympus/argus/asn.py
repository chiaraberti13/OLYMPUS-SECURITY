"""Passive ASN -> announced-prefix mapping for Argus (OSINT-5).

To size the perimeter it is authorised to assess, Argus maps an autonomous system
number (ASN) to the IP prefixes it announces. This is a **passive** lookup — a read
of public routing data (RIPEstat announced-prefixes, which draws on RIS/BGP) — never
an active scan of any host.

The core is an offline, deterministic parser (:func:`parse_announced_prefixes`) that
turns a RIPEstat ``announced-prefixes`` JSON payload into a validated, deduplicated,
sorted :class:`AsnReport`. Each prefix is validated as a real IPv4/IPv6 network with
the standard library; anything else is dropped. A live fetch is available through the
injectable :class:`AsnResolver` port (:class:`RipeStatAsnResolver`), so the command can
resolve on its own while tests stay fully offline with recorded responses. The result
maps onto the shared ``Asset``/``Finding`` contract and the Argus graph ``ASN`` entity.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from olympus.core.enums import AssetType, Severity, Source
from olympus.core.fileio import atomic_write_text
from olympus.core.http import HttpClient, HttpRequestError
from olympus.core.models import Asset, Finding

_ASN_RE = re.compile(r"^(?:AS)?(\d{1,10})$", re.IGNORECASE)
_MAX_PREFIXES = 100_000


class AsnError(RuntimeError):
    """Raised when ASN routing data cannot be retrieved or decoded."""


class AsnParseError(ValueError):
    """Raised when the ASN itself is malformed."""


def normalize_asn(raw: str) -> str:
    """Return the canonical ``AS<number>`` form, rejecting anything else."""
    match = _ASN_RE.match(raw.strip())
    if match is None:
        raise AsnParseError(f"not a valid AS number: {raw!r}")
    number = int(match.group(1))
    if number > 4294967295:  # 32-bit ASN space
        raise AsnParseError(f"AS number out of range: {raw!r}")
    return f"AS{number}"


def asn_number(asn: str) -> str:
    """Return the bare numeric part of a normalised ASN (``AS13335`` -> ``13335``)."""
    return normalize_asn(asn)[2:]


def _classify(prefix: str) -> tuple[str, int] | None:
    """Return (normalised-cidr, version) if ``prefix`` is a valid network, else None."""
    try:
        network = ipaddress.ip_network(prefix.strip(), strict=False)
    except ValueError:
        return None
    return str(network), network.version


@dataclass(frozen=True)
class AsnReport:
    """A validated map of one ASN to the prefixes it announces."""

    asn: str
    holder: str
    prefixes: tuple[str, ...]
    source: str

    @property
    def ipv4(self) -> tuple[str, ...]:
        """The announced IPv4 prefixes."""
        return tuple(p for p in self.prefixes if ":" not in p)

    @property
    def ipv6(self) -> tuple[str, ...]:
        """The announced IPv6 prefixes."""
        return tuple(p for p in self.prefixes if ":" in p)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable view of the report."""
        return {
            "asn": self.asn,
            "holder": self.holder,
            "source": self.source,
            "prefix_count": len(self.prefixes),
            "ipv4_count": len(self.ipv4),
            "ipv6_count": len(self.ipv6),
            "prefixes": list(self.prefixes),
        }


def parse_announced_prefixes(asn: str, payload: str, *, holder: str = "") -> AsnReport:
    """Parse a RIPEstat ``announced-prefixes`` JSON payload offline into a report."""
    normalized = normalize_asn(asn)
    try:
        document = json.loads(payload)
    except json.JSONDecodeError as exc:
        raise AsnError("invalid JSON returned by the routing data source") from exc
    if not isinstance(document, dict):
        raise AsnError("routing response must be a JSON object")
    data = document.get("data")
    entries = data.get("prefixes") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        raise AsnError("routing response has no 'data.prefixes' array")
    seen: set[str] = set()
    for entry in entries[:_MAX_PREFIXES]:
        raw = entry.get("prefix") if isinstance(entry, dict) else None
        if not isinstance(raw, str):
            continue
        classified = _classify(raw)
        if classified is not None:
            seen.add(classified[0])
    # IPv4 before IPv6, each group sorted by network address for a stable result.
    ipv4 = sorted((p for p in seen if ":" not in p), key=lambda p: ipaddress.ip_network(p))
    ipv6 = sorted((p for p in seen if ":" in p), key=lambda p: ipaddress.ip_network(p))
    return AsnReport(asn=normalized, holder=holder, prefixes=(*ipv4, *ipv6), source="ripestat")


class AsnResolver(Protocol):
    """Provider of the prefixes announced by an ASN (an injectable port)."""

    def resolve(self, asn: str) -> AsnReport:
        """Return the announced-prefix report for ``asn``."""
        ...


@dataclass(frozen=True)
class RipeStatAsnResolver:
    """Live, keyless resolver backed by RIPEstat (passive routing data)."""

    client: HttpClient
    endpoint: str = "https://stat.ripe.net/data/announced-prefixes/data.json"

    def resolve(self, asn: str) -> AsnReport:
        """Fetch and parse the announced prefixes for ``asn`` over the injected client."""
        number = asn_number(asn)
        try:
            response = self.client.get(f"{self.endpoint}?resource=AS{number}")
        except HttpRequestError as exc:
            raise AsnError(f"routing data request failed: {exc}") from exc
        if response.status_code != 200:
            raise AsnError(f"routing data source returned HTTP {response.status_code}")
        return parse_announced_prefixes(asn, response.body)


def build_asn_asset(report: AsnReport) -> Asset:
    """Map an ASN report onto a ``core.Asset`` recording the announced surface."""
    metadata: dict[str, str] = {
        "asn": report.asn,
        "prefix_count": str(len(report.prefixes)),
        "ipv4_count": str(len(report.ipv4)),
        "ipv6_count": str(len(report.ipv6)),
        "source": report.source,
    }
    if report.holder:
        metadata["holder"] = report.holder
    return Asset(
        asset_type=AssetType.OTHER,
        hostname=report.asn,
        source=Source.ARGUS,
        tags=["argus", "asn", "routing"],
        metadata=metadata,
    )


def build_asn_findings(asset_id: str, report: AsnReport) -> list[Finding]:
    """Derive an informational surface-sizing finding from the announced prefixes."""
    if not report.prefixes:
        return []
    return [
        Finding(
            asset_id=asset_id,
            source=Source.ARGUS,
            title="ASN announces routable prefixes",
            description=(
                f"{report.asn} announces {len(report.prefixes)} prefix(es) "
                f"({len(report.ipv4)} IPv4, {len(report.ipv6)} IPv6). These bound the "
                "IP surface attributable to the organisation; confirm each is in scope "
                "before any active assessment."
            ),
            severity=Severity.INFO,
            evidence=[f"asn={report.asn}", f"prefixes={len(report.prefixes)}"],
        )
    ]


@dataclass(frozen=True)
class AsnIntel:
    """Everything Argus learned about one ASN's announced surface, for export."""

    report: AsnReport
    asset: Asset
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable view of the whole bundle."""
        return {
            "report": self.report.to_dict(),
            "asset": json.loads(self.asset.model_dump_json()),
            "findings": [json.loads(f.model_dump_json()) for f in self.findings],
        }


def build_asn_intel(report: AsnReport) -> AsnIntel:
    """Assemble the report, asset and findings into one exportable bundle."""
    asset = build_asn_asset(report)
    return AsnIntel(report=report, asset=asset, findings=build_asn_findings(asset.asset_id, report))


def export_asn_intel(intel: AsnIntel, path: Path) -> None:
    """Write an ASN-intel bundle as owner-only JSON to ``path``."""
    atomic_write_text(path, json.dumps(intel.to_dict(), indent=2, sort_keys=True), mode=0o600)
