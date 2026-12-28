"""Passive IP reputation enrichment for Argus (INTEL-1).

Given an IP address observed during an engagement, this enriches it with third-party
reputation signals (GreyNoise Community, AbuseIPDB). The lookup is **passive** — it
asks a reputation database *about* the IP and never touches the IP itself.

Design rules, mirrored on the rest of Argus:

* **Observed vs hypothesis.** Each source contributes an *observed*
  :class:`ReputationObservation` — exactly what that source reported, with its own
  classification and provenance. The module then derives one :class:`ReputationVerdict`
  which is explicitly a *hypothesis* (``derived=True``); a single source's "malicious"
  is never silently promoted to fact.
* **Explicit provenance.** Every observation records which source it came from and the
  raw signal fields it was read from, so a reader can audit the conclusion.
* **Injectable + cached.** Sources are injectable :class:`ReputationSource` ports, so
  tests run offline with recorded responses; a small TTL :class:`ReputationCache` keeps
  repeated look-ups within rate limits.

Offline parsers (:func:`parse_greynoise_community`, :func:`parse_abuseipdb`) are the
deterministic core; live clients wrap them over an injected :class:`HttpClient`.
"""

from __future__ import annotations

import ipaddress
import json
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol

from olympus.core.enums import AssetType, Severity, Source
from olympus.core.fileio import atomic_write_text
from olympus.core.http import HttpClient, HttpRequestError
from olympus.core.models import Asset, Finding

_MAX_STR = 512


class Classification(StrEnum):
    """Normalised reputation classification, worst-to-best for aggregation."""

    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    BENIGN = "benign"
    UNKNOWN = "unknown"


_SEVERITY_ORDER = {
    Classification.MALICIOUS: 3,
    Classification.SUSPICIOUS: 2,
    Classification.BENIGN: 1,
    Classification.UNKNOWN: 0,
}


class ReputationError(RuntimeError):
    """Raised when a reputation response cannot be retrieved or decoded."""


def _validate_ip(ip: str) -> str:
    try:
        return str(ipaddress.ip_address(ip.strip()))
    except ValueError as exc:
        raise ReputationError(f"invalid IP address: {ip!r}") from exc


def _clip(value: object) -> str:
    return str(value).replace("\x00", "").strip()[:_MAX_STR]


@dataclass(frozen=True)
class ReputationObservation:
    """One source's observed report about an IP (provenance-bearing, no derivation)."""

    source: str
    ip: str
    classification: Classification
    score: int | None
    last_seen: str
    provenance: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable view of the observation."""
        return {
            "source": self.source,
            "ip": self.ip,
            "classification": self.classification.value,
            "score": self.score,
            "last_seen": self.last_seen,
            "provenance": list(self.provenance),
            "observed": True,
        }


@dataclass(frozen=True)
class ReputationVerdict:
    """A derived hypothesis aggregated from observations — never a promoted fact."""

    ip: str
    classification: Classification
    observations: tuple[ReputationObservation, ...]
    derived: bool = True

    @property
    def source_names(self) -> tuple[str, ...]:
        """The sources that contributed observations, in order."""
        return tuple(obs.source for obs in self.observations)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable view of the verdict and its evidence."""
        return {
            "ip": self.ip,
            "classification": self.classification.value,
            "derived": self.derived,
            "sources": list(self.source_names),
            "observations": [obs.to_dict() for obs in self.observations],
        }


def aggregate_verdict(ip: str, observations: Sequence[ReputationObservation]) -> ReputationVerdict:
    """Combine observations into a derived verdict, taking the worst classification."""
    validated = _validate_ip(ip)
    worst = Classification.UNKNOWN
    for obs in observations:
        if _SEVERITY_ORDER[obs.classification] > _SEVERITY_ORDER[worst]:
            worst = obs.classification
    return ReputationVerdict(ip=validated, classification=worst, observations=tuple(observations))


# --- offline parsers --------------------------------------------------------- #


def parse_greynoise_community(ip: str, payload: str) -> ReputationObservation:
    """Parse a GreyNoise Community API response into an observation."""
    validated = _validate_ip(ip)
    try:
        data = json.loads(payload)
    except json.JSONDecodeError as exc:
        raise ReputationError("invalid JSON from GreyNoise") from exc
    if not isinstance(data, dict):
        raise ReputationError("GreyNoise response must be a JSON object")
    raw = _clip(data.get("classification") or "").lower()
    if raw == "malicious":
        classification = Classification.MALICIOUS
    elif raw == "benign":
        classification = Classification.BENIGN
    elif data.get("noise") or data.get("riot"):
        classification = Classification.SUSPICIOUS
    else:
        classification = Classification.UNKNOWN
    return ReputationObservation(
        source="greynoise-community",
        ip=validated,
        classification=classification,
        score=None,
        last_seen=_clip(data.get("last_seen") or ""),
        provenance=(f"classification={raw or 'none'}", f"noise={bool(data.get('noise'))}"),
    )


def parse_abuseipdb(ip: str, payload: str) -> ReputationObservation:
    """Parse an AbuseIPDB /check response into an observation."""
    validated = _validate_ip(ip)
    try:
        data = json.loads(payload)
    except json.JSONDecodeError as exc:
        raise ReputationError("invalid JSON from AbuseIPDB") from exc
    record = data.get("data") if isinstance(data, dict) else None
    if not isinstance(record, dict):
        raise ReputationError("AbuseIPDB response must contain a data object")
    try:
        score = int(record.get("abuseConfidenceScore") or 0)
    except (TypeError, ValueError):
        score = 0
    score = max(0, min(score, 100))
    if score >= 75:
        classification = Classification.MALICIOUS
    elif score >= 25:
        classification = Classification.SUSPICIOUS
    elif record.get("isWhitelisted"):
        classification = Classification.BENIGN
    else:
        classification = Classification.UNKNOWN
    return ReputationObservation(
        source="abuseipdb",
        ip=validated,
        classification=classification,
        score=score,
        last_seen=_clip(record.get("lastReportedAt") or ""),
        provenance=(
            f"abuseConfidenceScore={score}",
            f"totalReports={record.get('totalReports', 0)}",
        ),
    )


# --- injectable sources + cache ---------------------------------------------- #


class ReputationSource(Protocol):
    """Provider of a reputation observation for an IP (an injectable port)."""

    @property
    def name(self) -> str:
        """Stable source name used for cache keys and provenance."""
        ...

    def lookup(self, ip: str) -> ReputationObservation:
        """Return the observation for ``ip``."""
        ...


@dataclass(frozen=True)
class GreyNoiseCommunitySource:
    """Live GreyNoise Community source (keyless tier) over an injected client."""

    client: HttpClient
    endpoint: str = "https://api.greynoise.io/v3/community"
    name: str = "greynoise-community"

    def lookup(self, ip: str) -> ReputationObservation:
        """Fetch and parse the GreyNoise Community record for ``ip``."""
        validated = _validate_ip(ip)
        try:
            response = self.client.get(f"{self.endpoint}/{validated}")
        except HttpRequestError as exc:
            raise ReputationError(f"GreyNoise request failed: {exc}") from exc
        if response.status_code == 404:
            return ReputationObservation(
                source=self.name,
                ip=validated,
                classification=Classification.UNKNOWN,
                score=None,
                last_seen="",
                provenance=("http=404-not-observed",),
            )
        if response.status_code != 200:
            raise ReputationError(f"GreyNoise returned HTTP {response.status_code}")
        return parse_greynoise_community(validated, response.body)


@dataclass(frozen=True)
class AbuseIpdbSource:
    """Live AbuseIPDB source (key-gated) over an injected client."""

    client: HttpClient
    endpoint: str = "https://api.abuseipdb.com/api/v2/check"
    name: str = "abuseipdb"

    def lookup(self, ip: str) -> ReputationObservation:
        """Fetch and parse the AbuseIPDB record for ``ip``."""
        validated = _validate_ip(ip)
        try:
            response = self.client.get(f"{self.endpoint}?ipAddress={validated}&maxAgeInDays=90")
        except HttpRequestError as exc:
            raise ReputationError(f"AbuseIPDB request failed: {exc}") from exc
        if response.status_code != 200:
            raise ReputationError(f"AbuseIPDB returned HTTP {response.status_code}")
        return parse_abuseipdb(validated, response.body)


@dataclass
class ReputationCache:
    """A tiny TTL cache keyed by (source, ip) to stay within source rate limits."""

    ttl_seconds: float = 3600.0
    clock: Callable[[], float] = time.monotonic
    _store: dict[tuple[str, str], tuple[float, ReputationObservation]] = field(default_factory=dict)

    def get(self, source: str, ip: str) -> ReputationObservation | None:
        """Return a cached, unexpired observation, or None."""
        entry = self._store.get((source, ip))
        if entry is None:
            return None
        expires_at, observation = entry
        if self.clock() >= expires_at:
            del self._store[(source, ip)]
            return None
        return observation

    def put(self, observation: ReputationObservation) -> None:
        """Store an observation with the cache's TTL."""
        key = (observation.source, observation.ip)
        self._store[key] = (self.clock() + self.ttl_seconds, observation)


def enrich_ip(
    ip: str, sources: Sequence[ReputationSource], *, cache: ReputationCache | None = None
) -> ReputationVerdict:
    """Query each source (cache-first) and derive one hypothesis verdict for ``ip``."""
    validated = _validate_ip(ip)
    observations: list[ReputationObservation] = []
    for source in sources:
        cached = cache.get(source.name, validated) if cache is not None else None
        if cached is not None:
            observations.append(cached)
            continue
        observation = source.lookup(validated)
        if cache is not None:
            cache.put(observation)
        observations.append(observation)
    return aggregate_verdict(validated, observations)


# --- contract mapping + export ----------------------------------------------- #


def build_reputation_asset(verdict: ReputationVerdict) -> Asset:
    """Map a reputation verdict onto a ``core.Asset`` for the IP."""
    return Asset(
        asset_type=AssetType.IP,
        ip_addresses=[verdict.ip],
        source=Source.ARGUS,
        tags=["argus", "reputation", *verdict.source_names],
        metadata={
            "classification": verdict.classification.value,
            "sources": ",".join(verdict.source_names),
        },
    )


def build_reputation_findings(asset_id: str, verdict: ReputationVerdict) -> list[Finding]:
    """Derive a finding when the hypothesis is suspicious or malicious."""
    if verdict.classification in (Classification.UNKNOWN, Classification.BENIGN):
        return []
    severity = (
        Severity.MEDIUM if verdict.classification is Classification.MALICIOUS else Severity.LOW
    )
    return [
        Finding(
            asset_id=asset_id,
            source=Source.ARGUS,
            title=f"IP reputation hypothesis: {verdict.classification.value}",
            description=(
                f"Reputation sources ({', '.join(verdict.source_names)}) suggest {verdict.ip} is "
                f"{verdict.classification.value}. This is a derived hypothesis from third-party "
                "signals, not a confirmed fact; corroborate before acting."
            ),
            severity=severity,
            evidence=[f"ip={verdict.ip}", f"sources={','.join(verdict.source_names)}"],
        )
    ]


@dataclass(frozen=True)
class ReputationIntel:
    """Everything Argus derived about one IP's reputation, for export."""

    verdict: ReputationVerdict
    asset: Asset
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable view of the whole bundle."""
        return {
            "verdict": self.verdict.to_dict(),
            "asset": json.loads(self.asset.model_dump_json()),
            "findings": [json.loads(f.model_dump_json()) for f in self.findings],
        }


def build_reputation_intel(verdict: ReputationVerdict) -> ReputationIntel:
    """Assemble the verdict, asset and findings into one exportable bundle."""
    asset = build_reputation_asset(verdict)
    return ReputationIntel(
        verdict=verdict, asset=asset, findings=build_reputation_findings(asset.asset_id, verdict)
    )


def export_reputation_intel(intel: ReputationIntel, path: Path) -> None:
    """Write a reputation-intel bundle as owner-only JSON to ``path``."""
    atomic_write_text(path, json.dumps(intel.to_dict(), indent=2, sort_keys=True), mode=0o600)
