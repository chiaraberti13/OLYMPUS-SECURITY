"""Passive data-breach exposure assessment for Argus (OSINT-3).

For an in-scope domain or e-mail address, this measures exposure in known data
breaches — which breaches an identity appears in, when, and which *categories* of
data were involved — as a complement to the phone-exposure check already in Argus.
It is a **read of a breach index** (HIBP-style), never an active probe of the target.

Two invariants hold throughout:

* **No secrets, ever.** The module records breach names, dates and the breach's
  declared *data classes* (category labels such as "Email addresses" or "Passwords"),
  plus aggregate counts — it never parses, stores or emits an actual leaked password,
  hash or record, even if a hostile payload contains one.
* **Observed vs hypothesis.** Every breach returned by the source is an *observed*
  record; the module never promotes a guess to a fact.

The core is an offline, deterministic parser (:func:`parse_breach_response`); a live
query is available through the injectable :class:`BreachSource` port, so tests stay
fully offline with recorded (double) responses.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from olympus.core.enums import AssetType, Severity, Source
from olympus.core.fileio import atomic_write_text
from olympus.core.http import HttpClient, HttpRequestError
from olympus.core.models import Asset, Finding

_MAX_BREACHES = 10_000
_MAX_STR = 256
#: Data-class labels that, if present, indicate a password/credential exposure. These
#: are category names from the breach index, never the secrets themselves.
_CREDENTIAL_CLASSES = frozenset(
    {"passwords", "password hints", "security questions and answers", "auth tokens"}
)


class BreachError(RuntimeError):
    """Raised when a breach response cannot be retrieved or decoded."""


def _clip(value: object) -> str:
    return str(value).replace("\x00", "").strip()[:_MAX_STR]


@dataclass(frozen=True)
class Breach:
    """One observed breach record (no secrets, only metadata and category labels)."""

    name: str
    domain: str
    breach_date: str
    pwn_count: int
    data_classes: tuple[str, ...]

    @property
    def exposes_credentials(self) -> bool:
        """Whether the breach's declared data classes include credential categories."""
        return any(cls.lower() in _CREDENTIAL_CLASSES for cls in self.data_classes)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable view (category labels only, never secrets)."""
        return {
            "name": self.name,
            "domain": self.domain,
            "breach_date": self.breach_date,
            "pwn_count": self.pwn_count,
            "data_classes": list(self.data_classes),
            "exposes_credentials": self.exposes_credentials,
        }


@dataclass(frozen=True)
class BreachReport:
    """Observed breach exposure for one subject (domain or e-mail), no secrets."""

    subject: str
    breaches: tuple[Breach, ...]
    source: str

    @property
    def credential_breaches(self) -> tuple[Breach, ...]:
        """The subset of breaches that exposed a credential category."""
        return tuple(b for b in self.breaches if b.exposes_credentials)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable view of the report."""
        return {
            "subject": self.subject,
            "source": self.source,
            "breach_count": len(self.breaches),
            "credential_breach_count": len(self.credential_breaches),
            "breaches": [b.to_dict() for b in self.breaches],
        }


def _parse_one(entry: dict[str, Any]) -> Breach | None:
    name = _clip(entry.get("Name") or entry.get("name") or "")
    if not name:
        return None
    classes_raw = entry.get("DataClasses") or entry.get("data_classes") or []
    classes = (
        tuple(_clip(c) for c in classes_raw if isinstance(c, str))
        if isinstance(classes_raw, list)
        else ()
    )
    try:
        pwn = int(entry.get("PwnCount") or entry.get("pwn_count") or 0)
    except (TypeError, ValueError):
        pwn = 0
    return Breach(
        name=name,
        domain=_clip(entry.get("Domain") or entry.get("domain") or ""),
        breach_date=_clip(entry.get("BreachDate") or entry.get("breach_date") or ""),
        pwn_count=max(pwn, 0),
        data_classes=classes,
    )


def parse_breach_response(subject: str, payload: str, *, source: str = "hibp") -> BreachReport:
    """Parse a HIBP-style breach JSON array offline into a report (no secrets kept)."""
    subject_clean = subject.strip().lower()
    if not subject_clean:
        raise BreachError("a subject (domain or e-mail) is required")
    try:
        entries = json.loads(payload)
    except json.JSONDecodeError as exc:
        raise BreachError("invalid JSON returned by the breach source") from exc
    if not isinstance(entries, list):
        raise BreachError("breach response must be a JSON array")
    breaches: list[Breach] = []
    for entry in entries[:_MAX_BREACHES]:
        if isinstance(entry, dict):
            parsed = _parse_one(entry)
            if parsed is not None:
                breaches.append(parsed)
    breaches.sort(key=lambda b: (b.breach_date, b.name))
    return BreachReport(subject=subject_clean, breaches=tuple(breaches), source=source)


class BreachSource(Protocol):
    """Provider of observed breach records for a subject (an injectable port)."""

    def lookup(self, subject: str) -> BreachReport:
        """Return the breach report for ``subject`` (domain or e-mail)."""
        ...


@dataclass(frozen=True)
class HibpBreachSource:
    """Live, key-gated Have I Been Pwned source (metadata only; never a password)."""

    client: HttpClient
    endpoint: str = "https://haveibeenpwned.com/api/v3"

    def lookup(self, subject: str) -> BreachReport:
        """Fetch breach metadata for ``subject`` over the injected client."""
        kind = "breachedaccount" if "@" in subject else "breacheddomain"
        try:
            response = self.client.get(
                f"{self.endpoint}/{kind}/{subject.strip()}?truncateResponse=false"
            )
        except HttpRequestError as exc:
            raise BreachError(f"breach lookup failed: {exc}") from exc
        if response.status_code == 404:
            return BreachReport(subject=subject.strip().lower(), breaches=(), source="hibp")
        if response.status_code != 200:
            raise BreachError(f"breach source returned HTTP {response.status_code}")
        return parse_breach_response(subject, response.body)


def build_breach_asset(report: BreachReport) -> Asset:
    """Map a breach report onto a ``core.Asset`` for the subject."""
    asset_type = AssetType.ACCOUNT if "@" in report.subject else AssetType.DOMAIN
    return Asset(
        asset_type=asset_type,
        hostname=report.subject,
        source=Source.ARGUS,
        tags=["argus", "breach", report.source],
        metadata={
            "breach_count": str(len(report.breaches)),
            "credential_breach_count": str(len(report.credential_breaches)),
            "source": report.source,
        },
    )


def build_breach_findings(asset_id: str, report: BreachReport) -> list[Finding]:
    """Derive exposure findings — credential exposure is higher severity."""
    if not report.breaches:
        return []
    findings: list[Finding] = [
        Finding(
            asset_id=asset_id,
            source=Source.ARGUS,
            title="Subject appears in known data breaches",
            description=(
                f"{report.subject} is present in {len(report.breaches)} known breach(es). "
                "This is observed breach-index metadata (names, dates, data categories), not "
                "any leaked secret; use it to prompt credential resets and monitoring."
            ),
            severity=Severity.LOW,
            evidence=[f"subject={report.subject}", f"breaches={len(report.breaches)}"],
        )
    ]
    credential = report.credential_breaches
    if credential:
        findings.append(
            Finding(
                asset_id=asset_id,
                source=Source.ARGUS,
                title="Breaches exposed credential-category data",
                description=(
                    f"{len(credential)} of the breaches declare a credential category "
                    "(passwords, hints, security questions or tokens). Treat associated "
                    "credentials as compromised and rotate them. No secret is read or stored."
                ),
                severity=Severity.MEDIUM,
                evidence=[f"subject={report.subject}", f"credential_breaches={len(credential)}"],
            )
        )
    return findings


@dataclass(frozen=True)
class BreachIntel:
    """Everything Argus learned about one subject's breach exposure, for export."""

    report: BreachReport
    asset: Asset
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable view of the whole bundle."""
        return {
            "report": self.report.to_dict(),
            "asset": json.loads(self.asset.model_dump_json()),
            "findings": [json.loads(f.model_dump_json()) for f in self.findings],
        }


def build_breach_intel(report: BreachReport) -> BreachIntel:
    """Assemble the report, asset and findings into one exportable bundle."""
    asset = build_breach_asset(report)
    return BreachIntel(
        report=report, asset=asset, findings=build_breach_findings(asset.asset_id, report)
    )


def export_breach_intel(intel: BreachIntel, path: Path) -> None:
    """Write a breach-intel bundle as owner-only JSON to ``path``."""
    atomic_write_text(path, json.dumps(intel.to_dict(), indent=2, sort_keys=True), mode=0o600)
