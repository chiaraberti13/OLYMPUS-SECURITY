"""Defensive honeytokens / canaries (DEF-1).

A *honeytoken* is a piece of bait with no legitimate use: a beacon URL, a canary
hostname, or a marker string planted inside a document. Nobody should ever touch
it, so any access is, by construction, suspicious. Olympus generates tokens
offline, records them in a registry, and later correlates observed accesses
(from web logs, DNS logs or any text the defender collects) back to the planted
token — turning a hit into an evidence-bearing :class:`~olympus.core.models.Finding`.

This is a **defensive** capability, the benign counterpart of an engagement
tracking beacon (see ROADMAP ``REDK-7``). It detects access to *your own* bait;
it is not a tool for tracking people. Honest constraints are stated in
:data:`LIMITATIONS` and must be surfaced to the user:

- The canary domain/host must be one the defender controls; the beacon only
  records a hit when *their* infrastructure is queried.
- A trigger is evidence of access, not attribution: it says the bait was
  touched, never by whom. Investigate before acting.
- Correlation is an exact substring match of the planted artifact in collected
  text; it neither collects nor stores anyone's personal data on its own.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator

from olympus.core.enums import Severity, Source
from olympus.core.fileio import atomic_write_text, read_regular_text
from olympus.core.ids import new_id
from olympus.core.models import Finding, OlympusModel

#: The honest limits of honeytoken detection, surfaced in the CLI and the Web UI.
LIMITATIONS: tuple[str, ...] = (
    "A honeytoken only reports a hit when infrastructure you control is touched; "
    "the canary domain or host must be one you own and can observe.",
    "A trigger is evidence that the bait was accessed, not who accessed it; "
    "it is a starting point for investigation, never attribution.",
    "Correlation is an exact match of the planted artifact in the text you supply; "
    "it does not collect or store anyone's personal data on its own.",
)

HoneytokenType = Literal["web_beacon", "dns_canary", "document"]

#: A token discriminator: lowercase hex, long enough to be unguessable.
_SLUG_RE = re.compile(r"^[0-9a-f]{8,64}$")
#: A defender-controlled canary host: a plain DNS name, no scheme/port/path.
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
#: The fixed prefix of a document marker, so a planted string is recognizable.
_MARKER_PREFIX = "OLYMPUS-CANARY-"
#: Cap on a registry file read from disk (a registry is small, a few KB per token).
_MAX_REGISTRY_BYTES = 50_000_000


class HoneytokenError(ValueError):
    """Raised when a honeytoken cannot be generated or a registry is invalid."""


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _default_slug() -> str:
    """Return a fresh, unguessable 16-hex-character token discriminator."""
    return secrets.token_hex(8)


class Honeytoken(OlympusModel):
    """One planted piece of bait and the artifact to watch for."""

    schema_name: str = "olympus.honeytoken"
    token_id: str = Field(default_factory=lambda: new_id("honeytoken"))
    token_type: HoneytokenType
    #: Where the token is planted, in the defender's words (e.g. "wiki admin page").
    label: str = Field(min_length=1, max_length=200)
    #: The unique artifact whose appearance means the bait was touched.
    trap: str = Field(min_length=1, max_length=512)
    #: The discriminator embedded in ``trap`` (shared by a beacon and its marker).
    slug: str
    engagement_id: str | None = None
    created_at: datetime = Field(default_factory=_utcnow)
    notes: str = Field(default="", max_length=1000)

    @field_validator("slug")
    @classmethod
    def _validate_slug(cls, value: str) -> str:
        if not _SLUG_RE.fullmatch(value):
            raise HoneytokenError("slug must be 8-64 lowercase hex characters")
        return value

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable view (ISO timestamp)."""
        return {
            "token_id": self.token_id,
            "token_type": self.token_type,
            "label": self.label,
            "trap": self.trap,
            "slug": self.slug,
            "engagement_id": self.engagement_id,
            "created_at": self.created_at.astimezone(UTC).isoformat(),
            "notes": self.notes,
        }


class HoneytokenRegistry(OlympusModel):
    """A persisted catalogue of generated honeytokens."""

    schema_name: str = "olympus.honeytoken-registry"
    tokens: list[Honeytoken] = Field(default_factory=list)

    def add(self, token: Honeytoken) -> None:
        """Append ``token``, rejecting a duplicate trap (which would be ambiguous)."""
        if any(existing.trap == token.trap for existing in self.tokens):
            raise HoneytokenError(f"a token with the same trap already exists: {token.trap!r}")
        self.tokens.append(token)

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable view of the whole registry."""
        return {
            "schema_name": self.schema_name,
            "schema_version": self.schema_version,
            "tokens": [token.to_dict() for token in self.tokens],
        }


def _validate_canary_domain(domain: str) -> str:
    cleaned = domain.strip().rstrip(".").lower()
    if not _DOMAIN_RE.fullmatch(cleaned):
        raise HoneytokenError(
            f"base domain must be a plain canary hostname you control (no scheme or path): "
            f"{domain!r}"
        )
    return cleaned


def generate_honeytoken(
    kind: HoneytokenType,
    label: str,
    *,
    base_domain: str,
    engagement_id: str | None = None,
    notes: str = "",
    slug_source: Callable[[], str] = _default_slug,
    now: Callable[[], datetime] = _utcnow,
) -> Honeytoken:
    """Build a honeytoken of ``kind`` planted at ``label``.

    ``base_domain`` is the defender-controlled canary host. ``slug_source`` and
    ``now`` are injectable so tests are deterministic. The three token types map
    to three artifacts to watch for:

    - ``web_beacon`` → a one-pixel beacon URL ``https://<domain>/b/<slug>.png``.
    - ``dns_canary`` → a canary hostname ``<slug>.<domain>`` (a DNS lookup of it
      is the hit).
    - ``document`` → a marker string ``OLYMPUS-CANARY-<slug>`` to embed in a file.
    """
    domain = _validate_canary_domain(base_domain)
    slug = slug_source()
    if not _SLUG_RE.fullmatch(slug):
        raise HoneytokenError("slug_source produced a non-hex or too-short slug")
    if kind == "web_beacon":
        trap = f"https://{domain}/b/{slug}.png"
    elif kind == "dns_canary":
        trap = f"{slug}.{domain}"
    elif kind == "document":
        trap = f"{_MARKER_PREFIX}{slug}"
    else:  # pragma: no cover - exhaustiveness guard for a closed Literal
        raise HoneytokenError(f"unknown honeytoken type: {kind!r}")
    return Honeytoken(
        token_type=kind,
        label=label,
        trap=trap,
        slug=slug,
        engagement_id=engagement_id,
        notes=notes,
        created_at=now(),
    )


@dataclass(frozen=True)
class HoneytokenTrigger:
    """Evidence that a planted token's artifact appeared in collected text."""

    token_id: str
    token_type: HoneytokenType
    label: str
    trap: str
    observations: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable view of the trigger."""
        return {
            "token_id": self.token_id,
            "token_type": self.token_type,
            "label": self.label,
            "trap": self.trap,
            "hits": len(self.observations),
            "observations": list(self.observations),
        }

    def to_finding(self, *, max_evidence: int = 20) -> Finding:
        """Promote the trigger to a HIGH-severity, evidence-bearing Finding."""
        return Finding(
            asset_id=self.token_id,
            source=Source.APOLLO,
            title=f"Honeytoken triggered: {self.label}",
            description=(
                f"The {self.token_type} honeytoken planted at {self.label!r} was accessed. "
                "A honeytoken has no legitimate use, so any hit warrants investigation. "
                "This is evidence of access, not attribution."
            ),
            severity=Severity.HIGH,
            evidence=list(self.observations[:max_evidence]),
            tags=["honeytoken", self.token_type],
        )


def _normalize_for_match(value: str, kind: HoneytokenType) -> str:
    # Hostnames and document markers are case-insensitive; beacon URL paths keep
    # their case except for the host, so a lowercase compare is the safe superset
    # for all three (hex slugs are already lowercase).
    return value.lower() if kind != "web_beacon" else value


def scan_observations(
    registry: HoneytokenRegistry,
    text: str,
    *,
    max_observations_per_token: int = 100,
) -> list[HoneytokenTrigger]:
    """Correlate collected ``text`` (log lines, DNS queries, …) against the registry.

    A token triggers when its ``trap`` appears in a line. Matching is an exact
    substring test (case-insensitive for hostnames and markers). The returned
    triggers are ordered by registry order, each carrying the matching lines as
    evidence (capped per token). Lines are never echoed back unparsed elsewhere.
    """
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    triggers: list[HoneytokenTrigger] = []
    for token in registry.tokens:
        needle = _normalize_for_match(token.trap, token.token_type)
        hits: list[str] = []
        for line in lines:
            haystack = _normalize_for_match(line, token.token_type)
            if needle in haystack:
                hits.append(line)
                if len(hits) >= max_observations_per_token:
                    break
        if hits:
            triggers.append(
                HoneytokenTrigger(
                    token_id=token.token_id,
                    token_type=token.token_type,
                    label=token.label,
                    trap=token.trap,
                    observations=tuple(hits),
                )
            )
    return triggers


def load_registry(path: Path) -> HoneytokenRegistry:
    """Load and validate a honeytoken registry written by :func:`save_registry`."""
    try:
        raw = read_regular_text(path, max_bytes=_MAX_REGISTRY_BYTES, label="honeytoken registry")
    except OSError as exc:
        raise HoneytokenError(f"registry could not be read: {path} ({exc})") from exc
    try:
        return HoneytokenRegistry.model_validate_json(raw)
    except ValueError as exc:
        raise HoneytokenError(f"registry {path} failed validation: {exc}") from exc


def save_registry(registry: HoneytokenRegistry, path: Path) -> None:
    """Write the registry as owner-only (0600) pretty JSON, atomically."""
    atomic_write_text(path, registry.model_dump_json(indent=2), mode=0o600)


def triggers_to_dict(triggers: Iterable[HoneytokenTrigger]) -> dict[str, object]:
    """Return a JSON-serializable report of ``triggers`` with the disclaimer."""
    collected = list(triggers)
    return {
        "triggered": len(collected),
        "triggers": [trigger.to_dict() for trigger in collected],
        "limitations": list(LIMITATIONS),
    }
