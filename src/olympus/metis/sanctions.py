"""Sanctions / watchlist screening for Metis engagement due-diligence (INTEL-2).

Before an authorized engagement, a team often has to check that the client — and
the assets in scope — are not on a sanctions or watchlist. This module screens a
subject (an organization name or a domain) against an **open** sanctions dataset
in the OpenSanctions entity shape, which the US OFAC SDN list and many others are
published in.

Honesty boundary, mirrored on the rest of Metis (:mod:`olympus.metis.abusech`,
:mod:`olympus.metis.stix`):

* **Observed, not adjudicated.** A :class:`ScreeningMatch` records that the subject
  matched a *listed entry*, with the entry's datasets and topics. It is never a
  determination that the subject *is* sanctioned: common names produce namesakes,
  so every match carries the explicit limitation that it needs manual verification.
* **Deterministic matching.** Matching is exact on a normalized form of the name
  and of each alias — no fuzzy or substring matching that could manufacture a hit.
  The cost is that transliteration variants are missed; that limit is stated in
  the report rather than hidden behind a similarity score.
* **Offline core, injectable live port.** :func:`parse_opensanctions` and
  :func:`screen_subject` are the deterministic core, tested on a synthetic dataset;
  :class:`OpenSanctionsMatchSource` wraps them over an injected
  :class:`~olympus.core.http.HttpClient` for a live match-API lookup.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from olympus.core.fileio import atomic_write_text
from olympus.core.http import HttpClient, HttpRequestError

_MAX_STR = 512
_MAX_SUBJECT = 256
_MAX_ENTRIES = 1_000_000
_NORMALIZE = re.compile(r"[^a-z0-9]+")

#: The limitations every screening report states, so a hit is never over-read.
LIMITATIONS: tuple[str, ...] = (
    "A match is a potential namesake and requires manual verification; it is not a "
    "determination that the subject is sanctioned.",
    "Matching is exact on a normalized name/alias, so transliteration and spelling "
    "variants are not detected.",
    "Coverage is limited to the supplied dataset and its freshness.",
)


class ScreeningError(ValueError):
    """Raised when a sanctions dataset or subject is malformed or unreadable."""


def _clip(value: object, limit: int = _MAX_STR) -> str:
    return str(value).replace("\x00", "").strip()[:limit]


def _normalize(value: str) -> str:
    """Return a case-, space- and punctuation-insensitive matching key."""
    return _NORMALIZE.sub(" ", value.casefold()).strip()


@dataclass(frozen=True)
class SanctionsEntry:
    """One listed entity from a sanctions dataset (names + provenance only)."""

    entity_id: str
    name: str
    aliases: tuple[str, ...]
    schema: str
    datasets: tuple[str, ...]
    topics: tuple[str, ...]

    def normalized_names(self) -> dict[str, str]:
        """Map each normalized name/alias to the match type it represents."""
        keys: dict[str, str] = {}
        primary = _normalize(self.name)
        if primary:
            keys[primary] = "name"
        for alias in self.aliases:
            normalized = _normalize(alias)
            if normalized and normalized not in keys:
                keys[normalized] = "alias"
        return keys


@dataclass(frozen=True)
class ScreeningMatch:
    """An observed listing the subject matched, with its provenance."""

    entity_id: str
    name: str
    matched_value: str
    match_type: str
    schema: str
    datasets: tuple[str, ...]
    topics: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable view of the match."""
        return {
            "entity_id": self.entity_id,
            "name": self.name,
            "matched_value": self.matched_value,
            "match_type": self.match_type,
            "schema": self.schema,
            "datasets": list(self.datasets),
            "topics": list(self.topics),
            "observed": True,
        }


@dataclass(frozen=True)
class ScreeningReport:
    """The result of screening one subject against a dataset."""

    subject: str
    normalized_subject: str
    matches: tuple[ScreeningMatch, ...]
    dataset_count: int
    source: str
    limitations: tuple[str, ...] = LIMITATIONS

    @property
    def is_clear(self) -> bool:
        """True when the subject matched no listed entry."""
        return not self.matches

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable view of the whole report."""
        return {
            "subject": self.subject,
            "normalized_subject": self.normalized_subject,
            "source": self.source,
            "dataset_count": self.dataset_count,
            "match_count": len(self.matches),
            "cleared": self.is_clear,
            "matches": [match.to_dict() for match in self.matches],
            "limitations": list(self.limitations),
        }


def _as_tuple(value: Any) -> tuple[str, ...]:
    """Coerce an OpenSanctions property (list or scalar) to a tuple of clipped strings."""
    if value is None:
        return ()
    items = value if isinstance(value, list) else [value]
    out: list[str] = []
    for item in items:
        text = _clip(item)
        if text and text not in out:
            out.append(text)
    return tuple(out)


def _entry_from_object(record: dict[str, Any]) -> SanctionsEntry | None:
    """Build a :class:`SanctionsEntry` from one OpenSanctions-shaped entity object."""
    properties = record.get("properties")
    properties = properties if isinstance(properties, dict) else {}
    names = _as_tuple(properties.get("name")) or _as_tuple(record.get("caption"))
    if not names:
        return None
    aliases = tuple(
        alias
        for alias in (*_as_tuple(properties.get("alias")), *_as_tuple(properties.get("weakAlias")))
        if alias != names[0]
    )
    return SanctionsEntry(
        entity_id=_clip(record.get("id") or names[0], 128),
        name=names[0],
        aliases=(*names[1:], *aliases),
        schema=_clip(record.get("schema") or "Thing", 64),
        datasets=_as_tuple(record.get("datasets")),
        topics=_as_tuple(properties.get("topics")),
    )


def parse_opensanctions(text: str) -> tuple[SanctionsEntry, ...]:
    """Parse an OpenSanctions dataset into entries.

    Accepts a JSON array of entities, a ``{"results": [...]}`` / ``{"entities": [...]}``
    envelope (the match API), or newline-delimited JSON (the bulk entity export).
    """
    stripped = text.strip()
    if not stripped:
        raise ScreeningError("empty sanctions dataset")
    records: list[Any]
    try:
        document: Any = json.loads(stripped)
    except json.JSONDecodeError:
        records = []
        for number, line in enumerate(stripped.splitlines(), 1):
            if not line.strip():
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ScreeningError(f"invalid NDJSON on line {number}: {exc.msg}") from exc
    else:
        if isinstance(document, list):
            records = document
        elif isinstance(document, dict):
            found = document.get("results")
            if not isinstance(found, list):
                found = document.get("entities")
            if not isinstance(found, list):
                raise ScreeningError("sanctions export has no 'results'/'entities' array")
            records = found
        else:
            raise ScreeningError("sanctions export must be a JSON array, object or NDJSON")
    if len(records) > _MAX_ENTRIES:
        raise ScreeningError(f"sanctions dataset exceeds {_MAX_ENTRIES} entries")
    entries: list[SanctionsEntry] = []
    seen: set[str] = set()
    for record in records:
        if not isinstance(record, dict):
            continue
        entry = _entry_from_object(record)
        if entry is None or entry.entity_id in seen:
            continue
        seen.add(entry.entity_id)
        entries.append(entry)
    return tuple(entries)


def screen_subject(
    subject: str, entries: tuple[SanctionsEntry, ...], *, source: str = "opensanctions"
) -> ScreeningReport:
    """Screen ``subject`` against ``entries`` by exact normalized name/alias match."""
    cleaned = _clip(subject, _MAX_SUBJECT)
    if not cleaned:
        raise ScreeningError("subject must be a non-empty name or domain")
    normalized = _normalize(cleaned)
    if not normalized:
        raise ScreeningError("subject has no alphanumeric content to screen")
    matches: list[ScreeningMatch] = []
    for entry in entries:
        match_type = entry.normalized_names().get(normalized)
        if match_type is None:
            continue
        matches.append(
            ScreeningMatch(
                entity_id=entry.entity_id,
                name=entry.name,
                matched_value=cleaned,
                match_type=match_type,
                schema=entry.schema,
                datasets=entry.datasets,
                topics=entry.topics,
            )
        )
    matches.sort(key=lambda m: (m.entity_id, m.match_type))
    return ScreeningReport(
        subject=cleaned,
        normalized_subject=normalized,
        matches=tuple(matches),
        dataset_count=len(entries),
        source=source,
    )


class SanctionsSource(Protocol):
    """Provider of sanctions entries for a subject (an injectable port)."""

    @property
    def name(self) -> str:
        """Stable source name used in the report's provenance."""
        ...

    def fetch(self, subject: str) -> tuple[SanctionsEntry, ...]:
        """Return candidate entries for ``subject`` (already parsed)."""
        ...


@dataclass(frozen=True)
class OpenSanctionsSearchSource:
    """Live OpenSanctions search-API source over an injected client (key-gated).

    Uses the read-only ``GET /search/<dataset>?q=`` endpoint so it fits the shared
    :class:`~olympus.core.http.HttpClient` port. The API returns scored candidates;
    the deterministic exact match is still applied by :func:`screen_subject`, so a
    low-quality fuzzy candidate never becomes a reported hit on its own.
    """

    client: HttpClient
    endpoint: str = "https://api.opensanctions.org/search/sanctions"
    name: str = "opensanctions"

    def fetch(self, subject: str) -> tuple[SanctionsEntry, ...]:
        """Query the search API for ``subject`` and parse its candidate results."""
        cleaned = _clip(subject, _MAX_SUBJECT)
        if not cleaned:
            raise ScreeningError("subject must be a non-empty name or domain")
        query = urllib.parse.urlencode({"q": cleaned})
        try:
            response = self.client.get(f"{self.endpoint}?{query}")
        except HttpRequestError as exc:
            raise ScreeningError(f"OpenSanctions request failed: {exc}") from exc
        if response.status_code == 404:
            return ()
        if response.status_code != 200:
            raise ScreeningError(f"OpenSanctions returned HTTP {response.status_code}")
        return parse_opensanctions(response.body)


def export_screening_report(report: ScreeningReport, path: Path) -> None:
    """Write a screening report as owner-only JSON to ``path``."""
    atomic_write_text(path, json.dumps(report.to_dict(), indent=2, sort_keys=True), mode=0o600)
