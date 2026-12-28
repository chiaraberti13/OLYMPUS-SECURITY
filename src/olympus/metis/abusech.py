"""abuse.ch ThreatFox and URLhaus feed import for Metis (INTEL-1).

abuse.ch runs two widely used, community CTI feeds whose exports are plain JSON, so
importing them needs no new dependency and no live-server call in CI:

* **ThreatFox** — a mixed IOC feed (``get_iocs`` export): domains, URLs, ``ip:port``
  endpoints and file hashes, each with a ``threat_type`` and ``confidence_level``.
* **URLhaus** — a malware-URL feed: every entry is a malicious URL.

Both parsers follow the same honesty boundary as the STIX and MISP importers
(:mod:`olympus.metis.stix`, :mod:`olympus.metis.misp`): map the faithful subset onto
exact Olympus :class:`~olympus.metis.models.IndicatorType` values, and **skip the rest
with an explicit reason** rather than guessing. IOCs are *observed* feed records; the
importer never promotes or reclassifies them. Each parser returns a :class:`ParsedFeed`
so the CLI can insert the IOCs and show precisely what was not imported.
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from typing import Any

from olympus.core.i18n import msg
from olympus.metis.models import IndicatorType

#: ThreatFox ``ioc_type`` -> Olympus IndicatorType for the faithful subset.
_THREATFOX_TYPE: dict[str, IndicatorType] = {
    "domain": IndicatorType.DOMAIN,
    "url": IndicatorType.URL,
    "md5_hash": IndicatorType.MD5,
    "sha1_hash": IndicatorType.SHA1,
    "sha256_hash": IndicatorType.SHA256,
}
_MAX_VALUE = 2_048


class AbuseChError(ValueError):
    """Raised when an abuse.ch feed export is malformed or unreadable."""


@dataclass(frozen=True)
class ParsedFeedItem:
    """An IOC recovered from an abuse.ch feed (type + value only)."""

    indicator_type: IndicatorType
    value: str


@dataclass(frozen=True)
class SkippedItem:
    """A feed entry that could not be faithfully imported, and why."""

    ioc_type: str
    value: str
    reason: str


@dataclass(frozen=True)
class ParsedFeed:
    """The faithful IOCs plus everything deliberately not imported."""

    indicators: tuple[ParsedFeedItem, ...]
    skipped: tuple[SkippedItem, ...]


def _load_records(text: str, key: str) -> list[Any]:
    """Parse an abuse.ch export and return its list of records under ``key``.

    Accepts either the API envelope ``{"query_status": "ok", "<key>": [...]}`` or a
    bare JSON array of records.
    """
    try:
        document: Any = json.loads(text)
    except json.JSONDecodeError as exc:
        raise AbuseChError(f"invalid abuse.ch JSON: {exc.msg}") from exc
    if isinstance(document, list):
        return document
    if not isinstance(document, dict):
        raise AbuseChError("abuse.ch export must be a JSON object or array")
    status = document.get("query_status")
    if status is not None and status != "ok":
        raise AbuseChError(f"abuse.ch query_status is {status!r}, not 'ok'")
    records = document.get(key)
    if not isinstance(records, list):
        raise AbuseChError(f"abuse.ch export has no '{key}' array")
    return records


def _strip_port(endpoint: str) -> str:
    """Return the IP from an ``ip`` or ``ip:port`` ThreatFox value, or '' if invalid."""
    candidate = endpoint.strip()
    for probe in (candidate, candidate.rsplit(":", 1)[0]):
        try:
            return str(ipaddress.ip_address(probe))
        except ValueError:
            continue
    return ""


def parse_threatfox(text: str) -> ParsedFeed:
    """Parse a ThreatFox ``get_iocs`` export into faithful IOCs plus skipped entries."""
    records = _load_records(text, "data")
    indicators: list[ParsedFeedItem] = []
    skipped: list[SkippedItem] = []
    seen: set[tuple[IndicatorType, str]] = set()
    for record in records:
        if not isinstance(record, dict):
            continue
        ioc_type = str(record.get("ioc_type", "")).strip()
        raw = record.get("ioc")
        if not isinstance(raw, str) or not raw.strip():
            skipped.append(
                SkippedItem(ioc_type or "<none>", repr(raw)[:64], msg("empty IOC value"))
            )
            continue
        value = raw.strip()[:_MAX_VALUE]
        if ioc_type in {"ip:port", "ip"}:
            ip = _strip_port(value)
            if not ip:
                skipped.append(SkippedItem(ioc_type, value, msg("unparseable IP endpoint")))
                continue
            resolved: IndicatorType | None = IndicatorType.IPV6 if ":" in ip else IndicatorType.IPV4
            value = ip
        else:
            resolved = _THREATFOX_TYPE.get(ioc_type)
        if resolved is None:
            skipped.append(
                SkippedItem(ioc_type or "<none>", value, msg("unmapped ThreatFox ioc_type"))
            )
            continue
        key = (resolved, value)
        if key not in seen:
            seen.add(key)
            indicators.append(ParsedFeedItem(resolved, value))
    return ParsedFeed(indicators=tuple(indicators), skipped=tuple(skipped))


def parse_urlhaus(text: str) -> ParsedFeed:
    """Parse a URLhaus export (every entry a malicious URL) into faithful IOCs."""
    records = _load_records(text, "urls")
    indicators: list[ParsedFeedItem] = []
    skipped: list[SkippedItem] = []
    seen: set[str] = set()
    for record in records:
        if not isinstance(record, dict):
            continue
        raw = record.get("url")
        if not isinstance(raw, str) or not raw.strip():
            skipped.append(SkippedItem("url", repr(raw)[:64], msg("empty URL value")))
            continue
        value = raw.strip()[:_MAX_VALUE]
        if not (value.startswith("http://") or value.startswith("https://")):
            skipped.append(SkippedItem("url", value, msg("URL without http(s) scheme")))
            continue
        if value not in seen:
            seen.add(value)
            indicators.append(ParsedFeedItem(IndicatorType.URL, value))
    return ParsedFeed(indicators=tuple(indicators), skipped=tuple(skipped))
