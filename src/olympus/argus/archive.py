"""Passive historical-URL discovery for Argus (OSINT-2).

The Internet Archive's Wayback Machine exposes, through its CDX API, the URLs it has
captured for a domain over time. Reading that index is **passive** — it never touches
the target, only the archive — yet it reveals endpoints, parameters and old paths that
no longer appear on the live site, widening the authorised attack surface a tester
should know about.

The core is an offline, deterministic parser (:func:`parse_cdx_response`) that turns a
CDX JSON response into a validated, deduplicated, sorted :class:`ArchiveReport` of the
URLs that fall under the given in-scope domain. A live fetch is available through the
injectable :class:`CdxClient` port (:class:`WaybackCdxClient`), so the command can query
on its own while tests stay fully offline with recorded responses.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

from olympus.core.enums import AssetType, Severity, Source
from olympus.core.fileio import atomic_write_text
from olympus.core.http import HttpClient, HttpRequestError
from olympus.core.models import Asset, Finding

_MAX_URLS = 50_000
_MAX_URL_LEN = 2_048


class ArchiveError(RuntimeError):
    """Raised when a CDX response cannot be retrieved or decoded."""


def _in_domain(host: str, domain: str) -> bool:
    host = host.lower().rstrip(".")
    domain = domain.lower().rstrip(".")
    return host == domain or host.endswith(f".{domain}")


def _normalize_url(raw: str, domain: str) -> str | None:
    """Return a normalised in-domain URL, or None if it is out of domain/invalid."""
    candidate = raw.strip()
    if not candidate or len(candidate) > _MAX_URL_LEN or any(c in candidate for c in " \t\r\n"):
        return None
    if "://" not in candidate:
        candidate = f"http://{candidate}"
    split = urlsplit(candidate)
    if split.scheme not in {"http", "https"} or not split.hostname:
        return None
    if not _in_domain(split.hostname, domain):
        return None
    host = split.hostname.lower()
    port = f":{split.port}" if split.port else ""
    path = split.path or "/"
    query = f"?{split.query}" if split.query else ""
    return f"{split.scheme}://{host}{port}{path}{query}"


@dataclass(frozen=True)
class ArchiveReport:
    """Validated, deduplicated historical URLs for one in-scope domain."""

    domain: str
    urls: tuple[str, ...]
    source: str

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable view of the report."""
        return {
            "domain": self.domain,
            "source": self.source,
            "url_count": len(self.urls),
            "urls": list(self.urls),
        }


def parse_cdx_response(domain: str, payload: str) -> ArchiveReport:
    """Parse a Wayback CDX JSON response offline into an in-domain URL report."""
    normalized_domain = domain.lower().rstrip(".")
    if not normalized_domain:
        raise ArchiveError("a domain is required")
    try:
        rows = json.loads(payload)
    except json.JSONDecodeError as exc:
        raise ArchiveError("invalid JSON returned by the CDX source") from exc
    if not isinstance(rows, list):
        raise ArchiveError("CDX response must be a JSON array")
    header = rows[0] if rows and isinstance(rows[0], list) else []
    has_header = isinstance(header, list) and "original" in header
    # Honour whatever column the header labels "original"; otherwise assume the full
    # default CDX layout (urlkey,timestamp,original,...) when rows are wide, or the
    # single ``fl=original`` column when they are not.
    if has_header:
        original_index = header.index("original")
    else:
        widest = max((len(r) for r in rows if isinstance(r, list)), default=1)
        original_index = 2 if widest >= 3 else 0
    seen: set[str] = set()
    for position, row in enumerate(rows):
        if position == 0 and has_header:
            continue  # the CDX header row
        if not isinstance(row, list) or len(row) <= original_index:
            continue
        value = row[original_index]
        if not isinstance(value, str):
            continue
        normalized = _normalize_url(value, normalized_domain)
        if normalized is not None:
            seen.add(normalized)
            if len(seen) >= _MAX_URLS:
                break
    return ArchiveReport(domain=normalized_domain, urls=tuple(sorted(seen)), source="wayback-cdx")


class CdxClient(Protocol):
    """Provider of archived URLs for a domain (an injectable port)."""

    def discover(self, domain: str) -> ArchiveReport:
        """Return the archived-URL report for ``domain``."""
        ...


@dataclass(frozen=True)
class WaybackCdxClient:
    """Live, keyless client for the Internet Archive CDX API (passive)."""

    client: HttpClient
    endpoint: str = "https://web.archive.org/cdx/search/cdx"

    def discover(self, domain: str) -> ArchiveReport:
        """Fetch and parse the CDX index for ``domain`` over the injected client."""
        normalized = domain.lower().rstrip(".")
        url = f"{self.endpoint}?url={normalized}/*&output=json&collapse=urlkey&fl=original"
        try:
            response = self.client.get(url)
        except HttpRequestError as exc:
            raise ArchiveError(f"CDX request failed: {exc}") from exc
        if response.status_code != 200:
            raise ArchiveError(f"CDX source returned HTTP {response.status_code}")
        # With fl=original the response is single-column; parse_cdx_response detects it.
        return parse_cdx_response(normalized, response.body)


def build_archive_asset(report: ArchiveReport) -> Asset:
    """Map an archive report onto a ``core.Asset`` for the domain."""
    return Asset(
        asset_type=AssetType.DOMAIN,
        hostname=report.domain,
        source=Source.ARGUS,
        tags=["argus", "archive", "wayback"],
        metadata={"url_count": str(len(report.urls)), "source": report.source},
    )


def build_archive_findings(asset_id: str, report: ArchiveReport) -> list[Finding]:
    """Derive an informational surface finding from the archived URLs."""
    if not report.urls:
        return []
    return [
        Finding(
            asset_id=asset_id,
            source=Source.ARGUS,
            title="Historical URLs recovered from web archive",
            description=(
                f"The web archive holds {len(report.urls)} distinct URL(s) under "
                f"{report.domain}. Old endpoints and parameters may still be reachable or "
                "reveal application structure; review them as part of the authorised surface."
            ),
            severity=Severity.INFO,
            evidence=[f"domain={report.domain}", f"urls={len(report.urls)}"],
        )
    ]


@dataclass(frozen=True)
class ArchiveIntel:
    """Everything Argus learned about one domain's archived URLs, for export."""

    report: ArchiveReport
    asset: Asset
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable view of the whole bundle."""
        return {
            "report": self.report.to_dict(),
            "asset": json.loads(self.asset.model_dump_json()),
            "findings": [json.loads(f.model_dump_json()) for f in self.findings],
        }


def build_archive_intel(report: ArchiveReport) -> ArchiveIntel:
    """Assemble the report, asset and findings into one exportable bundle."""
    asset = build_archive_asset(report)
    return ArchiveIntel(
        report=report, asset=asset, findings=build_archive_findings(asset.asset_id, report)
    )


def export_archive_intel(intel: ArchiveIntel, path: Path) -> None:
    """Write an archive-intel bundle as owner-only JSON to ``path``."""
    atomic_write_text(path, json.dumps(intel.to_dict(), indent=2, sort_keys=True), mode=0o600)
