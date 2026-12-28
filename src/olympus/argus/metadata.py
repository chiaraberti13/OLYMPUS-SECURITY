"""Passive metadata extraction for Argus (OSINT-1).

Organisations leak information through the metadata embedded in the files they
publish: an image carries the camera make/model and sometimes GPS coordinates,
an Office document names the author and the internal user who last saved it, a
PDF names the authoring software. This module reads that metadata **passively
and entirely offline** — it never touches the network and never executes the
file — from the four formats that carry it most often:

* **PNG** — textual chunks (``tEXt``/``zTXt``/``iTXt``).
* **JPEG** — the Exif IFD0 tags (Make, Model, Software, DateTime, Artist,
  Copyright) and GPS coordinates from the GPS sub-IFD.
* **PDF** — the document ``/Info`` dictionary (Author, Creator, Producer,
  Title, CreationDate).
* **OOXML** (``.docx``/``.xlsx``/``.pptx``) — ``docProps/core.xml`` and
  ``docProps/app.xml`` (creator, last-modified-by, application, company).

Every parser is bounded in size and depth and uses only the standard library.
Sensitive values (GPS coordinates, author/usernames, e-mail addresses) are kept
in the owner-only structured export but **redacted** in any log line, so running
the tool does not itself spread what it measures. The output is normalised into
a :class:`MetadataReport` and mapped onto the shared ``core`` ``Asset``/``Finding``
contract, so a measured exposure flows into the rest of Olympus unchanged.
"""

from __future__ import annotations

import json
import re
import struct
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from xml.etree import ElementTree as ET

from olympus.core.enums import AssetType, Severity, Source
from olympus.core.fileio import atomic_write_text
from olympus.core.models import Asset, Finding

#: Hard caps keep a hostile or malformed file from exhausting memory/CPU.
MAX_FILE_BYTES = 32 * 1024 * 1024
_MAX_PDF_SCAN = 2 * 1024 * 1024
_MAX_XML_BYTES = 4 * 1024 * 1024
_MAX_TEXT_CHUNKS = 256
_MAX_VALUE_LEN = 4096

_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")

#: Exif IFD0 tag ids we surface (a deliberately small, privacy-relevant subset).
_EXIF_TAGS = {
    0x010F: "make",
    0x0110: "model",
    0x0131: "software",
    0x0132: "datetime",
    0x013B: "artist",
    0x8298: "copyright",
}
_GPS_IFD_TAG = 0x8825
#: Keys whose values are treated as sensitive and redacted in logs.
_SENSITIVE_KEYS = frozenset({"artist", "author", "last_modified_by", "gps", "creator"})


class MetadataError(ValueError):
    """Raised when a file cannot be read or is not a supported format."""


def _clip(value: str) -> str:
    text = value.replace("\x00", "").strip()
    return text[:_MAX_VALUE_LEN]


# --- PNG --------------------------------------------------------------------- #

#: Canonical names for the standard PNG textual keywords, so a finding looks the
#: same whatever the source format wrote it (e.g. PNG "Software" == JPEG software).
_PNG_KEY = {
    "author": "author",
    "artist": "artist",
    "software": "software",
    "source": "software",
    "copyright": "copyright",
    "creation time": "created",
}


def _png_key(keyword: str) -> str:
    return _PNG_KEY.get(keyword.lower(), keyword.lower())


def _parse_png(data: bytes) -> dict[str, str]:
    tags: dict[str, str] = {}
    offset = 8  # skip the 8-byte signature
    chunks = 0
    while offset + 8 <= len(data) and chunks < _MAX_TEXT_CHUNKS:
        (length,) = struct.unpack(">I", data[offset : offset + 4])
        kind = data[offset + 4 : offset + 8]
        body = data[offset + 8 : offset + 8 + length]
        offset += 12 + length  # length + type + data + CRC
        if kind == b"tEXt":
            key, _, value = body.partition(b"\x00")
            tags[_png_key(_clip(key.decode("latin-1")))] = _clip(value.decode("latin-1"))
            chunks += 1
        elif kind == b"zTXt":
            key, _, rest = body.partition(b"\x00")
            try:
                value = zlib.decompress(rest[1:])  # 1 byte compression method
            except zlib.error:
                continue
            tags[_png_key(_clip(key.decode("latin-1")))] = _clip(value.decode("latin-1"))
            chunks += 1
        elif kind == b"iTXt":
            key, _, rest = body.partition(b"\x00")
            # compression flag, method, language, translated keyword, then text
            parts = rest.split(b"\x00", 3)
            if len(parts) == 4:
                canonical = _png_key(_clip(key.decode("latin-1")))
                tags[canonical] = _clip(parts[3].decode("utf-8", "replace"))
                chunks += 1
        elif kind == b"IEND":
            break
    return tags


# --- JPEG / Exif ------------------------------------------------------------- #


def _read_ifd(data: bytes, tiff: int, ifd: int, order: str) -> tuple[dict[int, bytes], int]:
    """Return one IFD's raw (tag -> value-bytes) map and its GPS sub-IFD offset."""
    entries: dict[int, bytes] = {}
    gps_offset = 0
    if tiff + ifd + 2 > len(data):
        return entries, gps_offset
    (count,) = struct.unpack(order + "H", data[tiff + ifd : tiff + ifd + 2])
    pos = tiff + ifd + 2
    for _ in range(min(count, 256)):
        if pos + 12 > len(data):
            break
        tag, typ, num = struct.unpack(order + "HHI", data[pos : pos + 8])
        value_field = data[pos + 8 : pos + 12]
        pos += 12
        if tag == _GPS_IFD_TAG and typ == 4:
            (gps_offset,) = struct.unpack(order + "I", value_field)
        elif tag in _EXIF_TAGS and typ == 2:  # ASCII string
            size = num
            if size <= 4:
                raw = value_field[:size]
            else:
                (string_at,) = struct.unpack(order + "I", value_field)
                raw = data[tiff + string_at : tiff + string_at + size]
            entries[tag] = raw
    return entries, gps_offset


def _read_gps(data: bytes, tiff: int, ifd: int, order: str) -> str | None:
    """Return 'lat,lon' decimal degrees from a GPS sub-IFD, if both are present."""
    if tiff + ifd + 2 > len(data):
        return None
    (count,) = struct.unpack(order + "H", data[tiff + ifd : tiff + ifd + 2])
    pos = tiff + ifd + 2
    coords: dict[int, float] = {}
    refs: dict[int, str] = {}
    for _ in range(min(count, 64)):
        if pos + 12 > len(data):
            break
        tag, typ, num = struct.unpack(order + "HHI", data[pos : pos + 8])
        value_field = data[pos + 8 : pos + 12]
        pos += 12
        if tag in (1, 3) and typ == 2:  # N/S, E/W reference
            refs[tag + 1] = value_field[:1].decode("latin-1")
        elif tag in (2, 4) and typ == 5 and num == 3:  # lat/lon as 3 rationals
            (at,) = struct.unpack(order + "I", value_field)
            vals = []
            for i in range(3):
                chunk = data[tiff + at + i * 8 : tiff + at + i * 8 + 8]
                if len(chunk) != 8:
                    break
                numer, denom = struct.unpack(order + "II", chunk)
                vals.append(numer / denom if denom else 0.0)
            if len(vals) == 3:
                coords[tag] = vals[0] + vals[1] / 60 + vals[2] / 3600
    if 2 in coords and 4 in coords:
        lat = coords[2] * (-1 if refs.get(2) == "S" else 1)
        lon = coords[4] * (-1 if refs.get(4) == "W" else 1)
        return f"{lat:.6f},{lon:.6f}"
    return None


def _parse_jpeg(data: bytes) -> dict[str, str]:
    tags: dict[str, str] = {}
    offset = 2  # skip SOI
    while offset + 4 <= len(data):
        if data[offset] != 0xFF:
            break
        marker = data[offset + 1]
        (seg_len,) = struct.unpack(">H", data[offset + 2 : offset + 4])
        segment = data[offset + 4 : offset + 2 + seg_len]
        if marker == 0xE1 and segment.startswith(b"Exif\x00\x00"):
            tiff = offset + 4 + 6
            header = data[tiff : tiff + 8]
            if len(header) == 8:
                order = "<" if header[:2] == b"II" else ">"
                (ifd0,) = struct.unpack(order + "I", header[4:8])
                entries, gps_off = _read_ifd(data, tiff, ifd0, order)
                for tag, raw in entries.items():
                    tags[_EXIF_TAGS[tag]] = _clip(raw.decode("latin-1"))
                if gps_off:
                    gps = _read_gps(data, tiff, gps_off, order)
                    if gps:
                        tags["gps"] = gps
            break
        if marker in (0xD9, 0xDA):  # EOI or start of scan: no more metadata
            break
        offset += 2 + seg_len
    return tags


# --- PDF --------------------------------------------------------------------- #

_PDF_INFO = {
    "Author": "author",
    "Creator": "creator",
    "Producer": "producer",
    "Title": "title",
    "CreationDate": "created",
    "ModDate": "modified",
}


def _parse_pdf(data: bytes) -> dict[str, str]:
    window = data[:_MAX_PDF_SCAN]
    tags: dict[str, str] = {}
    for key, out in _PDF_INFO.items():
        match = re.search(rb"/" + key.encode() + rb"\s*\(((?:\\.|[^\\)])*)\)", window)
        if match:
            raw = match.group(1).replace(b"\\)", b")").replace(b"\\(", b"(")
            tags[out] = _clip(raw.decode("latin-1"))
    return tags


# --- OOXML (docx/xlsx/pptx) -------------------------------------------------- #

_OOXML_CORE = {
    "creator": "author",
    "lastModifiedBy": "last_modified_by",
    "created": "created",
    "modified": "modified",
    "title": "title",
}
_OOXML_APP = {"Application": "application", "Company": "company"}


def _xml_tags(blob: bytes, wanted: dict[str, str]) -> dict[str, str]:
    if len(blob) > _MAX_XML_BYTES:
        raise MetadataError("OOXML metadata part is too large")
    tags: dict[str, str] = {}
    try:
        root = ET.fromstring(blob)  # noqa: S314 - bounded, local, authorized file
    except ET.ParseError:
        return tags
    for element in root.iter():
        local = element.tag.rsplit("}", 1)[-1]
        if local in wanted and element.text:
            tags[wanted[local]] = _clip(element.text)
    return tags


def _parse_ooxml(data: bytes) -> dict[str, str]:
    from io import BytesIO

    tags: dict[str, str] = {}
    try:
        with zipfile.ZipFile(BytesIO(data)) as archive:
            names = set(archive.namelist())
            if "docProps/core.xml" in names:
                tags.update(_xml_tags(archive.read("docProps/core.xml"), _OOXML_CORE))
            if "docProps/app.xml" in names:
                tags.update(_xml_tags(archive.read("docProps/app.xml"), _OOXML_APP))
    except zipfile.BadZipFile as exc:
        raise MetadataError(f"not a valid OOXML (zip) document: {exc}") from exc
    return tags


# --- Format dispatch --------------------------------------------------------- #


def _detect(data: bytes) -> str:
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "png"
    if data[:2] == b"\xff\xd8":
        return "jpeg"
    if data[:5] == b"%PDF-":
        return "pdf"
    if data[:2] == b"PK" and b"[Content_Types].xml" in data[:4096]:
        return "ooxml"
    if data[:2] == b"PK":
        return "ooxml"
    raise MetadataError("unsupported file format (expected PNG, JPEG, PDF or OOXML)")


_PARSERS = {
    "png": _parse_png,
    "jpeg": _parse_jpeg,
    "pdf": _parse_pdf,
    "ooxml": _parse_ooxml,
}
_MEDIA_TYPE = {
    "png": "image/png",
    "jpeg": "image/jpeg",
    "pdf": "application/pdf",
    "ooxml": "application/vnd.openxmlformats",
}


@dataclass(frozen=True)
class MetadataReport:
    """Normalised, offline metadata extracted from one published file."""

    source: str
    media_type: str
    tags: dict[str, str]

    @property
    def sensitive(self) -> dict[str, str]:
        """The subset of tags that reveal a person, device location or e-mail."""
        found: dict[str, str] = {}
        for key, value in self.tags.items():
            if key in _SENSITIVE_KEYS or _EMAIL.search(value):
                found[key] = value
        return found

    def redacted_tags(self) -> dict[str, str]:
        """Tags safe to log: sensitive values replaced with ``[redacted]``."""
        redacted = dict(self.tags)
        for key in self.sensitive:
            redacted[key] = "[redacted]"
        return redacted

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable view (full values; owner-only output)."""
        return {"source": self.source, "media_type": self.media_type, "tags": dict(self.tags)}


def extract_metadata(data: bytes, *, source: str) -> MetadataReport:
    """Extract metadata from in-memory ``data`` of a supported file, offline."""
    if len(data) > MAX_FILE_BYTES:
        raise MetadataError(f"file exceeds the {MAX_FILE_BYTES} byte limit")
    if not data:
        raise MetadataError("file is empty")
    kind = _detect(data)
    tags = _PARSERS[kind](data)
    return MetadataReport(source=source, media_type=_MEDIA_TYPE[kind], tags=tags)


def read_metadata_file(path: Path) -> MetadataReport:
    """Read a local file and extract its metadata, offline and bounded."""
    if path.is_symlink() or not path.is_file():
        raise MetadataError(f"metadata path must be a regular non-symlink file: {path}")
    data = path.read_bytes()
    return extract_metadata(data, source=path.name)


def build_metadata_asset(report: MetadataReport) -> Asset:
    """Map a report onto a ``core.Asset`` (metadata kept, values preserved)."""
    return Asset(
        asset_type=AssetType.OTHER,
        hostname=report.source,
        source=Source.ARGUS,
        tags=["argus", "metadata", report.media_type],
        metadata=dict(report.tags),
    )


def build_metadata_findings(asset_id: str, report: MetadataReport) -> list[Finding]:
    """Derive information-exposure findings from the extracted metadata."""
    findings: list[Finding] = []
    sensitive = report.sensitive
    if "gps" in sensitive:
        findings.append(
            Finding(
                asset_id=asset_id,
                source=Source.ARGUS,
                title="Published file embeds GPS coordinates",
                description=(
                    "The file carries GPS coordinates in its metadata, disclosing a physical "
                    "location associated with the organisation. Strip location metadata before "
                    "publishing."
                ),
                severity=Severity.MEDIUM,
                evidence=[f"source={report.source}", "metadata=gps"],
            )
        )
    people = {k: v for k, v in sensitive.items() if k in {"author", "last_modified_by", "artist"}}
    if people:
        findings.append(
            Finding(
                asset_id=asset_id,
                source=Source.ARGUS,
                title="Published file discloses author/user identity",
                description=(
                    "Document metadata names an author or the internal user who last saved the "
                    "file, exposing a username or real name. Scrub document properties before "
                    "publishing."
                ),
                severity=Severity.LOW,
                evidence=[f"source={report.source}", *sorted(f"metadata={k}" for k in people)],
            )
        )
    if "software" in report.tags or "producer" in report.tags or "application" in report.tags:
        findings.append(
            Finding(
                asset_id=asset_id,
                source=Source.ARGUS,
                title="Published file reveals authoring software",
                description=(
                    "The file names the software (and sometimes its version) that produced it, "
                    "which helps an attacker fingerprint the organisation's toolchain."
                ),
                severity=Severity.INFO,
                evidence=[f"source={report.source}"],
            )
        )
    return findings


@dataclass(frozen=True)
class MetadataIntel:
    """Everything Argus learned from one file's metadata, for export."""

    report: MetadataReport
    asset: Asset
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable view of the whole bundle."""
        return {
            "report": self.report.to_dict(),
            "asset": json.loads(self.asset.model_dump_json()),
            "findings": [json.loads(f.model_dump_json()) for f in self.findings],
        }


def analyze_metadata_file(path: Path) -> MetadataIntel:
    """Read a file and return the full metadata-intel bundle, entirely offline."""
    report = read_metadata_file(path)
    asset = build_metadata_asset(report)
    findings = build_metadata_findings(asset.asset_id, report)
    return MetadataIntel(report=report, asset=asset, findings=findings)


def export_metadata_intel(intel: MetadataIntel, path: Path) -> None:
    """Write a metadata-intel bundle as owner-only JSON to ``path``."""
    atomic_write_text(path, json.dumps(intel.to_dict(), indent=2, sort_keys=True), mode=0o600)
