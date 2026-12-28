"""Unit, contract, CLI and web-parity tests for Argus metadata extraction (OSINT-1).

Every fixture is a synthetic file built here from the format's own byte layout, so
the parser is tested against real PNG/JPEG/PDF/OOXML structures, never a mock.
"""

from __future__ import annotations

import io
import json
import re
import struct
import zipfile
import zlib
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from olympus.argus.metadata import (
    MetadataError,
    build_metadata_asset,
    build_metadata_findings,
    extract_metadata,
    read_metadata_file,
)
from olympus.cli import app
from olympus.core.models import Asset, Finding
from olympus.themis.api import ApiSettings
from olympus.themis.identity import SCOPES
from olympus.themis.web import create_web_app

pytestmark = pytest.mark.unit
runner = CliRunner()


# --- synthetic fixtures ------------------------------------------------------ #


def _png(*, software: str = "Photoshop 25", author: str | None = None) -> bytes:
    sig = b"\x89PNG\r\n\x1a\n"

    def chunk(kind: bytes, body: bytes) -> bytes:
        return (
            struct.pack(">I", len(body))
            + kind
            + body
            + struct.pack(">I", zlib.crc32(kind + body) & 0xFFFFFFFF)
        )

    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    out = sig + chunk(b"IHDR", ihdr) + chunk(b"tEXt", b"Software\x00" + software.encode())
    if author is not None:
        out += chunk(b"zTXt", b"Author\x00\x00" + zlib.compress(author.encode()))
    return out + chunk(b"IEND", b"")


def _jpeg_with_gps() -> bytes:
    def be(fmt: str, *a: int) -> bytes:
        return struct.pack(">" + fmt, *a)

    make, software, artist = b"ACME Cameras\x00", b"FirmWare 2.1\x00", b"jdoe\x00"
    ifd0 = 8
    strings_at = ifd0 + 2 + 4 * 12 + 4
    off_make = strings_at
    off_soft = off_make + len(make)
    off_art = off_soft + len(software)
    gps_ifd = off_art + len(artist)
    gps_strings = gps_ifd + 2 + 4 * 12 + 4
    lat_at, lon_at = gps_strings, gps_strings + 24

    def entry(tag: int, typ: int, num: int, val: bytes) -> bytes:
        return be("H", tag) + be("H", typ) + be("I", num) + val

    def rat(n: int, d: int) -> bytes:
        return be("I", n) + be("I", d)

    ifd0_entries = (
        entry(0x010F, 2, len(make), be("I", off_make))
        + entry(0x0131, 2, len(software), be("I", off_soft))
        + entry(0x013B, 2, len(artist), be("I", off_art))
        + entry(0x8825, 4, 1, be("I", gps_ifd))
    )
    ifd0_bytes = be("H", 4) + ifd0_entries + be("I", 0)
    gps_entries = (
        entry(1, 2, 2, b"N\x00\x00\x00")
        + entry(2, 5, 3, be("I", lat_at))
        + entry(3, 2, 2, b"E\x00\x00\x00")
        + entry(4, 5, 3, be("I", lon_at))
    )
    gps_bytes = be("H", 4) + gps_entries + be("I", 0)
    tiff = b"MM" + be("H", 42) + be("I", ifd0)
    body = tiff + ifd0_bytes + make + software + artist + gps_bytes
    body += rat(41, 1) + rat(53, 1) + rat(0, 1) + rat(12, 1) + rat(29, 1) + rat(0, 1)
    exif = b"Exif\x00\x00" + body
    app1 = b"\xff\xe1" + struct.pack(">H", len(exif) + 2) + exif
    return b"\xff\xd8" + app1 + b"\xff\xd9"


def _pdf() -> bytes:
    return (
        b"%PDF-1.7\n1 0 obj<< /Author (Jane Doe) /Producer (LibreOffice 7.6) "
        b"/Title (Q3 Plan) >>endobj\n"
    )


def _docx() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr(
            "docProps/core.xml",
            '<?xml version="1.0"?><cp:coreProperties xmlns:cp="x" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/">'
            "<dc:creator>ACME\\mrossi</dc:creator>"
            "<cp:lastModifiedBy>admin</cp:lastModifiedBy></cp:coreProperties>",
        )
        archive.writestr(
            "docProps/app.xml",
            '<Properties xmlns="y"><Application>Microsoft Word</Application>'
            "<Company>ACME SpA</Company></Properties>",
        )
    return buf.getvalue()


# --- parser unit tests ------------------------------------------------------- #


def test_png_text_chunks_are_canonicalised() -> None:
    report = extract_metadata(_png(author="webmaster"), source="logo.png")
    assert report.media_type == "image/png"
    assert report.tags["software"] == "Photoshop 25"
    assert report.tags["author"] == "webmaster"


def test_jpeg_exif_and_gps_are_decoded() -> None:
    report = extract_metadata(_jpeg_with_gps(), source="photo.jpg")
    assert report.tags["make"] == "ACME Cameras"
    assert report.tags["artist"] == "jdoe"
    lat, lon = (float(x) for x in report.tags["gps"].split(","))
    assert round(lat, 3) == 41.883 and round(lon, 3) == 12.483


def test_pdf_info_dictionary_is_read() -> None:
    report = extract_metadata(_pdf(), source="plan.pdf")
    assert report.tags["author"] == "Jane Doe"
    assert report.tags["producer"] == "LibreOffice 7.6"


def test_ooxml_core_and_app_properties_are_read() -> None:
    report = extract_metadata(_docx(), source="report.docx")
    assert report.tags["author"] == "ACME\\mrossi"
    assert report.tags["last_modified_by"] == "admin"
    assert report.tags["application"] == "Microsoft Word"


def test_sensitive_values_are_redacted_for_logs_but_kept_in_export() -> None:
    report = extract_metadata(_jpeg_with_gps(), source="photo.jpg")
    assert "gps" in report.sensitive and "artist" in report.sensitive
    redacted = report.redacted_tags()
    assert redacted["gps"] == "[redacted]" and redacted["artist"] == "[redacted]"
    # The full value survives in the structured export, which is written 0o600.
    assert report.to_dict()["tags"]["gps"] == report.tags["gps"]
    assert redacted["make"] == "ACME Cameras"  # non-sensitive values are untouched


def test_email_in_any_value_is_treated_as_sensitive() -> None:
    report = extract_metadata(_pdf().replace(b"Jane Doe", b"j.doe@acme.test"), source="p.pdf")
    assert "author" in report.sensitive


def test_unsupported_and_empty_inputs_are_refused() -> None:
    with pytest.raises(MetadataError):
        extract_metadata(b"GIF89a....", source="x.gif")
    with pytest.raises(MetadataError):
        extract_metadata(b"", source="empty")


def test_oversized_file_is_refused() -> None:
    with pytest.raises(MetadataError):
        extract_metadata(b"%PDF-" + b"\x00" * (32 * 1024 * 1024 + 1), source="big.pdf")


def test_read_metadata_file_rejects_symlink(tmp_path: Path) -> None:
    real = tmp_path / "real.png"
    real.write_bytes(_png())
    link = tmp_path / "link.png"
    link.symlink_to(real)
    with pytest.raises(MetadataError):
        read_metadata_file(link)


# --- findings ---------------------------------------------------------------- #


def test_findings_cover_gps_author_and_software() -> None:
    report = extract_metadata(_jpeg_with_gps(), source="photo.jpg")
    asset = build_metadata_asset(report)
    titles = {f.title for f in build_metadata_findings(asset.asset_id, report)}
    assert any("GPS" in t for t in titles)
    assert any("author/user" in t for t in titles)
    assert any("authoring software" in t for t in titles)


def test_no_metadata_yields_no_findings() -> None:
    bare = b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 0) + b"IEND" + struct.pack(">I", 0)
    report = extract_metadata(bare, source="bare.png")
    asset = build_metadata_asset(report)
    assert build_metadata_findings(asset.asset_id, report) == []


# --- contract ---------------------------------------------------------------- #


@pytest.mark.contract
def test_produced_asset_and_findings_conform_to_the_shared_contract() -> None:
    report = extract_metadata(_jpeg_with_gps(), source="photo.jpg")
    asset = build_metadata_asset(report)
    findings = build_metadata_findings(asset.asset_id, report)
    # Round-trip every produced object through its contract model.
    assert Asset.model_validate_json(asset.model_dump_json()) == asset
    for finding in findings:
        assert Finding.model_validate_json(finding.model_dump_json()) == finding
        assert finding.asset_id == asset.asset_id


# --- CLI --------------------------------------------------------------------- #


def _write(tmp_path: Path, name: str, data: bytes) -> Path:
    path = tmp_path / name
    path.write_bytes(data)
    return path


def test_cli_reports_findings_with_exit_code_one(tmp_path: Path) -> None:
    photo = _write(tmp_path, "photo.jpg", _jpeg_with_gps())
    result = runner.invoke(app, ["argus", "metadata", "--file", str(photo)])
    assert result.exit_code == 1, result.output
    payload = json.loads(result.stdout)
    assert payload["report"]["tags"]["gps"].startswith("41.")
    assert payload["findings"]


def test_cli_exit_zero_when_no_exposure(tmp_path: Path) -> None:
    bare = b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 0) + b"IEND" + struct.pack(">I", 0)
    path = _write(tmp_path, "bare.png", bare)
    result = runner.invoke(app, ["argus", "metadata", "--file", str(path)])
    assert result.exit_code == 0, result.output


def test_cli_export_is_owner_only(tmp_path: Path) -> None:
    photo = _write(tmp_path, "photo.jpg", _jpeg_with_gps())
    out = tmp_path / "intel.json"
    result = runner.invoke(app, ["argus", "metadata", "--file", str(photo), "--output", str(out)])
    assert result.exit_code == 1, result.output
    assert out.exists() and (out.stat().st_mode & 0o777) == 0o600
    assert json.loads(out.read_text())["report"]["tags"]["gps"].startswith("41.")


def test_cli_source_url_out_of_scope_is_blocked(tmp_path: Path) -> None:
    photo = _write(tmp_path, "photo.jpg", _jpeg_with_gps())
    scope = tmp_path / "scope.json"
    scope.write_text(json.dumps({"engagement": "ENG-2026-00001", "allowed_domains": ["acme.test"]}))
    result = runner.invoke(
        app,
        [
            "argus",
            "metadata",
            "--file",
            str(photo),
            "--source-url",
            "https://evil.test/p.jpg",
            "--scope",
            str(scope),
            "--log",
            str(tmp_path / "blk.log"),
        ],
    )
    assert result.exit_code == 3, result.output


def test_cli_source_url_in_scope_is_allowed(tmp_path: Path) -> None:
    photo = _write(tmp_path, "photo.jpg", _jpeg_with_gps())
    scope = tmp_path / "scope.json"
    scope.write_text(json.dumps({"engagement": "ENG-2026-00001", "allowed_domains": ["acme.test"]}))
    result = runner.invoke(
        app,
        [
            "argus",
            "metadata",
            "--file",
            str(photo),
            "--source-url",
            "https://www.acme.test/p.jpg",
            "--scope",
            str(scope),
            "--log",
            str(tmp_path / "blk.log"),
        ],
    )
    assert result.exit_code == 1, result.output  # findings present, in scope


# --- web parity -------------------------------------------------------------- #

_API_KEY = "a" * 32
_BASE = "https://testserver"


def _scope_dir(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "engagement.json").write_text(
        json.dumps(
            {
                "schema_name": "olympus.themis-scope",
                "schema_version": "1.0.0",
                "allowed_hosts": ["127.0.0.1"],
                "allowed_cidrs": ["127.0.0.0/8"],
            }
        ),
        encoding="utf-8",
    )


def _web_client(tmp_path: Path) -> TestClient:
    scopes = tmp_path / "scopes"
    _scope_dir(scopes)
    settings = ApiSettings(
        database=tmp_path / "jobs.sqlite3",
        scope_directory=scopes,
        api_key=_API_KEY,
        api_key_scopes=SCOPES,
        audit_path=tmp_path / "audit.log",
    )
    client = TestClient(create_web_app(settings), base_url=_BASE)
    assert (
        client.post("/login", data={"api_key": _API_KEY}, follow_redirects=False).status_code == 303
    )
    return client


def _argus_csrf(client: TestClient) -> str:
    page = client.get("/argus")
    assert page.status_code == 200, page.text
    assert "Published-file metadata" in page.text  # the upload form is rendered
    match = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text)
    assert match is not None
    return match.group(1)


def test_web_upload_shows_redacted_tags_and_findings(tmp_path: Path) -> None:
    client = _web_client(tmp_path)
    csrf = _argus_csrf(client)
    response = client.post(
        "/argus/metadata",
        data={"csrf_token": csrf},
        files={"upload": ("photo.jpg", _jpeg_with_gps(), "image/jpeg")},
    )
    assert response.status_code == 200, response.text
    assert "[redacted]" in response.text
    assert "GPS coordinates" in response.text
    # The web view must NOT echo the real GPS value it measured.
    assert "41.883" not in response.text


def test_web_upload_cli_parity_on_tags(tmp_path: Path) -> None:
    client = _web_client(tmp_path)
    csrf = _argus_csrf(client)
    response = client.post(
        "/argus/metadata",
        data={"csrf_token": csrf},
        files={"upload": ("plan.pdf", _pdf(), "application/pdf")},
    )
    assert response.status_code == 200
    # Same core as the CLI: the non-sensitive producer tag appears verbatim.
    assert "LibreOffice 7.6" in response.text


def test_web_upload_rejects_forged_csrf(tmp_path: Path) -> None:
    client = _web_client(tmp_path)
    _argus_csrf(client)
    response = client.post(
        "/argus/metadata",
        data={"csrf_token": "forged"},
        files={"upload": ("x.png", _png(), "image/png")},
    )
    assert response.status_code == 403


def test_web_upload_unsupported_format_is_422(tmp_path: Path) -> None:
    client = _web_client(tmp_path)
    csrf = _argus_csrf(client)
    response = client.post(
        "/argus/metadata",
        data={"csrf_token": csrf},
        files={"upload": ("x.gif", b"GIF89a....", "image/gif")},
    )
    assert response.status_code == 422
