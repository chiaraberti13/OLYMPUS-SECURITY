"""Visual perimeter triage — scope-gated snapshot capture (ART-1).

The capture logic is exercised with an in-memory :class:`Screenshotter` double so
these tests are fast and need no browser: authorization is required first, every
target is scope-checked, a PNG and a manifest are written, a per-target failure
becomes a recorded error (not a crash), and the gallery manifest parses back for
the offline Web viewer. The real Playwright capture is covered by an
``integration``-marked test against a loopback server.
"""

from __future__ import annotations

import base64
import json
import stat
from pathlib import Path

import pytest

from olympus.artemis.snapshot import (
    CapturedPage,
    SnapshotError,
    SnapshotResult,
    capture_snapshots,
    parse_gallery_manifest,
    valid_thumbnail_data_uri,
)
from olympus.core.execution import AuthorizationRequiredError

# A 1x1 PNG, enough to stand in for a real screenshot.
_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
)


class _FakeShot:
    def __init__(self) -> None:
        self.calls: list[str] = []

    def capture(
        self, url: str, *, timeout_seconds: float, viewport_width: int, viewport_height: int
    ) -> CapturedPage:
        self.calls.append(url)
        return CapturedPage(
            png=_PNG,
            final_url=url,
            title="Example",
            status=200,
            width=viewport_width,
            height=viewport_height,
        )


class _BrokenShot:
    def capture(
        self, url: str, *, timeout_seconds: float, viewport_width: int, viewport_height: int
    ) -> CapturedPage:
        raise RuntimeError("navigation failed")


def _scope(tmp_path: Path, port_origin: str = "https://portal.example") -> Path:
    scope = tmp_path / "scope.json"
    scope.write_text(
        json.dumps(
            {
                "engagement": "demo",
                "allowed_origins": [port_origin],
                "allowed_path_prefixes": ["/"],
                "allowed_ip_networks": ["192.0.2.0/24"],
            }
        ),
        encoding="utf-8",
    )
    return scope


def test_capture_requires_authorization(tmp_path: Path) -> None:
    with pytest.raises(AuthorizationRequiredError):
        capture_snapshots(
            ["https://portal.example/"],
            scope_path=_scope(tmp_path),
            log_path=tmp_path / "block.log",
            authorized=False,
            screenshotter=_FakeShot(),
            output_dir=tmp_path / "out",
        )


def test_capture_writes_png_and_manifest(tmp_path: Path) -> None:
    shot = _FakeShot()
    run = capture_snapshots(
        ["https://portal.example/"],
        scope_path=_scope(tmp_path),
        log_path=tmp_path / "block.log",
        authorized=True,
        screenshotter=shot,
        output_dir=tmp_path / "out",
    )
    assert len(run.results) == 1
    assert shot.calls == ["https://portal.example/"]
    png = tmp_path / "out" / run.results[0].file
    assert png.read_bytes() == _PNG
    assert stat.S_IMODE(png.stat().st_mode) == 0o600
    manifest = json.loads((tmp_path / "out" / "gallery.json").read_text(encoding="utf-8"))
    assert manifest["schema_name"] == "olympus.artemis-gallery"
    assert manifest["captured"] == 1
    assert manifest["snapshots"][0]["thumbnail_data_uri"].startswith("data:image/png;base64,")
    assert manifest["limitations"]


def test_out_of_scope_target_is_recorded_not_fatal(tmp_path: Path) -> None:
    run = capture_snapshots(
        ["https://portal.example/", "https://evil.example/"],
        scope_path=_scope(tmp_path),
        log_path=tmp_path / "block.log",
        authorized=True,
        screenshotter=_FakeShot(),
        output_dir=tmp_path / "out",
    )
    assert len(run.results) == 1
    assert run.results[0].url == "https://portal.example/"
    assert len(run.errors) == 1
    assert "out of scope" in run.errors[0][1]


def test_capture_failure_is_recorded_as_error(tmp_path: Path) -> None:
    run = capture_snapshots(
        ["https://portal.example/"],
        scope_path=_scope(tmp_path),
        log_path=tmp_path / "block.log",
        authorized=True,
        screenshotter=_BrokenShot(),
        output_dir=tmp_path / "out",
    )
    assert run.results == ()
    assert len(run.errors) == 1
    assert "capture failed" in run.errors[0][1]


def test_capture_rejects_empty_and_over_cap(tmp_path: Path) -> None:
    with pytest.raises(SnapshotError, match="no targets"):
        capture_snapshots(
            [],
            scope_path=_scope(tmp_path),
            log_path=tmp_path / "block.log",
            authorized=True,
            screenshotter=_FakeShot(),
            output_dir=tmp_path / "out",
        )
    with pytest.raises(SnapshotError, match="too many"):
        capture_snapshots(
            ["https://portal.example/"] * 3,
            scope_path=_scope(tmp_path),
            log_path=tmp_path / "block.log",
            authorized=True,
            screenshotter=_FakeShot(),
            output_dir=tmp_path / "out",
            max_targets=2,
        )


def test_valid_thumbnail_data_uri_guards_against_markup() -> None:
    good = "data:image/png;base64," + base64.b64encode(_PNG).decode("ascii")
    assert valid_thumbnail_data_uri(good)
    assert not valid_thumbnail_data_uri("data:text/html;base64,PHNjcmlwdD4=")
    assert not valid_thumbnail_data_uri('<img onerror="x">')
    assert not valid_thumbnail_data_uri(123)


def test_parse_gallery_manifest_keeps_only_safe_rows(tmp_path: Path) -> None:
    capture_snapshots(
        ["https://portal.example/"],
        scope_path=_scope(tmp_path),
        log_path=tmp_path / "block.log",
        authorized=True,
        screenshotter=_FakeShot(),
        output_dir=tmp_path / "out",
    )
    manifest_text = (tmp_path / "out" / "gallery.json").read_text(encoding="utf-8")
    parsed = parse_gallery_manifest(manifest_text)
    assert parsed["captured"] == 1
    assert parsed["snapshots"][0]["thumbnail_data_uri"].startswith("data:image/png;base64,")

    # A hostile thumbnail is dropped, not rendered.
    hostile = json.dumps(
        {
            "schema_name": "olympus.artemis-gallery",
            "snapshots": [{"url": "x", "thumbnail_data_uri": "javascript:alert(1)"}],
        }
    )
    assert parse_gallery_manifest(hostile)["snapshots"][0]["thumbnail_data_uri"] == ""


def test_parse_gallery_manifest_rejects_non_manifest() -> None:
    with pytest.raises(SnapshotError, match="not valid JSON"):
        parse_gallery_manifest("{nope")
    with pytest.raises(SnapshotError, match="not an Artemis gallery manifest"):
        parse_gallery_manifest(json.dumps({"schema_name": "something.else"}))


def test_snapshot_result_to_dict_is_serializable() -> None:
    result = SnapshotResult(
        url="https://a.example/",
        final_url="https://a.example/",
        title="t",
        status=200,
        width=1280,
        height=800,
        byte_size=10,
        file="01-a.example.png",
        thumbnail_data_uri="data:image/png;base64,AAAA",
    )
    assert json.loads(json.dumps(result.to_dict()))["file"] == "01-a.example.png"
