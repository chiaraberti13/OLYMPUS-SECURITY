"""Visual perimeter triage: authorized, scope-gated web screenshots (ART-1).

``olympus artemis snapshot`` renders in-scope web services with the headless
Chromium shipped with the environment and writes a PNG per target plus a
``gallery.json`` manifest — the EyeWitness/gowitness idea, kept inside Olympus's
authorization and scope rules. It is a **live** operation: it loads real pages,
so it is gated on documented authorization (``--i-am-authorized``) and every
target is checked against the engagement scope before a byte leaves the host.

The browser is driven through the :class:`Screenshotter` port so the capture
logic (scope, limits, manifest) is pure and unit-testable with an in-memory
double; the real :class:`PlaywrightScreenshotter` is wired in by the CLI and
exercised by an integration test against a loopback server. The Web surface only
*renders* a manifest this command produced — it never launches a browser — so
the Themis web stays offline like every other page there.
"""

from __future__ import annotations

import base64
import os
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

from olympus.artemis.scope import OutOfScopeError, ScopeError, enforce_scope
from olympus.core.execution import ExecutionPolicy
from olympus.core.fileio import atomic_write_bytes, atomic_write_text

#: Honest limits of visual triage, surfaced in the CLI and the Web gallery.
LIMITATIONS: tuple[str, ...] = (
    "A snapshot is a point-in-time render of what the page served to a headless "
    "browser; dynamic or auth-gated content may differ from what a user sees.",
    "Capture is a live network operation on in-scope, authorized targets only; "
    "it is gated on documented authorization and the engagement scope.",
    "A blank or error screenshot is not proof a service is down — it may block "
    "automated browsers or require a path other than the one captured.",
)

#: A validated inline PNG data URI, so the gallery never emits arbitrary markup.
_DATA_URI_RE = re.compile(r"^data:image/png;base64,[A-Za-z0-9+/]+={0,2}$")
#: Upper bounds that keep a run and its manifest bounded.
DEFAULT_MAX_TARGETS = 50
DEFAULT_TIMEOUT_SECONDS = 20.0
DEFAULT_VIEWPORT = (1280, 800)


class SnapshotError(Exception):
    """Raised when a snapshot run cannot be set up or a manifest is invalid."""


@dataclass(frozen=True)
class CapturedPage:
    """What the browser port returns for one rendered page."""

    png: bytes
    final_url: str
    title: str
    status: int | None
    width: int
    height: int


class Screenshotter(Protocol):
    """A port that renders a URL to a PNG. Implementations must not widen scope."""

    def capture(
        self, url: str, *, timeout_seconds: float, viewport_width: int, viewport_height: int
    ) -> CapturedPage: ...


@dataclass(frozen=True)
class SnapshotResult:
    """One captured page: where it was saved and a self-contained thumbnail."""

    url: str
    final_url: str
    title: str
    status: int | None
    width: int
    height: int
    byte_size: int
    file: str
    thumbnail_data_uri: str

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable view of the capture."""
        return {
            "url": self.url,
            "final_url": self.final_url,
            "title": self.title,
            "status": self.status,
            "width": self.width,
            "height": self.height,
            "byte_size": self.byte_size,
            "file": self.file,
            "thumbnail_data_uri": self.thumbnail_data_uri,
        }


@dataclass(frozen=True)
class SnapshotRun:
    """The outcome of a snapshot run: what was captured and what failed."""

    results: tuple[SnapshotResult, ...] = ()
    errors: tuple[tuple[str, str], ...] = ()  # (target, reason)

    def manifest(self) -> dict[str, object]:
        """Return the gallery manifest (captures + the disclaimer)."""
        return {
            "schema_name": "olympus.artemis-gallery",
            "captured": len(self.results),
            "failed": len(self.errors),
            "snapshots": [result.to_dict() for result in self.results],
            "errors": [{"target": target, "reason": reason} for target, reason in self.errors],
            "limitations": list(LIMITATIONS),
        }


def _safe_stem(index: int, url: str) -> str:
    host = (urlsplit(url).hostname or "page").lower()
    host = re.sub(r"[^a-z0-9.-]", "_", host)[:60]
    return f"{index:02d}-{host}"


def _png_data_uri(png: bytes) -> str:
    return "data:image/png;base64," + base64.b64encode(png).decode("ascii")


def capture_snapshots(
    targets: Sequence[str],
    *,
    scope_path: Path,
    log_path: Path,
    authorized: bool,
    screenshotter: Screenshotter,
    output_dir: Path,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    viewport: tuple[int, int] = DEFAULT_VIEWPORT,
    max_targets: int = DEFAULT_MAX_TARGETS,
) -> SnapshotRun:
    """Capture each in-scope target, writing a PNG per page and a manifest.

    Authorization is required before any capture. Each target is enforced against
    ``scope_path`` (an out-of-scope target is audited and skipped, not fatal). A
    capture failure is recorded as an error so a partial run is visible rather
    than silently dropped. Returns the run; the manifest is written to
    ``output_dir / 'gallery.json'`` (0600) and each PNG likewise.
    """
    if not targets:
        raise SnapshotError("no targets to capture")
    if len(targets) > max_targets:
        raise SnapshotError(f"too many targets: {len(targets)} > {max_targets}")
    policy = ExecutionPolicy(authorized=authorized, timeout_seconds=timeout_seconds)
    policy.require_authorization("Artemis snapshot capture")

    output_dir.mkdir(parents=True, exist_ok=True)
    results: list[SnapshotResult] = []
    errors: list[tuple[str, str]] = []
    for index, target in enumerate(targets, start=1):
        try:
            scoped = enforce_scope(target, scope_path, log_path)
        except OutOfScopeError as exc:
            errors.append((target, f"out of scope: {exc}"))
            continue
        except ScopeError as exc:
            errors.append((target, f"scope error: {exc}"))
            continue
        try:
            page = screenshotter.capture(
                scoped.url,
                timeout_seconds=timeout_seconds,
                viewport_width=viewport[0],
                viewport_height=viewport[1],
            )
        except Exception as exc:
            errors.append((target, f"capture failed: {type(exc).__name__}: {exc}"))
            continue
        filename = f"{_safe_stem(index, scoped.url)}.png"
        atomic_write_bytes(output_dir / filename, page.png, mode=0o600)
        results.append(
            SnapshotResult(
                url=scoped.url,
                final_url=page.final_url,
                title=page.title,
                status=page.status,
                width=page.width,
                height=page.height,
                byte_size=len(page.png),
                file=filename,
                thumbnail_data_uri=_png_data_uri(page.png),
            )
        )
    run = SnapshotRun(results=tuple(results), errors=tuple(errors))
    import json

    atomic_write_text(
        output_dir / "gallery.json",
        json.dumps(run.manifest(), indent=2, sort_keys=True),
        mode=0o600,
    )
    return run


def valid_thumbnail_data_uri(value: object) -> bool:
    """Return ``True`` for a safe inline PNG data URI (for the Web gallery)."""
    return isinstance(value, str) and bool(_DATA_URI_RE.fullmatch(value)) and len(value) < 5_000_000


def parse_gallery_manifest(text: str) -> dict[str, object]:
    """Validate a pasted gallery manifest for the offline Web viewer.

    Keeps only well-formed snapshot rows and only safe inline thumbnails, so the
    viewer renders a manifest this tool produced without trusting arbitrary
    markup. Raises :class:`SnapshotError` on a document that is not a manifest.
    """
    import json

    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise SnapshotError(f"not valid JSON: {exc}") from exc
    if not isinstance(document, dict) or document.get("schema_name") != "olympus.artemis-gallery":
        raise SnapshotError("not an Artemis gallery manifest")
    raw_snapshots = document.get("snapshots")
    if not isinstance(raw_snapshots, list):
        raise SnapshotError("manifest 'snapshots' must be an array")
    snapshots: list[dict[str, object]] = []
    for item in raw_snapshots:
        if not isinstance(item, dict):
            continue
        thumbnail = item.get("thumbnail_data_uri")
        snapshots.append(
            {
                "url": str(item.get("url", "")),
                "final_url": str(item.get("final_url", "")),
                "title": str(item.get("title", "")),
                "status": item.get("status"),
                "width": item.get("width"),
                "height": item.get("height"),
                "thumbnail_data_uri": thumbnail if valid_thumbnail_data_uri(thumbnail) else "",
            }
        )
    limitations = document.get("limitations")
    return {
        "captured": len(snapshots),
        "snapshots": snapshots,
        "limitations": list(limitations) if isinstance(limitations, list) else list(LIMITATIONS),
    }


@dataclass
class PlaywrightScreenshotter:
    """Concrete :class:`Screenshotter` over the headless Chromium (browser-test extra).

    ``executable_path`` defaults to the ``OLYMPUS_CHROMIUM`` environment variable
    (as the project's browser tests do); ``--no-sandbox`` is passed when
    ``no_sandbox`` is set, which the hosted environments require.
    """

    executable_path: str | None = field(default_factory=lambda: os.environ.get("OLYMPUS_CHROMIUM"))
    no_sandbox: bool = True

    def capture(
        self, url: str, *, timeout_seconds: float, viewport_width: int, viewport_height: int
    ) -> CapturedPage:
        try:
            from playwright.sync_api import sync_playwright
        except ImportError as exc:  # pragma: no cover - exercised only without the extra
            raise SnapshotError(
                "the 'browser-test' extra (Playwright) is required for live snapshots"
            ) from exc
        args = ["--no-sandbox"] if self.no_sandbox else []
        with sync_playwright() as pw:
            browser: Any = pw.chromium.launch(executable_path=self.executable_path, args=args)
            try:
                context: Any = browser.new_context(
                    viewport={"width": viewport_width, "height": viewport_height},
                    device_scale_factor=1,
                )
                page: Any = context.new_page()
                page.set_default_navigation_timeout(timeout_seconds * 1000)
                response: Any = page.goto(url, wait_until="load")
                status = int(response.status) if response is not None else None
                title = str(page.title())
                png: bytes = page.screenshot()
                final_url = str(page.url)
            finally:
                browser.close()
        return CapturedPage(
            png=png,
            final_url=final_url,
            title=title,
            status=status,
            width=viewport_width,
            height=viewport_height,
        )
