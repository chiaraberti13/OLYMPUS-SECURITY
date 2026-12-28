"""Real headless-Chromium snapshot capture against a loopback server (ART-1).

Marked ``integration``: it launches the Playwright Chromium, so it skips when the
browser is unavailable (as the other browser tests do). It proves the real
:class:`PlaywrightScreenshotter` captures a valid PNG of an in-scope loopback
page under the authorization and scope gates.
"""

from __future__ import annotations

import functools
import json
import os
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

sync_api = pytest.importorskip("playwright.sync_api")
pytestmark = pytest.mark.integration

from olympus.artemis.snapshot import PlaywrightScreenshotter, capture_snapshots  # noqa: E402


class _Page(BaseHTTPRequestHandler):
    def log_message(self, *args: object) -> None:
        return

    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(
            b"<html><head><title>Loopback Triage</title></head><body><h1>OK</h1></body></html>"
        )


@pytest.fixture()
def server() -> Iterator[str]:
    handler = functools.partial(_Page)
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as httpd:
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        yield f"http://127.0.0.1:{httpd.server_port}"
        httpd.shutdown()


def _chromium_available() -> bool:
    try:
        with sync_api.sync_playwright() as pw:
            browser = pw.chromium.launch(
                executable_path=os.environ.get("OLYMPUS_CHROMIUM"), args=["--no-sandbox"]
            )
            browser.close()
        return True
    except sync_api.Error:
        return False


def test_live_capture_writes_a_valid_png(server: str, tmp_path: Path) -> None:
    if not _chromium_available() and os.environ.get("OLYMPUS_REQUIRE_BROWSER") != "1":
        pytest.skip("Chromium unavailable")
    port = server.rsplit(":", 1)[1]
    scope = tmp_path / "scope.json"
    scope.write_text(
        json.dumps(
            {
                "engagement": "demo",
                "allowed_origins": [server],
                "allowed_path_prefixes": ["/"],
                "allowed_ip_networks": ["127.0.0.0/8"],
            }
        ),
        encoding="utf-8",
    )
    run = capture_snapshots(
        [f"{server}/"],
        scope_path=scope,
        log_path=tmp_path / "block.log",
        authorized=True,
        screenshotter=PlaywrightScreenshotter(no_sandbox=True),
        output_dir=tmp_path / "out",
        timeout_seconds=30.0,
    )
    assert len(run.results) == 1, run.errors
    result = run.results[0]
    assert result.title == "Loopback Triage"
    assert result.status == 200
    png = (tmp_path / "out" / result.file).read_bytes()
    assert png[:8] == b"\x89PNG\r\n\x1a\n"
    assert f":{port}" in result.url
