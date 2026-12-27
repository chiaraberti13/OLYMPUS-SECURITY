"""The public demo and documentation in a real browser: accessibility and narrow screens."""

from __future__ import annotations

import functools
import json
import os
import threading
from collections.abc import Iterator
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

sync_api = pytest.importorskip("playwright.sync_api")
pytestmark = pytest.mark.integration

ROOT = Path(__file__).resolve().parents[2]
PUBLIC = ROOT / "public"
AXE = ROOT / "tests/browser/node_modules/axe-core/axe.min.js"
DEMO = sorted(p.relative_to(PUBLIC).as_posix() for p in PUBLIC.rglob("*.html"))
DEMO = [page for page in DEMO if not page.startswith("docs/")]
DOCUMENTS = [
    f"docs/{name}.html"
    for name in ("index", "ROADMAP", "web-guide", "web-guide.it", "install", "install.it")
]
DOCUMENTS += [f"docs/{name}.html" for name in ("scanner-matrix", "reference", "cli-reference")]


class _Quiet(SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return


@pytest.fixture(scope="module")
def site() -> Iterator[str]:
    handler = functools.partial(_Quiet, directory=str(PUBLIC))
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        yield f"http://127.0.0.1:{server.server_port}"
        server.shutdown()


@pytest.fixture(scope="module")
def browser() -> Iterator[sync_api.Browser]:
    sandbox = ["--no-sandbox"] if os.environ.get("OLYMPUS_CHROMIUM_NO_SANDBOX") else []
    with sync_api.sync_playwright() as playwright:
        try:
            instance = playwright.chromium.launch(
                executable_path=os.environ.get("OLYMPUS_CHROMIUM"), args=sandbox
            )
        except sync_api.Error as exc:
            if os.environ.get("OLYMPUS_REQUIRE_BROWSER") == "1":
                raise
            pytest.skip(f"Chromium unavailable: {type(exc).__name__}")
        yield instance
        instance.close()


@pytest.mark.parametrize("path", [*DEMO, *DOCUMENTS])
def test_static_pages_are_accessible_and_fit_a_phone(
    site: str, browser: sync_api.Browser, path: str
) -> None:
    if not AXE.is_file() and os.environ.get("OLYMPUS_REQUIRE_BROWSER") != "1":
        pytest.skip("Install the locked audit engine with npm ci --prefix tests/browser")
    for width, scheme in ((375, "dark"), (1280, "light")):
        context = browser.new_context(
            viewport={"width": width, "height": 800}, color_scheme=scheme, bypass_csp=True
        )
        page = context.new_page()
        page.goto(f"{site}/{path}")
        assert page.evaluate("document.documentElement.scrollWidth") <= width
        page.add_script_tag(path=AXE)
        violations = page.evaluate(
            """async () => (await axe.run(document, {runOnly: {type: "tag", values: [
                "wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]}})).violations.map(
                rule => [rule.id, rule.nodes.slice(0, 3).map(node => node.html.slice(0, 160))])"""
        )
        assert violations == [], json.dumps(violations, indent=2)
        context.close()


@pytest.mark.parametrize(
    ("path", "button", "waiting", "done"),
    [
        ("demo.html", "Play the demo", "Waiting", "Demo completed."),
        ("it/demo.html", "Avvia la demo", "In attesa", "Demo completata."),
    ],
)
def test_the_guided_demo_plays_in_each_language(
    site: str, browser: sync_api.Browser, path: str, button: str, waiting: str, done: str
) -> None:
    page = browser.new_page()
    page.goto(f"{site}/{path}")
    sync_api.expect(page.locator(".state").first).to_have_text(waiting)
    page.get_by_role("button", name=button).click()
    sync_api.expect(page.get_by_text(done)).to_be_visible(timeout=10_000)
    sync_api.expect(page.locator(".stage pre").first).to_be_visible()
    page.close()
