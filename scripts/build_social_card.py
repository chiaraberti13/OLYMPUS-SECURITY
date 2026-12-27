#!/usr/bin/env python3
"""Draw the social preview images of the public demo (DEMO-4).

Writes ``public/social-en.png`` and ``public/social-it.png``, 1200 by 630 pixels, with
the project mark and the tokens of the web UI. It needs Playwright and Chromium
(``OLYMPUS_CHROMIUM`` selects the binary), so it is run by hand when the look or the
tagline changes and is not part of the drift gate.
"""

from __future__ import annotations

import html
import os
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_preview import TAGLINE
from site_brand import MARK, TOKENS

_PUBLIC = Path(__file__).resolve().parents[1] / "public"
_STYLE = TOKENS + (
    "body{margin:0;width:1200px;height:630px;display:flex;flex-direction:column;"
    "justify-content:center;gap:36px;padding:0 90px;box-sizing:border-box;"
    "font-family:var(--font);background:var(--canvas);color:var(--ink)}"
    ".name{display:flex;align-items:center;gap:28px;font-size:46px;font-weight:700}"
    "h1{margin:0;font-size:72px;line-height:1.12}"
    "p{margin:0;font-size:32px;color:var(--muted)}"
    "hr{width:120px;height:8px;margin:0;border:0;background:var(--primary)}"
)
_FOOTER = {
    "en": "Open source · scope, scanning, detection, evidence, reports",
    "it": "Open source · ambito, scansioni, rilevamento, evidenze, report",
}


def main() -> int:
    arguments = ["--no-sandbox"] if os.environ.get("OLYMPUS_CHROMIUM_NO_SANDBOX") else []
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            executable_path=os.environ.get("OLYMPUS_CHROMIUM"), args=arguments
        )
        page = browser.new_page(
            viewport={"width": 1200, "height": 630}, color_scheme="dark", device_scale_factor=1
        )
        for language, title in zip(("en", "it"), TAGLINE, strict=True):
            page.set_content(
                f"<!doctype html><html lang='{language}'><style>{_STYLE}</style>"
                f"<div class='name'><img src='{MARK}' width='92' height='92' alt=''>"
                f"Olympus Security</div><h1>{html.escape(title)}</h1><hr>"
                f"<p>{html.escape(_FOOTER[language])}</p></html>"
            )
            page.screenshot(path=_PUBLIC / f"social-{language}.png")
        browser.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
