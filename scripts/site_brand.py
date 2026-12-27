"""Shared look of the static sites: the web UI's own tokens and the project mark (WEB-12).

The documentation and the demo are self-contained pages, so they inline the same
``tokens.css`` the web UI serves instead of keeping a second palette. Standard
library only: the documentation build must run without installing Olympus.
"""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import quote

_ROOT = Path(__file__).resolve().parents[1]
_TOKENS = _ROOT / "src" / "olympus" / "themis" / "web_static" / "tokens.css"
_MARK = _ROOT / "assets" / "project-icon.svg"


def _compact(css: str) -> str:
    without_comments = re.sub(r"/\*.*?\*/", "", css, flags=re.DOTALL)
    return re.sub(r"\s*([{};])\s*", r"\1", without_comments).strip()


TOKENS = _compact(_TOKENS.read_text(encoding="utf-8"))

#: The mark as a data URI: the pages' Content-Security-Policy allows no other image.
MARK = "data:image/svg+xml," + quote(_MARK.read_text(encoding="utf-8").strip(), safe="()!.-")

ICON_LINK = f"<link rel='icon' type='image/svg+xml' href='{MARK}'>"
BRAND = f"<img src='{MARK}' width='32' height='32' alt=''> Olympus Security"

#: Styles both static sites share; each adds only what its own pages need.
BASE_STYLE = TOKENS + (
    "*{box-sizing:border-box}"
    "body{font-family:var(--font);max-width:64rem;margin:0 auto;padding:0 1rem 3rem;"
    "background:var(--canvas);color:var(--ink);line-height:1.6}"
    "a{color:var(--primary);text-underline-offset:.2em}"
    ":focus-visible{outline:3px solid var(--primary);outline-offset:2px}"
    "header{padding:1.25rem 0 .5rem}"
    ".brand{display:flex;align-items:center;gap:.6rem;margin:0;font-size:1.35rem;"
    "font-weight:700;letter-spacing:.02em}"
    "h1,h2,h3{line-height:1.25}h2{margin-top:2rem}h3{margin-top:1.5rem}"
    "nav{display:flex;gap:.25rem 1.1rem;flex-wrap:wrap;margin:.5rem 0 1rem}"
    "nav a{padding:.35rem 0}"
    "code,pre{font-family:var(--mono);font-size:.9em}"
    "code{background:var(--subtle);padding:.1rem .3rem;border-radius:.25rem;"
    "overflow-wrap:anywhere}"
    "pre{background:var(--code);color:var(--on-code);padding:.8rem 1rem;"
    "border-radius:var(--radius-control);overflow:auto}"
    "pre code{background:none;color:inherit;padding:0;font-size:1em}"
    "table{border-collapse:collapse;width:100%;margin:.8rem 0}"
    "td,th{border:1px solid var(--stroke);padding:.4rem .6rem;text-align:left;"
    "vertical-align:top;font-size:.9rem}th{background:var(--subtle)}"
    "footer{margin-top:3rem;color:var(--muted);font-size:.85rem;"
    "border-top:1px solid var(--stroke);padding-top:1rem}"
)
