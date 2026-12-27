"""One menu, one palette (WEB-11, WEB-12): the rules that keep the interface coherent."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from olympus.themis.identity import SCOPES
from olympus.themis.web_nav import NAV_ENTRIES, NAV_GROUPS, visible_groups

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[2]
STATIC = ROOT / "src/olympus/themis/web_static"
TEMPLATES = ROOT / "src/olympus/themis/web_templates"
TOKENS = (STATIC / "tokens.css").read_text(encoding="utf-8")

_RAW_COLOUR = re.compile(r"#[0-9a-fA-F]{3,8}\b(?![\w-])|\b(?:rgba?|hsla?|oklch)\(")
_PALETTE = {
    name: (light, dark)
    for name, light, dark in re.findall(
        r"--([\w-]+): light-dark\((#[0-9a-f]{6}), (#[0-9a-f]{6})\);", TOKENS
    )
}


def _luminance(colour: str) -> float:
    channels = [int(colour[i : i + 2], 16) / 255 for i in (1, 3, 5)]
    linear = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def _contrast(first: str, second: str) -> float:
    lighter, darker = sorted((_luminance(first), _luminance(second)), reverse=True)
    return (lighter + 0.05) / (darker + 0.05)


@pytest.mark.parametrize("theme", [0, 1], ids=["light", "dark"])
def test_text_and_controls_keep_enough_contrast(theme: int) -> None:
    surfaces = ("canvas", "surface", "subtle")
    text = [(name, on) for name in ("ink", "muted", "primary") for on in surfaces]
    text += [("ink", f"{tone}-soft") for tone in ("ok", "warn", "bad")]
    text += [("high", "surface"), ("ok", "surface"), ("on-code", "code")]
    text += [("on-primary", name) for name in ("primary", "ok", "warn", "muted")]
    text += [("on-bad", "bad")]
    shapes = [("control", on) for on in surfaces]
    shapes += [(tone, "surface") for tone in ("ok", "warn", "bad")]
    for pairs, minimum in ((text, 4.5), (shapes, 3.0)):
        for front, back in pairs:
            ratio = _contrast(_PALETTE[front][theme], _PALETTE[back][theme])
            assert ratio >= minimum, f"{front} on {back}: {ratio:.2f} < {minimum}"


def test_colours_are_named_only_in_the_token_file() -> None:
    sources = [path for path in STATIC.iterdir() if path.name not in {"tokens.css", "mark.svg"}]
    sources += [*TEMPLATES.glob("*.html"), *(ROOT / "scripts").glob("build_*.py")]
    sources.append(ROOT / "scripts/site_brand.py")
    found = {
        path.name: _RAW_COLOUR.findall(re.sub(r"&#\d+;", "", path.read_text(encoding="utf-8")))
        for path in sources
    }
    assert {name: colours for name, colours in found.items() if colours} == {}


def test_every_token_in_use_is_defined() -> None:
    defined = set(re.findall(r"^\s*--([\w-]+):", TOKENS, re.MULTILINE))
    used: set[str] = set()
    for path in (STATIC / "app.css", *(ROOT / "scripts").glob("*.py")):
        used |= set(re.findall(r"var\(--([\w-]+)\)", path.read_text(encoding="utf-8")))
    assert used <= defined


def test_every_surface_shows_the_same_mark() -> None:
    mark = (ROOT / "assets/project-icon.svg").read_bytes()
    assert (STATIC / "mark.svg").read_bytes() == mark
    pages = [ROOT / "public/index.html", ROOT / "public/docs/index.html"]
    brands = [
        re.search(r"<p class='brand'>.*?</p>", page.read_text(encoding="utf-8")) for page in pages
    ]
    assert brands[0] is not None and brands[1] is not None
    assert brands[0].group() == brands[1].group()


def test_every_class_in_the_templates_has_a_style_or_a_script() -> None:
    known = (STATIC / "app.css").read_text(encoding="utf-8")
    known += "".join(path.read_text(encoding="utf-8") for path in STATIC.glob("*.js"))
    for template in TEMPLATES.glob("*.html"):
        markup = template.read_text(encoding="utf-8")
        for value in re.findall(r'class="([\w -]+)"', markup):
            for name in value.split():
                assert re.search(rf"\.{name}\b", known), f"{template.name}: .{name}"


# -- Menu ------------------------------------------------------------------ #


def test_the_menu_has_at_most_seven_first_level_items() -> None:
    assert len(NAV_GROUPS) + 1 <= 7  # plus "Sign out"
    assert len({entry.href for entry in NAV_ENTRIES}) == len(NAV_ENTRIES)
    assert {entry.scope for entry in NAV_ENTRIES} <= set(SCOPES)


def test_the_menu_offers_only_what_the_identity_may_open() -> None:
    groups = visible_groups(("findings:read", "metis:read"))
    assert [group.label for group in groups] == ["Results", "Analysis"]
    assert [entry.href for entry in groups[1].entries] == ["/metis"]
    assert visible_groups(()) == ()
    assert visible_groups(SCOPES) == NAV_GROUPS
