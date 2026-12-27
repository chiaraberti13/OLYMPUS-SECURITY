"""Tests for the static Vercel preview generator (WEB-K-a)."""

from __future__ import annotations

import html
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "build_preview.py"
PUBLIC = ROOT / "public"
PAGES = (
    "index.html",
    "dashboard.html",
    "tools.html",
    "report.html",
    "demo.html",
    "demo-report.html",
    "attack.html",
    "apollo.html",
    "metis.html",
    "minerva.html",
    "athena.html",
    "argus.html",
    "artemis.html",
)
LANGUAGES = {"en": PUBLIC, "it": PUBLIC / "it"}
SITE_PAGES = [name for name in PAGES if "report" not in name]


def _text(name: str, language: str = "en") -> str:
    return (LANGUAGES[language] / name).read_text(encoding="utf-8")


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def test_committed_preview_is_current() -> None:
    # Drift gate: the committed public/ must match a fresh generation, like the
    # CLI reference and scanner matrix. If this fails, run build_preview.py.
    result = _run("--check")
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize("language", LANGUAGES)
@pytest.mark.parametrize("name", PAGES)
def test_each_page_is_a_self_contained_document(name: str, language: str) -> None:
    text = _text(name, language)
    assert text.startswith(f"<!doctype html><html lang='{language}'>")
    assert "Content-Security-Policy" in text
    assert "name='viewport'" in text
    assert text.count("<main") == text.count("<h1") == 1
    # No raw terminal control bytes reach the static output.
    assert "\x1b" not in text


@pytest.mark.parametrize("name", SITE_PAGES)
def test_the_two_languages_describe_and_reference_each_other(name: str) -> None:
    english, italian = _text(name), _text(name, "it")
    for text, other, image in ((english, f"it/{name}", "en"), (italian, f"../{name}", "it")):
        assert text.count("<p class='banner'") == 1
        for tag in ("name='description'", "og:title", "og:description", "og:url", "canonical"):
            assert tag in text
        assert f"/social-{image}.png" in text and (PUBLIC / f"social-{image}.png").is_file()
        assert f"<a href='{other}'" in text
        assert all(f"hreflang='{code}'" in text for code in ("en", "it", "x-default"))
    assert "no real target is contacted" in english
    assert "nessun bersaglio reale viene contattato" in italian
    # Same structure: nothing is present in one language only.
    for tag in ("<h2", "<table", "<tr", "<li", "<a "):
        assert english.count(tag) == italian.count(tag), tag


def test_every_internal_link_resolves_as_the_host_serves_it() -> None:
    """The host drops ``index`` and ``.html``, which moves the base of relative links."""
    pages = {}
    for path in PUBLIC.rglob("*.html"):
        address = "/" + path.relative_to(PUBLIC).as_posix().removesuffix(".html")
        pages[re.sub(r"/index$", "", address) or "/"] = path
    broken = []
    for address, path in pages.items():
        text = path.read_text(encoding="utf-8")
        for href in re.findall(r"""<a [^>]*href=["']([^"'#]+)""", text):
            target = urljoin(f"https://demo.invalid{address}", html.unescape(href))
            if not target.startswith("https://demo.invalid"):
                continue
            clean = re.sub(r"(/index)?(\.html)?$", "", urlsplit(target).path) or "/"
            if clean not in pages:
                broken.append(f"{address}: {href}")
    assert broken == []


def test_each_readme_opens_the_demo_in_its_own_language() -> None:
    site = "https://olympus-security-phi.vercel.app"
    assert f'"{site}"' in (ROOT / "README.md").read_text(encoding="utf-8")
    assert f'"{site}/it"' in (ROOT / "README.it.md").read_text(encoding="utf-8")


def test_the_first_page_says_who_olympus_is_for_and_what_it_does() -> None:
    assert "Who it is for" in _text("index.html") and "How it works" in _text("index.html")
    italian = _text("index.html", "it")
    assert "A chi serve" in italian and "Come funziona" in italian


def test_tools_page_renders_the_capability_states() -> None:
    for language, titles in (
        ("en", ("Port Scanner", "SSL/TLS Scanner", "Password Auditor")),
        ("it", ("Scanner di porte", "Scanner SSL/TLS", "Verifica delle password")),
    ):
        text = _text("tools.html", language)
        for state in ("present", "simulated", "missing"):
            assert f"pill {state}" in text
        for title in titles:
            assert title in text


def test_reports_are_the_real_format_on_synthetic_data() -> None:
    assert "Security report — Demo engagement (synthetic)" in _text("report.html")
    assert "Report di sicurezza — Ingaggio di demo (sintetico)" in _text("report.html", "it")
    for language in LANGUAGES:
        # Fictitious hosts, never a real target.
        assert "demo.lab.invalid" in _text("report.html", language)
        assert "mars.lab.invalid" in _text("demo-report.html", language)


def test_generator_writes_all_pages() -> None:
    # A plain run (no --check) regenerates the pages in place and reports success.
    result = _run()
    assert result.returncode == 0, result.stdout + result.stderr
    assert f"Wrote {2 * len(PAGES) + 1} page(s)" in result.stdout


# --- WEB-K-c: fixture-driven interactive demo -------------------------------


@pytest.mark.parametrize("language", LANGUAGES)
def test_demo_page_is_fixture_driven(language: str) -> None:
    text = _text("demo.html", language)
    # Real parsers over recorded fixtures: CT names and nmap finding appear.
    assert "portal.olympusdemocorp.example" in text
    assert "SimpleHTTPServer" in text or "9090" in text
    # Without JavaScript every outcome is shown (progressive enhancement).
    assert text.count("data-state='succeeded'") == 4


def test_demo_script_is_same_origin_only_and_makes_no_network_calls() -> None:
    assert "<script src='demo.js'></script>" in _text("demo.html")
    assert "<script src='../demo.js'></script>" in _text("demo.html", "it")
    assert "script-src 'self'" in _text("demo.html")
    script = (PUBLIC / "demo.js").read_text(encoding="utf-8")
    for forbidden in ("fetch(", "XMLHttpRequest", "WebSocket", "eval(", "innerHTML", "http"):
        assert forbidden not in script


@pytest.mark.parametrize("language", LANGUAGES)
@pytest.mark.parametrize(
    ("name", "evidence"),
    [
        ("attack.html", ("T1190", "CWE")),
        ("apollo.html", ("APL-SYSMON-C2-DNS", "T1003")),
        ("minerva.html", ("EVD-2026-00001",)),
        ("metis.html", ("203.0.113.42", "CVE-2021-44228")),
        ("athena.html", ("DEMO-ENG-2026", "app.acme.lab.invalid")),
        ("argus.html", ("<code>www.acme.lab.invalid</code>", "<code>api.acme.lab.invalid</code>")),
        ("artemis.html", ("nginx", "1.25.3", "WordPress")),
    ],
)
def test_module_pages_show_output_of_the_real_engines(
    name: str, evidence: tuple[str, ...], language: str
) -> None:
    text = _text(name, language)
    for item in evidence:
        assert item in text


def test_module_pages_keep_their_honest_limits() -> None:
    assert "does not prove that an attack happened" in _text("attack.html")
    assert "non dimostra che un attacco sia avvenuto" in _text("attack.html", "it")
    assert "The ledger is not signed" in _text("minerva.html")
    # A 64-hex plan digest derived by the engine.
    assert re.search(r"[0-9a-f]{64}", _text("athena.html")) is not None
    # Out-of-domain name is dropped by the real parser.
    assert "<code>unrelated.example</code>" not in _text("argus.html")


def test_dashboard_preview_uses_the_real_aggregation_engines() -> None:
    from olympus import __version__
    from olympus.vulcan.attack import ATTACK_MAP_VERSION

    for language, notice in (("en", "Illustrative numbers"), ("it", "Numeri illustrativi")):
        text = _text("dashboard.html", language)
        assert __version__ in text
        assert ATTACK_MAP_VERSION in text
        assert "initial-access" in text
        # The static demo runs no jobs.
        assert notice in text


def test_vercel_headers_allow_script_only_on_the_demo_route() -> None:
    import json
    import re

    config = json.loads((ROOT / "vercel.json").read_text(encoding="utf-8"))
    rules = {rule["source"]: rule["headers"] for rule in config["headers"]}

    def csp(source: str) -> str:
        return next(h["value"] for h in rules[source] if h["key"] == "Content-Security-Policy")

    demos = [src for src in rules if src.startswith(("/demo", "/it/demo"))]
    default = next(src for src in rules if src not in demos)
    assert len(demos) == 2
    assert all("script-src 'self'" in csp(demo) for demo in demos)
    assert "script-src" not in csp(default)
    # The catch-all rule must not also match the demo route (headers would merge).
    for address in ("/demo", "/demo.html", "/it/demo", "/it/demo.html"):
        assert re.fullmatch(default, address) is None
        assert sum(re.fullmatch(demo, address) is not None for demo in demos) == 1
    for address in ("/", "/it", "/tools", "/it/tools", "/demo-report", "/it/demo-report"):
        assert re.fullmatch(default, address) is not None


def test_dashboard_renders_accessible_svg_bar_charts() -> None:
    # DEMO-2: the dashboard shows the severity and ATT&CK-tactic counts as inline
    # SVG bar charts, alongside the data tables that remain the accessible table
    # view. Colour is a secondary encoding: every bar's identity and value are
    # also text, so the chart reads without colour.
    text = (PUBLIC / "dashboard.html").read_text(encoding="utf-8")
    assert text.count("<svg class='chart'") == 2
    assert "aria-label='Findings by severity: Critical 1, High 1" in text
    # Severity bars use the reserved status classes; a zero count draws no bar.
    assert "<rect class='sev-critical'" in text
    assert "<rect class='sev-medium'" not in text  # medium count is 0 -> no bar
    # The ATT&CK-tactic chart uses the single magnitude hue.
    assert "<rect class='bar-mag'" in text
    # Identity is never colour-alone: the data tables remain as the table view.
    assert text.count("<table>") == 3
    # Still a static, script-free document under the strict preview CSP.
    assert "<script" not in text
    assert "\x1b" not in text


def test_chart_svg_is_deterministic_for_fixed_rows() -> None:
    # Importing the generator directly keeps the chart pure and reproducible: the
    # same rows always yield byte-identical SVG, so the preview drift gate is stable.
    import importlib.util

    spec = importlib.util.spec_from_file_location("_build_preview", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    rows = [("critical", 2, "sev-critical"), ("low", 0, "sev-low")]
    first = module._bar_chart(rows, aria="x")
    assert first == module._bar_chart(rows, aria="x")
    assert "<svg class='chart'" in first
    assert "<rect class='sev-critical'" in first
    assert "<rect class='sev-low'" not in first  # a zero value draws no bar
