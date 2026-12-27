"""The static documentation site stays in sync with docs/ and self-contained (DOCS-3).

``scripts/build_docs_site.py`` renders every ``docs/**/*.md`` into a standalone HTML
page under ``public/docs/``. These tests pin the drift gate (committed site matches a
fresh build), the completeness (every source doc has a page, the index lists them
all), the self-containment (each page is a full CSP-constrained document with an
inline stylesheet, no scripts), and the Markdown renderer's core constructs.
"""

from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "build_docs_site.py"
DOCS = ROOT / "docs"
OUT = ROOT / "public" / "docs"


def _load_module():  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location("build_docs_site", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses needs the module registered
    spec.loader.exec_module(module)
    return module


def test_committed_site_is_current() -> None:
    # Drift gate: public/docs/ must match a fresh render of docs/.
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--check"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_every_doc_has_a_page_and_the_index_lists_it() -> None:
    index = (OUT / "index.html").read_text(encoding="utf-8")
    for md in sorted(DOCS.rglob("*.md")):
        rel = md.relative_to(DOCS).as_posix()
        page = OUT / (rel[: -len(".md")] + ".html")
        assert page.is_file(), f"missing generated page for {rel}"
        assert rel in index, f"index does not reference {rel}"


@pytest.mark.parametrize(
    "page",
    ["index.html", "metis.html", "engines/INVENTORY.html", "architecture/README.html"],
)
def test_pages_are_self_contained_csp_documents(page: str) -> None:
    text = (OUT / page).read_text(encoding="utf-8")
    assert text.startswith("<!doctype html>")
    assert "Content-Security-Policy" in text
    assert "<script" not in text.lower()  # CSP forbids scripts; none must be emitted
    assert "\x1b" not in text


def test_no_internal_markdown_links_survive_in_generated_pages() -> None:
    # Every relative *.md link must have been rewritten to *.html.
    broken = re.compile(r'href="(?!https?:|mailto:|#)[^"]*\.md(?:#|")')
    for page in OUT.rglob("*.html"):
        text = page.read_text(encoding="utf-8")
        assert not broken.search(text), f"un-rewritten .md link in {page.relative_to(ROOT)}"


def test_renderer_handles_core_markdown_constructs() -> None:
    render = _load_module().render_markdown
    html_out = render(
        "# Title\n\n"
        "A paragraph with **bold**, *italic*, `code` and a [link](other.md).\n\n"
        "- one\n- two\n  - nested\n\n"
        "| A | B |\n| --- | --- |\n| 1 | 2 |\n\n"
        "```\nraw <code> & stuff\n```\n\n"
        "> a quote\n"
    )
    assert '<h1 id="title">Title</h1>' in html_out
    assert "<strong>bold</strong>" in html_out and "<em>italic</em>" in html_out
    assert "<code>code</code>" in html_out
    assert 'href="other.html"' in html_out  # .md rewritten
    assert "<ul><li>one</li>" in html_out and "<ul><li>nested</li></ul>" in html_out
    assert "<table><thead><tr><th>A</th><th>B</th>" in html_out
    assert "<td>1</td><td>2</td>" in html_out
    assert "raw &lt;code&gt; &amp; stuff" in html_out  # code fence escaped, not executed
    assert "<blockquote>" in html_out


def test_renderer_drops_html_comments() -> None:
    render = _load_module().render_markdown
    assert "SECRET" not in render("before <!-- SECRET --> after")


def test_explicit_anchor_line_becomes_a_link_target_and_nothing_else_passes() -> None:
    render = _load_module().render_markdown
    assert '<a id="old-section"></a>' in render('<a id="old-section"></a>\n\n## Title\n')
    after_text = render('Prose.\n<a id="sec-4.1"></a>\n### Title\n')
    assert "<p>Prose.</p>" in after_text and '<a id="sec-4.1"></a>' in after_text
    hostile = render('<a id="x" onclick="alert(1)"></a>\n')
    assert "<a id=" not in hostile and "&lt;a id=" in hostile


def test_no_page_shows_raw_layout_markup_to_the_reader() -> None:
    # Code samples may quote HTML; prose must not open with an escaped layout tag.
    for page in OUT.rglob("*.html"):
        text = re.sub(r"<(pre|code)>.*?</\1>", "", page.read_text(encoding="utf-8"), flags=re.S)
        assert not re.search(r"<p>&lt;(p|div|h[1-6]|img|a) ", text), page.name


def test_pages_declare_the_language_they_are_written_in() -> None:
    def language(page: str) -> str:
        found = re.search(r"<html lang='(..)'", (OUT / page).read_text(encoding="utf-8"))
        assert found is not None
        return found.group(1)

    assert {language(f"{page}.html") for page in ("install", "configuration", "web")} == {"en"}
    italian = ("install.it", "ROADMAP", "policy", "verify/2026-11-02")
    assert {language(f"{page}.html") for page in italian} == {"it"}


def test_a_passage_in_the_other_language_is_marked() -> None:
    english = "This is the first part of the guide and it is written for the reader of the site."
    italian = "Questa è la seconda parte della guida, scritta per chi legge il sito in italiano."
    body, language = _load_module().render_page_body(f"{english}\n\n{english}\n\n{italian}\n")
    assert language == "en"
    assert body.count("lang='it'") == 1 and "<p lang='it'>Questa" in body


@pytest.mark.parametrize(
    "guide", ["install", "control-plane", "web-guide", "configuration", "tui", "accessibility"]
)
def test_main_guides_exist_in_both_languages_and_link_each_other(guide: str) -> None:
    english = (DOCS / f"{guide}.md").read_text(encoding="utf-8")
    italian = (DOCS / f"{guide}.it.md").read_text(encoding="utf-8")
    assert f"[Italiano]({guide}.it.md)" in english
    assert f"[English]({guide}.md)" in italian
    for block in (r"^## ", r"^### ", r"^```", r"^\| "):
        count = [len(re.findall(block, text, re.MULTILINE)) for text in (english, italian)]
        assert count[0] == count[1], f"{guide}: {block}"


def test_the_readmes_stay_short_and_say_the_same() -> None:
    texts = [(ROOT / name).read_text(encoding="utf-8") for name in ("README.md", "README.it.md")]
    assert all(len(text.splitlines()) < 200 for text in texts)
    for block in (r"^#+ ", r"^```", r"^\| ", r"^- "):
        count = [len(re.findall(block, text, re.MULTILINE)) for text in texts]
        assert count[0] == count[1], block
    english, italian = (re.findall(r"```bash\n(.*?)```", text, re.DOTALL) for text in texts)
    assert english == italian


def test_a_wrapped_list_item_stays_in_one_piece() -> None:
    render = _load_module().render_markdown
    assert render("1. first line\n   and the rest\n2. second\n") == (
        "<ol><li>first line and the rest</li><li>second</li></ol>"
    )
    assert render("- item\n\nParagraph.\n") == "<ul><li>item</li></ul><p>Paragraph.</p>"
