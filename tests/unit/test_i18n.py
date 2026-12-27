"""The interface exists in English and Italian, completely and safely (I18N-1)."""

from __future__ import annotations

import ast
import html
import json
import pickle
import re
from collections.abc import Iterator
from enum import Enum
from pathlib import Path
from typing import Any

import pytest
from jinja2 import DictLoader, Environment, nodes
from typer.main import get_command

import olympus
from olympus.cli import app
from olympus.core.enums import (
    Confidence,
    EngagementStatus,
    FindingStatus,
    IncidentStatus,
    Severity,
    Source,
)
from olympus.core.i18n import (
    catalogue,
    msg,
    negotiate_language,
    set_language,
    tr,
    use_language,
)
from olympus.core.risk import RiskClass
from olympus.engines.doctor import EngineState
from olympus.engines.loader import load_all
from olympus.integrations.activity import ActivityType
from olympus.integrations.maturity import Maturity
from olympus.integrations.scanners import KIND
from olympus.minerva.custody import CustodyAction
from olympus.themis.jobs import JobState
from olympus.themis.web import TEMPLATES_DIR
from olympus.themis.web_language import install_language_support, local_path
from olympus.themis.web_text import human_label
from olympus.vulcan.attack import AttackSource

pytestmark = pytest.mark.unit

SOURCE = Path(olympus.__file__).parent
TEMPLATES = sorted(TEMPLATES_DIR.glob("*.html"))

#: Names that are written the same way in both languages.
PRODUCT_NAMES = {source.value.capitalize() for source in Source} | {"Metis"}

#: Codes shown through the ``label`` filter, which no source scan can see.
LABEL_CODES: tuple[object, ...] = (
    *Severity,
    *FindingStatus,
    *IncidentStatus,
    *EngagementStatus,
    *Confidence,
    *Source,
    *JobState,
    *Maturity,
    *EngineState,
    *CustodyAction,
    *ActivityType,
    *KIND.values(),
    "external-plugin",
    "structured",
    "inline",
    "no-custody",
    "anchored",
    "digest-mismatch",
    "in-custody",
    "domain",
    "host",
    "url",
    "ip",
    "yes",
)

#: Words inserted inside a translated sentence, and Starlette's own two messages.
INSERTED_WORDS = {
    *(item.value for item in Severity),
    *(item.value for item in RiskClass if item is not RiskClass.DESTRUCTIVE_PROHIBITED),
    *(item.value for item in AttackSource),
    "engagement",
    "subject",
    "sender",
    "Not Found",
    "Method Not Allowed",
}


def _text(code: object) -> str:
    return str(human_label(code.value if isinstance(code, Enum) else code))


def _environment(templates: dict[str, str] | None = None) -> Environment:
    env = Environment(autoescape=True, loader=DictLoader(templates or {}))
    install_language_support(env)
    return env


def _template_messages() -> set[str]:
    env = _environment()
    return {
        str(message if isinstance(message, str) else message[0])
        for path in TEMPLATES
        for _, _, message in env.extract_translations(path.read_text(encoding="utf-8"))
    }


def _python_messages() -> set[str]:
    found: set[str] = set()
    for path in SOURCE.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id in {"msg", "say"}
                and node.args
                and isinstance(node.args[0], ast.Constant)
            ):
                found.add(str(node.args[0].value))
    return found


def _command_help() -> set[str]:
    """The help of every command and option, as the terminal shows it."""
    found: set[str] = set()
    waiting: list[Any] = [get_command(app)]
    while waiting:
        command = waiting.pop()
        texts = [command.help, command.short_help, command.epilog]
        texts += [getattr(parameter, "help", None) for parameter in command.params]
        found.update(text for text in texts if text)
        waiting += getattr(command, "commands", {}).values()
    return found


def _translatable() -> set[str]:
    codes = {_text(code) for code in LABEL_CODES} | INSERTED_WORDS
    profiles = {
        profile.summary
        for manifest in load_all().values()
        if manifest.adapter is not None
        for profile in manifest.adapter.profiles
    }
    texts = _template_messages() | _python_messages() | _command_help()
    return texts | codes | profiles


@pytest.fixture(autouse=True)
def _english() -> Iterator[None]:
    yield
    set_language("en")


def test_every_sentence_has_an_italian_translation() -> None:
    assert _translatable() - set(catalogue("it")) - PRODUCT_NAMES == set()


def test_the_catalogue_holds_no_unused_sentence() -> None:
    assert set(catalogue("it")) - _translatable() == set()


def test_translations_keep_fields_and_markup() -> None:
    def parts(text: str) -> list[str]:
        return sorted(re.findall(r"%\(\w+\)s|%%|<[^>]+>", text))

    for english, italian in catalogue("it").items():
        assert italian.strip(), english
        assert parts(english) == parts(italian), english


def test_the_catalogue_file_is_sorted_and_has_no_duplicate() -> None:
    text = (SOURCE / "locales" / "it.json").read_text(encoding="utf-8")
    keys = [key for key, _ in json.loads(text, object_pairs_hook=list)]
    assert keys == sorted(set(keys))


@pytest.mark.parametrize("path", TEMPLATES, ids=lambda path: path.stem)
def test_templates_hold_no_fixed_sentence(path: Path) -> None:
    """Text a reader sees must go through the catalogue."""
    visible = path.read_text(encoding="utf-8")
    for pattern in (
        r"\{#.*?#\}",
        r"\{% trans.*?\{% endtrans %\}",
        r"\{%.*?%\}",
        r"\{\{.*?\}\}",
        r'<form class="inline language".*?</form>',  # each language names itself
        r"<code.*?</code>",
    ):
        visible = re.sub(pattern, " ", visible, flags=re.DOTALL)
    attributes = re.findall(r'(?:aria-label|title|alt|data-\w+)="([^"]*)"', visible)
    # A placeholder may only show a sample value, such as an identifier or an address.
    samples = re.findall(r'placeholder="([^"]*)"', visible)
    phrases = {sample for sample in samples if re.search(r"[A-Za-z]{2,},? [a-z]{2,}", sample)}
    assert phrases <= {"json, markdown"}  # the codes that field accepts
    words = " ".join([re.sub(r"<[^>]*>", " ", visible), *attributes])
    allowed = {"Olympus", "Security", "Markdown", "HTML", "JSON", "CSV", "PDF", "SARIF"}
    allowed |= {"UTF", "ATT", "CK", "olympus", "custody", "v"}
    left = set(re.findall(r"[A-Za-z]{2,}", html.unescape(words))) - allowed
    assert left == set()


@pytest.mark.parametrize("path", TEMPLATES, ids=lambda path: path.stem)
def test_templates_translate_only_their_own_sentences(path: Path) -> None:
    """``_()`` trusts its text as markup, so a variable there would be an injection."""
    tree = _environment().parse(path.read_text(encoding="utf-8"))
    for call in tree.find_all(nodes.Call):
        if isinstance(call.node, nodes.Name) and call.node.name in {"_", "gettext"}:
            assert isinstance(call.args[0], nodes.Const), f"{path.name}:{call.lineno}"


def test_a_message_is_english_text_until_an_interface_translates_it() -> None:
    message = msg("Scope rejected: %(detail)s", detail=msg("registered scope not found"))

    assert message == "Scope rejected: registered scope not found"
    assert json.dumps({"detail": message}) == (
        '{"detail": "Scope rejected: registered scope not found"}'
    )
    assert tr(message, "it") == "Ambito rifiutato: ambito registrato non trovato"
    assert tr(pickle.loads(pickle.dumps(message)), "it") == tr(message, "it")  # noqa: S301
    assert tr(msg("not in the catalogue"), "it") == "not in the catalogue"
    with use_language("it"):
        assert tr("Jobs") == "Job"
    assert tr("Jobs") == "Jobs"
    assert tr("Jobs", "de") == "Jobs"


def test_hostile_values_stay_escaped_in_both_languages() -> None:
    env = _environment(
        {
            "page": "{{ message }}{% trans who=name %}Signed in as"
            " <strong>{{ who }}</strong>{% endtrans %}{{ name | t }}"
        }
    )
    hostile = "<script>%(x)s"
    message = msg("Scope rejected: %(detail)s", detail=hostile)
    for language in ("en", "it"):
        with use_language(language):
            page = env.get_template("page").render(message=message, name=hostile)
        assert "<script>" not in page
        assert page.count("&lt;script&gt;%(x)s") == 3


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        ("it-IT,it;q=0.9,en;q=0.8", "it"),
        ("en-GB,en;q=0.9,it;q=0.8", "en"),
        ("fr-FR,fr;q=0.9,it;q=0.5", "it"),
        ("de", "en"),
        ("it;q=0", "en"),
        ("it;q=wrong", "en"),
        ("it;q=nan", "en"),
        ("", "en"),
    ],
)
def test_the_browser_preference_selects_the_language(header: str, expected: str) -> None:
    assert negotiate_language(header) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("/findings?text=a%20b", "/findings?text=a%20b"),
        ("//evil.example", "/"),
        ("/\\evil.example", "/"),
        ("https://evil.example", "/"),
        ("/jobs\r\nSet-Cookie: a=b", "/"),
        ("/\t/evil.example", "/"),
        ("", "/"),
    ],
)
def test_a_language_change_returns_only_to_this_site(value: str, expected: str) -> None:
    assert local_path(value) == expected
