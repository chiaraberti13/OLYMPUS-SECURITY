"""The command line speaks English or Italian; what programs read never changes (I18N-2)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from typer import rich_utils

from olympus.cli_language import LANGUAGE_VARIABLE, TYPER_SENTENCES, command_language, usage_error
from olympus.core.i18n import msg, tr, use_language

ENVIRONMENT = {
    key: value
    for key, value in os.environ.items()
    if not key.startswith("OLYMPUS_") and key not in {"FORCE_COLOR", "GITHUB_ACTIONS"}
} | {"COLUMNS": "200", "NO_COLOR": "1", "TERM": "dumb", "PYTHONUTF8": "1"}


def _olympus(
    language: str | None, directory: Path, *arguments: str
) -> subprocess.CompletedProcess[str]:
    environment = ENVIRONMENT if language is None else {**ENVIRONMENT, LANGUAGE_VARIABLE: language}
    return subprocess.run(
        [sys.executable, "-m", "olympus.cli", *arguments],
        env=environment,
        cwd=directory,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
        check=False,
    )


def test_help_and_usage_errors_are_italian_on_request(tmp_path: Path) -> None:
    root = _olympus("it", tmp_path, "--help")
    assert root.returncode == 0
    assert "Uso: " in root.stdout
    assert "Comandi" in root.stdout
    assert "Mostra questo messaggio ed esce." in root.stdout
    assert "Argus — OSINT e ricognizione passiva." in root.stdout

    command = _olympus("it", tmp_path, "vulcan", "rank", "--help")
    assert "Tiene solo i finding di questa gravità o superiore." in command.stdout
    assert "--min-severity" in command.stdout

    error = _olympus("it", tmp_path, "themis", "run", "--unknown")
    assert error.returncode == 2
    assert "Opzione inesistente: --unknown" in error.stderr
    assert "themis run --help' per l'aiuto." in error.stderr


@pytest.mark.parametrize("language", [None, "en", "fr", ""])
def test_english_stays_the_default(language: str | None, tmp_path: Path) -> None:
    result = _olympus(language, tmp_path, "scope", "validate", "missing.json")
    assert result.returncode == 2
    assert "scope: missing.json is not valid" in result.stderr


@pytest.mark.parametrize(
    "arguments",
    [
        ("scope", "validate", "missing.json"),
        ("themis", "preview", "nmap", "--target", "203.0.113.9", "--scope", "s.json"),
        (
            *("themis", "preview", "nmap", "--target", "203.0.113.9", "--scope", "s.json"),
            *("--format", "json"),
        ),
        (
            *("themis", "smart-scan", "--objective", "network", "--target", "203.0.113.9"),
            *("--format", "json"),
        ),
        ("engines", "list", "--format", "json"),
        ("catalog",),
        ("themis", "jobs", "show", "missing"),
        ("no-such-tool",),
    ],
)
def test_programs_read_the_same_thing_in_both_languages(
    arguments: tuple[str, ...], tmp_path: Path
) -> None:
    created = _olympus(
        "it", tmp_path, "scope", "init", "themis", "--allow", "203.0.113.0/24", "-o", "s.json"
    )
    assert created.returncode == 0, created.stderr
    english, italian = (_olympus(language, tmp_path, *arguments) for language in ("en", "it"))
    assert italian.returncode == english.returncode
    try:
        document = json.loads(english.stdout)
    except ValueError:
        assert italian.stdout + italian.stderr != english.stdout + english.stderr
    else:
        assert json.loads(italian.stdout) == document


def test_every_known_usage_error_is_translated_and_the_rest_is_kept() -> None:
    with use_language("it"):
        assert (
            usage_error("Invalid value for '--port' / '-p': 70000 is not in the range 1<=x<=65535.")
            == "Valore non valido per '--port' / '-p': 70000 non è nell'intervallo 1<=x<=65535."
        )
        assert usage_error("Missing command.") == "Manca il comando."
        assert usage_error("Something Typer adds later") == "Something Typer adds later"
    # English text goes through unchanged.
    assert usage_error("Missing option '--scope'.") == "Missing option '--scope'."


def test_the_language_ends_with_the_command(monkeypatch: pytest.MonkeyPatch) -> None:
    from typer.main import get_command

    from olympus.cli import app

    def sentences() -> dict[str, object]:
        return {name: getattr(rich_utils, name) for name in TYPER_SENTENCES}

    before, show_error = sentences(), rich_utils.rich_format_error
    # The sentences must stay those of Typer, or the English help would differ from the Italian.
    assert before == {name: str(sentence) for name, sentence in TYPER_SENTENCES.items()}
    monkeypatch.setenv(LANGUAGE_VARIABLE, "it")
    with pytest.raises(RuntimeError), command_language(get_command(app)):
        assert rich_utils.COMMANDS_PANEL_TITLE == "Comandi"
        raise RuntimeError
    assert sentences() == before
    assert rich_utils.rich_format_error is show_error


def test_a_sentence_carried_by_an_exception_is_translated() -> None:
    error = ValueError(msg("no module accepts this file as it is"))
    text = msg("%(file)s is not valid: %(exc)s", file="a.json", exc=error)
    assert str(text) == "a.json is not valid: no module accepts this file as it is"
    assert tr(text, "it") == "a.json non è valido: nessun modulo accetta questo file così com'è"
