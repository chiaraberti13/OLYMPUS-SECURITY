"""The root command starts without importing the tools it lists (``PERF-2``)."""

from __future__ import annotations

import json
import subprocess
import sys
from typing import Any, cast

import pytest
from typer.main import get_command

from olympus.cli import app
from olympus.cli_tools import COMMANDS, TOOLS

pytestmark = pytest.mark.unit

_PROBE = """
import contextlib, io, json, sys
from olympus.cli import app
sys.argv = ["olympus", *json.loads(sys.argv[1])]
with contextlib.redirect_stdout(io.StringIO()), contextlib.suppress(SystemExit):
    app()
print(json.dumps(sorted(sys.modules)))
"""


def _modules_after(*arguments: str) -> set[str]:
    done = subprocess.run(
        [sys.executable, "-c", _PROBE, json.dumps(arguments)],
        capture_output=True,
        text=True,
        check=True,
    )
    return set(json.loads(done.stdout))


def _packages(modules: set[str]) -> set[str]:
    return {name.split(".")[1] for name in modules if name.startswith("olympus.")}


def test_help_and_version_import_no_tool() -> None:
    for arguments in (["--help"], ["version"]):
        modules = _modules_after(*arguments)
        assert _packages(modules) <= {"cli", "cli_language", "cli_tools", "core"}, _packages(
            modules
        )
        assert not {"phonenumbers", "dns", "fastapi", "textual", "sqlite3"} & modules


def test_a_tool_does_not_import_the_unrelated_ones() -> None:
    modules = _modules_after("hermes", "--help")
    assert "hermes" in _packages(modules)
    assert not {"argus", "themis", "apollo", "minerva"} & _packages(modules)
    # The area codes of the whole world are read only to analyze a number.
    assert "phonenumbers.geocoder" not in _modules_after("argus", "--help")


def test_the_listed_help_is_the_help_of_each_tool() -> None:
    commands = cast(Any, get_command(app)).commands
    for name, (_, text) in {**TOOLS, **COMMANDS}.items():
        assert commands[name].help == text, name
        assert commands[name].name == name
