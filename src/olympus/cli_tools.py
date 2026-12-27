"""The tools of the root command, imported only when one of them is used (``PERF-2``).

``olympus --help`` needs a name and a sentence for each tool, not the tool. The sentence is
repeated here; a test compares it with the help of the real command.
"""

from __future__ import annotations

from collections.abc import Iterator, MutableMapping
from contextlib import contextmanager
from importlib import import_module
from typing import Any

import typer
from typer.core import TyperGroup

from olympus.cli_language import command_language, translate_command

#: Name -> (``module:attribute`` of its Typer application, first line of its help).
TOOLS: dict[str, tuple[str, str]] = {
    "engagement": (
        "olympus.engagements.cli:app",
        "Engagements — the top-level assessment container.",
    ),
    "scope": (
        "olympus.scopes.cli:app",
        "Create and check the file that says which targets you may test.",
    ),
    "argus": ("olympus.argus.cli:app", "Argus — OSINT & passive recon."),
    "athena": ("olympus.athena.cli:app", "Athena — assessment orchestration."),
    "helios": ("olympus.helios.cli:app", "Helios — authorized network attack-surface mapper."),
    "artemis": ("olympus.artemis.cli:app", "Artemis — authorized web reconnaissance."),
    "proteus": (
        "olympus.proteus.cli:app",
        "Proteus — Authorized phishing simulation (training only).",
    ),
    "hermes": ("olympus.hermes.cli:app", "Hermes — secret and configuration scanner."),
    "nemesis": (
        "olympus.nemesis.cli:app",
        "Nemesis — offline auditor of weak, default and reused credentials (no network).",
    ),
    "apollo": ("olympus.apollo.cli:app", "Apollo — detection engineering and testing."),
    "minerva": ("olympus.minerva.cli:app", "Minerva — incident response and DFIR."),
    "vulcan": ("olympus.vulcan.cli:app", "Vulcan — Findings aggregation & report engine."),
    "metis": (
        "olympus.metis.cli:app",
        "Deterministic planning, capability routing and CTI casework.",
    ),
    "themis": (
        "olympus.integrations.cli:themis_app",
        "Themis — Olympus vulnerability-assessment & scanner-orchestration platform.",
    ),
    "engines": (
        "olympus.engines.cli:app",
        "External scanner engines: pins, presence, updates and install commands. Never a target.",
    ),
}

#: Commands that a function adds to the application given to it.
COMMANDS: dict[str, tuple[str, str]] = {
    "aegis": (
        "olympus.integrations.cli:register_aegis_shim",
        "[DEPRECATED] Alias for 'olympus themis' — forwards all arguments.",
    ),
    "vap": (
        "olympus.integrations.cli:register_vap_shim",
        "[DEPRECATED] Alias for 'olympus themis' — forwards all arguments.",
    ),
    "doctor": (
        "olympus.integrations.cli:register_doctor",
        "Diagnose the Olympus environment (binaries, services, deps).",
    ),
}


def _load(name: str) -> Any:
    """Import one tool and build its real command."""
    path, _ = TOOLS.get(name) or COMMANDS[name]
    module, _, attribute = path.partition(":")
    found = getattr(import_module(module), attribute)
    parent = typer.Typer()
    if name in TOOLS:
        parent.add_typer(found, name=name)
    else:
        found(parent)
    return translate_command(typer.main.get_group(parent).commands[name])


class _Commands(MutableMapping[str, Any]):
    """The commands by name; reading a tool replaces its placeholder with the real command."""

    def __init__(self, commands: dict[str, Any]) -> None:
        self.known = dict(commands)
        self.waiting = {*TOOLS, *COMMANDS}

    def __getitem__(self, name: str) -> Any:
        if name in self.known and name in self.waiting:
            self.known[name] = _load(name)
            self.waiting.discard(name)
        return self.known[name]

    def __setitem__(self, name: str, command: Any) -> None:
        self.waiting.discard(name)
        self.known[name] = command

    def __delitem__(self, name: str) -> None:
        del self.known[name]

    def __iter__(self) -> Iterator[str]:
        return iter(self.known)

    def __len__(self) -> int:
        return len(self.known)


class RootGroup(TyperGroup):
    """The root command: it lists every tool and imports only the one that is used."""

    def __init__(self, **options: Any) -> None:
        super().__init__(**options)
        self.commands: MutableMapping[str, Any] = _Commands(dict(self.commands))
        self._listing = False

    def main(self, *args: Any, **options: Any) -> Any:
        with command_language(self):
            return super().main(*args, **options)

    @contextmanager
    def _names_only(self) -> Iterator[None]:
        self._listing = True
        try:
            yield
        finally:
            self._listing = False

    def get_command(self, ctx: Any, cmd_name: str) -> Any:
        if self._listing and isinstance(self.commands, _Commands):
            return self.commands.known.get(cmd_name)
        return self.commands.get(cmd_name)

    def list_commands(self, ctx: Any) -> list[str]:
        return list(self.commands)

    def format_help(self, ctx: Any, formatter: Any) -> None:
        with self._names_only():
            super().format_help(ctx, formatter)

    def shell_complete(self, ctx: Any, incomplete: str) -> Any:
        with self._names_only():
            return super().shell_complete(ctx, incomplete)


def add_tools(app: typer.Typer) -> None:
    """Register a placeholder, with name and help, for every tool."""
    for name, (_, help_text) in TOOLS.items():
        app.add_typer(typer.Typer(help=help_text), name=name)
    for name, (_, help_text) in COMMANDS.items():
        app.command(name, help=help_text)(_placeholder)


def _placeholder() -> None:  # pragma: no cover - replaced before it can run
    raise RuntimeError("placeholder command")
