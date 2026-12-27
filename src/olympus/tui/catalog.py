"""Tool and command catalogue used by the Olympus terminal interface."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass

import click

from olympus.core.i18n import msg


@dataclass(frozen=True)
class ToolSpec:
    command: str
    title: str
    category: str
    description: str


@dataclass(frozen=True)
class CommandSpec:
    path: tuple[str, ...]
    title: str
    description: str
    usage: str


TOOLS: tuple[ToolSpec, ...] = (
    ToolSpec(
        "argus", "Argus", msg("RECON"), msg("OSINT, asset discovery and passive reconnaissance.")
    ),
    ToolSpec(
        "athena", "Athena", msg("ASSESS"), msg("Assessment planning, orchestration and lifecycle.")
    ),
    ToolSpec(
        "helios",
        "Helios",
        msg("ASSESS"),
        msg("Scoped network attack-surface mapping."),
    ),
    ToolSpec(
        "artemis",
        "Artemis",
        msg("ASSESS"),
        msg("Authorized web-application assessment."),
    ),
    ToolSpec(
        "themis", "Themis", msg("ENGINES"), msg("Specialist-engine readiness, jobs and execution.")
    ),
    ToolSpec(
        "engines",
        msg("Engines"),
        msg("PLATFORM"),
        msg("Pinned external-engine inventory, diagnostics and fail-closed preflight."),
    ),
    ToolSpec(
        "hermes", "Hermes", msg("DEFEND"), msg("Secret and sensitive-data scanning with SARIF.")
    ),
    ToolSpec(
        "apollo", "Apollo", msg("DEFEND"), msg("Detection rules over normalized security events.")
    ),
    ToolSpec(
        "minerva",
        "Minerva",
        msg("RESPOND"),
        msg("Incident triage and chain of custody."),
    ),
    ToolSpec(
        "vulcan",
        "Vulcan",
        msg("REPORT"),
        msg("Finding aggregation, ranking and reporting."),
    ),
    ToolSpec(
        "metis", "Metis", msg("INTEL"), msg("CTI cases, IOC correlation and engagement plans.")
    ),
    ToolSpec(
        "proteus",
        "Proteus",
        msg("EXERCISE"),
        msg("Authorized social-engineering campaign modelling."),
    ),
    ToolSpec(
        "core",
        "Core",
        msg("PLATFORM"),
        msg("Shared, versioned data-contract utilities."),
    ),
)


def commands_for(root: click.Group, tool: ToolSpec) -> tuple[CommandSpec, ...]:
    """Return every executable leaf below one Olympus tool."""
    command = root.commands.get(tool.command)
    if command is None:
        return ()
    return tuple(_walk(command, (tool.command,)))


def _walk(command: click.Command, path: tuple[str, ...]) -> Iterator[CommandSpec]:
    children: dict[str, click.Command] | None = getattr(command, "commands", None)
    if children:
        for name, child in sorted(children.items()):
            if child.hidden:
                continue
            yield from _walk(child, (*path, name))
        return
    context = click.Context(command, info_name=" ".join(path))
    usage = command.get_usage(context).strip()
    description = command.help or command.short_help or msg("No description available.")
    yield CommandSpec(
        path=path,
        title=" / ".join(path[1:]) if len(path) > 1 else path[0],
        description=" ".join(description.split()),
        usage=usage,
    )
