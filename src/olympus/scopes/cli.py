"""``olympus scope``: write and check the file that authorizes targets."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import typer

from olympus.core.execution import safe_terminal_text
from olympus.core.exit_codes import ExitCode
from olympus.core.fileio import UnsafeWriteTarget, atomic_write_text
from olympus.core.output import OutputFormat, render
from olympus.scopes.documents import (
    KINDS,
    ScopeDocumentError,
    ScopeKind,
    build,
    example_command,
    matching_kinds,
    validate,
)

app = typer.Typer(
    help="Create and check the file that says which targets you may test.",
    no_args_is_help=True,
)


def _fail(message: str, *hints: str) -> typer.Exit:
    typer.echo(safe_terminal_text(f"scope: {message}"), err=True)
    for hint in hints:
        typer.echo(safe_terminal_text(f"scope: {hint}"), err=True)
    return typer.Exit(code=ExitCode.USAGE)


def _kind(name: str) -> ScopeKind:
    kind = KINDS.get(name)
    if kind is None:
        raise _fail(f"unknown module '{name}'", f"choose one of: {', '.join(KINDS)}")
    return kind


@app.command("init")
def init_scope(
    module: str = typer.Argument(..., help="Module the file is for; see 'olympus scope list'."),
    allow: list[str] = typer.Option(
        [], "--allow", "-a", help="Target you are authorized to test; repeatable."
    ),
    exclude: list[str] = typer.Option(
        [], "--exclude", "-x", help="Target to leave out even if allowed; repeatable."
    ),
    port: list[int] = typer.Option(
        [], "--port", min=1, max=65_535, help="Port Helios may probe; repeatable."
    ),
    engagement: str = typer.Option(
        "", "--engagement", "-e", help="Name of the engagement (default: today's date)."
    ),
    output: Path = typer.Option(Path("scope.json"), "--output", "-o"),
    force: bool = typer.Option(False, "--force", help="Replace an existing file."),
) -> None:
    """Write a scope file for one module. It is checked before being saved.

    List only targets you own or have written permission to test: this file
    records an authorization, it does not grant one.
    """
    kind = _kind(module)
    name = engagement.strip() or f"engagement-{datetime.now(UTC).date().isoformat()}"
    try:
        content = build(kind, engagement=name, allow=allow, exclude=exclude, ports=port)
    except ScopeDocumentError as exc:
        raise _fail(str(exc), f"example: {example_command(kind)}") from exc
    try:
        atomic_write_text(output, content, overwrite=force)
    except (UnsafeWriteTarget, FileExistsError) as exc:
        raise _fail(
            f"{output} was not written: {exc}",
            "use --output for another name, or --force to replace it",
        ) from exc
    except OSError as exc:
        raise _fail(f"{output} could not be written: {exc}") from exc
    typer.echo(safe_terminal_text(f"Created {output} for: {kind.commands}"))
    if kind.note:
        typer.echo(kind.note)


@app.command("validate")
def validate_scope(
    file: Path = typer.Argument(..., help="Scope file to check."),
    module: str = typer.Option(
        "", "--for", help="Check it for this module; otherwise find which modules accept it."
    ),
    output_format: OutputFormat = typer.Option(OutputFormat.TABLE, "--format"),
) -> None:
    """Check a scope file offline, using the same reader that enforces it."""
    try:
        if module:
            kind = _kind(module)
            validate(file, kind)
            kinds = [kind]
        else:
            kinds = matching_kinds(file)
            if not kinds:
                raise ScopeDocumentError("no module accepts this file as it is")
    except ScopeDocumentError as exc:
        hint = (
            f"example: {example_command(KINDS[module])}"
            if module
            else "for the exact reason, name the module: olympus scope validate FILE --for argus"
        )
        raise _fail(f"{file} is not valid: {exc}", hint) from exc
    if output_format is OutputFormat.JSON:
        typer.echo(json.dumps({"status": "valid", "modules": [kind.name for kind in kinds]}))
        return
    typer.echo(safe_terminal_text(f"{file} is valid for:"))
    for kind in kinds:
        typer.echo(f"  {kind.name}: {kind.commands}")


@app.command("list")
def list_scopes(
    output_format: OutputFormat = typer.Option(OutputFormat.TABLE, "--format"),
) -> None:
    """Show which file each module needs, with a working example."""
    records: list[dict[str, object]] = [
        {"module": kind.name, "used_by": kind.commands, "example": example_command(kind)}
        for kind in KINDS.values()
    ]
    typer.echo(render(records, ["module", "used_by", "example"], output_format))
