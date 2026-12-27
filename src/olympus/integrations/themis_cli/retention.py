"""Retention of logs, artefacts and jobs."""

from __future__ import annotations

import json
from pathlib import Path

import typer

from olympus.core.exit_codes import ExitCode
from olympus.core.i18n import say

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Retention and best-effort secure deletion of logs, artefacts and jobs.",
)


@app.command("prune")
def themis_retention_prune(
    directory: str = typer.Argument(..., help="Directory of artefacts to bound."),
    pattern: str = typer.Option("*", "--pattern", help="Filename glob within that directory."),
    older_than_days: int | None = typer.Option(
        None, "--older-than-days", min=0, max=3_650, help="Delete artefacts older than this."
    ),
    max_files: int | None = typer.Option(
        None, "--max-files", min=0, max=10_000, help="Keep at most this many, oldest deleted."
    ),
    max_bytes: int | None = typer.Option(
        None, "--max-bytes", min=0, help="Keep at most this many bytes, oldest deleted."
    ),
    insecure: bool = typer.Option(
        False, "--no-overwrite", help="Unlink without overwriting the contents first."
    ),
    dry_run: bool = typer.Option(False, "--dry-run"),
) -> None:
    """Enforce an age/count/size budget over an artefact directory."""

    from olympus.core.retention import RetentionError, RetentionPolicy, prune_paths

    try:
        report = prune_paths(
            Path(directory),
            policy=RetentionPolicy(
                max_age_days=older_than_days,
                max_files=max_files,
                max_total_bytes=max_bytes,
                secure=not insecure,
            ),
            pattern=pattern,
            dry_run=dry_run,
        )
    except RetentionError as exc:
        typer.echo(say("olympus: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    typer.echo(json.dumps(report.to_dict(), indent=2, sort_keys=True))


@app.command("rotate-log")
def themis_retention_rotate_log(
    path: str = typer.Argument(..., help="Append-only log to roll over."),
    max_bytes: int = typer.Option(50_000_000, "--max-bytes", min=1),
    keep: int = typer.Option(5, "--keep", min=0, max=100, help="Generations to retain."),
    insecure: bool = typer.Option(False, "--no-overwrite"),
) -> None:
    """Roll an audit log once it passes a size budget, securely dropping the oldest."""

    from olympus.core.retention import RetentionError, rotate_log

    try:
        report = rotate_log(Path(path), max_bytes=max_bytes, keep=keep, secure=not insecure)
    except RetentionError as exc:
        typer.echo(say("olympus: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    typer.echo(json.dumps(report.to_dict(), indent=2, sort_keys=True))
