"""Recurring scans over the durable queue (``VAL-1``)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

import typer

from olympus.core.execution import safe_terminal_text
from olympus.core.exit_codes import ExitCode
from olympus.core.i18n import msg, say

if TYPE_CHECKING:
    from olympus.themis.schedules import ScheduleStore

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Repeat authorized jobs at an interval. A running worker queues each run when due.",
)

_DATABASE = typer.Option(".olympus/themis-jobs.sqlite3", "--database", "-d")
_ID = typer.Argument(..., help="Schedule id (SCHED-...).")


def _store(database: str) -> ScheduleStore:
    from olympus.themis.persistence import resolve_job_store
    from olympus.themis.schedules import ScheduleStore

    return ScheduleStore(resolve_job_store(database))


def _refuse(error: Exception) -> typer.Exit:
    text = str(error.args[0]) if error.args else str(error)
    typer.echo(safe_terminal_text(say("olympus: %(text)s", text=text)), err=True)
    return typer.Exit(code=ExitCode.USAGE)


def _moment(value: str) -> datetime:
    """A date or a date and time; without an offset it is UTC."""
    parsed = datetime.fromisoformat(value)
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)


@app.command("add")
def schedules_add(
    job: list[str] = typer.Option(
        ..., "--job", help="Job to repeat (repeatable). All must share target, scope and manifest."
    ),
    name: str = typer.Option(..., "--name", help="Short name shown in lists."),
    every_hours: int = typer.Option(
        ..., "--every-hours", min=1, help="Hours between two runs, e.g. 24 or 168."
    ),
    until: str = typer.Option(..., "--until", help="End date (UTC), at most one year away."),
    start: str | None = typer.Option(
        None, "--start", help="First run (UTC). Default: one interval from now."
    ),
    database: str = _DATABASE,
    i_am_authorized: bool = typer.Option(False, "--i-am-authorized"),
) -> None:
    """Repeat one or more jobs until a date. The authorization is checked again at every run."""
    if not i_am_authorized:
        typer.echo(say("olympus: a recurring scan requires --i-am-authorized"), err=True)
        raise typer.Exit(code=ExitCode.NOT_AUTHORIZED)
    try:
        schedule = _store(database).create(
            job,
            name=name,
            every_hours=every_hours,
            starts_at=_moment(start) if start else None,
            ends_at=_moment(until),
        )
    except (KeyError, ValueError) as exc:
        raise _refuse(exc) from exc
    typer.echo(schedule.model_dump_json(indent=2))


@app.command("list")
def schedules_list(database: str = _DATABASE) -> None:
    """List every schedule."""
    typer.echo(_store(database).all().model_dump_json(indent=2))


@app.command("pause")
def schedules_pause(schedule_id: str = _ID, database: str = _DATABASE) -> None:
    """Stop queueing new runs. Jobs already queued are not cancelled."""
    _switch(schedule_id, database, enabled=False)


@app.command("resume")
def schedules_resume(schedule_id: str = _ID, database: str = _DATABASE) -> None:
    """Queue runs again, from the next one due."""
    _switch(schedule_id, database, enabled=True)


def _switch(schedule_id: str, database: str, *, enabled: bool) -> None:
    try:
        changed = _store(database).set_enabled(schedule_id, enabled)
    except KeyError as exc:
        raise _refuse(exc) from exc
    typer.echo(changed.model_dump_json(indent=2))


@app.command("delete")
def schedules_delete(schedule_id: str = _ID, database: str = _DATABASE) -> None:
    """Delete a schedule. Its jobs and their evidence stay."""
    try:
        _store(database).delete(schedule_id)
    except KeyError as exc:
        raise _refuse(exc) from exc
    typer.echo(json.dumps({"deleted": schedule_id}))


@app.command("changes")
def schedules_changes(
    schedule_id: str = _ID,
    database: str = _DATABASE,
    output_format: str = typer.Option("markdown", "--format", help="markdown or json."),
    output: str | None = typer.Option(None, "--output", "-o", help="Write to a file instead."),
) -> None:
    """Compare the complete runs: new, persistent, reappeared and resolved findings.

    Exits with 1 when the latest run is worse, with 5 when fewer than two runs are complete.
    """
    from olympus.core.fileio import atomic_write_text
    from olympus.themis.schedules import compare_runs

    if output_format not in {"markdown", "json"}:
        raise _refuse(ValueError(msg("--format must be markdown or json")))
    store = _store(database)
    try:
        schedule = store.get(schedule_id)
        report = compare_runs(schedule, store.runs(schedule))
    except (KeyError, ValueError) as exc:
        raise _refuse(exc) from exc
    if report is None:
        typer.echo(say("olympus: at least two complete runs are needed for a comparison"), err=True)
        raise typer.Exit(code=ExitCode.PARTIAL)
    text = (
        json.dumps(report.to_dict(), indent=2) + "\n"
        if output_format == "json"
        else report.render_markdown()
    )
    if output:
        atomic_write_text(Path(output), text)
    else:
        typer.echo(text, nl=False)
    if report.has_regression:
        raise typer.Exit(code=ExitCode.FINDINGS)
