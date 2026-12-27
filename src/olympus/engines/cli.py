"""``olympus engines`` - what engines Olympus drives, and whether they are really here."""

from __future__ import annotations

import json
from pathlib import Path

import typer

from olympus.core.execution import safe_terminal_text
from olympus.core.exit_codes import ExitCode
from olympus.core.fileio import read_regular_text
from olympus.core.i18n import say, tr
from olympus.core.output import OutputFormat, render_table
from olympus.engines.commands import UnknownCommandError, require_known
from olympus.engines.doctor import (
    build_report,
    check_all,
    verdict,
)
from olympus.engines.host import system_environment
from olympus.engines.listing import build_list_report
from olympus.engines.loader import ManifestError
from olympus.engines.preflight import UnknownEngineError, build_preflight_report, preflight

_MAX_PUBLIC_KEY_BYTES = 16 * 1024

app = typer.Typer(
    help="External scanner engines: pins, presence, updates and install commands. Never a target.",
    no_args_is_help=True,
)


@app.command("list")
def engines_list(
    output_format: OutputFormat = typer.Option(
        OutputFormat.TABLE, "--format", help="table or json."
    ),
) -> None:
    """List every engine Olympus knows: maturity, pin, whether it must be present."""
    try:
        report = build_list_report()
    except ManifestError as exc:
        typer.echo(say("olympus: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.FAILED) from exc
    if output_format is OutputFormat.JSON:
        typer.echo(json.dumps(report.model_dump(mode="json"), indent=2, sort_keys=True))
        return
    columns = ["engine", "category", "maturity", "mandatory", "distribution", "pin", "adapter"]
    table = [
        [
            entry.engine,
            entry.category,
            entry.maturity,
            "yes" if entry.mandatory else "-",
            entry.distribution,
            f"{entry.pinned_version or '-'}" + (f" @ {entry.commit[:7]}" if entry.commit else ""),
            "yes" if entry.adapter else "no",
        ]
        for entry in report.engines
    ]
    typer.echo(
        render_table(columns, table, title=say("%(engines)s engines", engines=len(report.engines)))
    )


@app.command("doctor")
def engines_doctor(
    engine: list[str] = typer.Option([], "--engine", help="Check only this engine. Repeatable."),
    strict: bool = typer.Option(
        False,
        "--strict",
        help="Also require every engine the scanner image ships, not only the mandatory ones.",
    ),
    output_format: OutputFormat = typer.Option(
        OutputFormat.TABLE, "--format", help="table or json."
    ),
) -> None:
    """Check the host against the manifests; print the exact install command for any gap.

    Exit 0 when every mandatory engine is present at its pin; 8 (engine missing) when one is
    not. With --strict the same applies to every engine the scanner image ships. Optional
    engines that are missing are reported but do not change the exit code.

    Three levels are shown apart: L1 presence (the right engine at its pin), L2 startup (it
    answers here) and L3 real scan (the repository holds signed evidence of an authorized scan
    by this version).
    """
    try:
        environment = system_environment()
        statuses = check_all(environment, tuple(engine), strict=strict)
    except KeyError as exc:
        typer.echo(say("olympus: unknown engine: %(exc)s", exc=exc.args[0]), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    result = verdict(statuses, strict=strict, host=environment.host)
    if output_format is OutputFormat.JSON:
        report = build_report(statuses, result, environment)
        typer.echo(json.dumps(report.model_dump(mode="json"), indent=2, sort_keys=True))
    else:
        rows = [
            [
                status.name,
                status.state.value,
                "yes" if status.mandatory else "-",
                status.levels,
                status.detected_version or tr(status.detail) or "-",
            ]
            for status in statuses
        ]
        columns = ["engine", "state", "mandatory", "levels", "detail"]
        typer.echo(render_table(columns, rows, title=say("engines")))
        for problem in result.host_problems:
            typer.echo(say("HOST: %(problem)s", problem=problem), err=True)
        for status in statuses:
            for note in status.notes:
                typer.echo(
                    say("note: %(status)s: %(note)s", status=status.name, note=note), err=True
                )
            if status.name in result.blocking or (not status.ok and status.install_command):
                label = say("REQUIRED") if status.name in result.blocking else say("optional")
                typer.echo(f"{label}: {status.name}: {tr(status.detail)}", err=True)
                if status.install_command:
                    typer.echo(
                        say(
                            "  install: %(install_command)s", install_command=status.install_command
                        ),
                        err=True,
                    )
    raise typer.Exit(code=result.exit_code)


@app.command("check-updates")
def engines_check_updates(
    engine: list[str] = typer.Option([], "--engine", help="Check only this pin. Repeatable."),
    output_format: OutputFormat = typer.Option(
        OutputFormat.TABLE, "--format", help="table or json."
    ),
) -> None:
    """Compare every pin with its upstream (GitHub, PyPI, RubyGems). Changes nothing.

    Exit 0 when no update is due, 1 when the update policy allows a newer release, 6 when an
    upstream does not answer, or no longer publishes the pinned release at the pinned commit.
    """
    from olympus.engines.updates import check_updates

    try:
        report = check_updates(tuple(engine))
    except KeyError as exc:
        typer.echo(say("olympus: unknown engine: %(exc)s", exc=exc.args[0]), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    if output_format is OutputFormat.JSON:
        typer.echo(json.dumps(report.model_dump(mode="json"), indent=2, sort_keys=True))
    else:
        rows = [
            [
                pin.name,
                pin.pinned or "-",
                pin.latest or "-",
                pin.state.value,
                safe_terminal_text(pin.detail),
            ]
            for pin in report.pins
        ]
        columns = ["pin", "pinned", "newest", "state", "detail"]
        typer.echo(render_table(columns, rows, title=say("engine updates")))
    raise typer.Exit(code=report.exit_code)


@app.command("update")
def engines_update(
    name: str = typer.Argument(..., help="Engine or data dependency, e.g. httpx."),
    to: str = typer.Option(..., "--to", help="Exact release to pin, e.g. v1.13.1."),
    apply: bool = typer.Option(False, "--apply", help="Write the files. Default: show the diff."),
    beyond_policy: bool = typer.Option(
        False,
        "--beyond-policy",
        help="Accept a jump larger than the update policy of the engine allows.",
    ),
    repository: Path = typer.Option(
        Path(), "--repository", help="Olympus source checkout to change."
    ),
) -> None:
    """Prepare a new pin in a source checkout: manifest and scanner image, as one diff.

    The release is looked up upstream first, and a git engine is pinned by its full commit.
    Installs nothing. After --apply, run the checks that the command prints.
    """
    from olympus.engines.updates import UpdateError, UpstreamError, apply_update, plan_update

    root = repository.resolve()
    try:
        plan = plan_update(name, to, root=root, beyond_policy=beyond_policy)
        typer.echo(plan.diff(root), nl=False)
        if apply:
            apply_update(plan)
    except UpstreamError as exc:
        typer.echo(safe_terminal_text(say("olympus: %(exc)s", exc=exc)), err=True)
        raise typer.Exit(code=ExitCode.FAILED) from exc
    except (UpdateError, ManifestError) as exc:
        typer.echo(safe_terminal_text(say("olympus: %(exc)s", exc=exc)), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    if not apply:
        typer.echo(say("Nothing was written. Repeat with --apply to change the files."), err=True)
        return
    typer.echo(
        say(
            "Updated %(name)s: %(old)s -> %(new)s. Now run:", name=name, old=plan.old, new=plan.new
        ),
        err=True,
    )
    typer.echo("  python scripts/generate_engine_inventory.py --write", err=True)
    typer.echo("  pytest tests/unit -k engine", err=True)
    typer.echo(say("To go back: olympus engines update, or restore the files with git."), err=True)


@app.command("preflight")
def engines_preflight(
    engine: list[str] = typer.Option(
        [], "--engine", help="Also require this engine (repeatable), beyond the mandatory set."
    ),
    command: str | None = typer.Option(
        None,
        "--command",
        help="Also require every engine this command needs (e.g. 'themis.run'); unknown → exit 2.",
    ),
    allow_missing: bool = typer.Option(
        False,
        "--allow-missing-engines",
        help="Tolerate a missing OPTIONAL engine (degraded, exit 5); mandatory still blocks.",
    ),
    output_format: OutputFormat = typer.Option(
        OutputFormat.TABLE, "--format", help="table or json."
    ),
) -> None:
    """Fail-closed readiness gate for a planned scan (no network, no target).

    Checks that every engine the run needs — the mandatory engines (nmap, nuclei, httpx),
    any passed with --engine, and any an engine-launching --command requires via its
    manifest's ``required_for_commands`` — is present at its pinned version. Exits 0 when
    all are ready, 8 (engine missing) when one is not, printing the exact install command
    for each gap. With --allow-missing-engines a missing *optional* engine is tolerated as
    degraded (exit 5) instead of blocking; a mandatory engine always blocks (exit 8). Meant
    to be run by an operator, or to gate CI/automation, before a scan.
    """
    try:
        commands = (require_known(command),) if command is not None else ()
    except UnknownCommandError as exc:
        typer.echo(say("olympus: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    try:
        verdict = preflight(
            system_environment(),
            engines=tuple(engine),
            commands=commands,
            allow_missing=allow_missing,
        )
    except UnknownEngineError as exc:
        typer.echo(say("olympus: unknown engine: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    if output_format is OutputFormat.JSON:
        report = build_preflight_report(verdict)
        typer.echo(json.dumps(report.model_dump(mode="json"), indent=2, sort_keys=True))
    else:
        if verdict.blocking:
            typer.echo(
                say(
                    "preflight BLOCKED: %(blocking)s of %(required)s required engine(s) not ready.",
                    blocking=len(verdict.blocking),
                    required=len(verdict.required),
                ),
                err=True,
            )
            for status in verdict.blocking:
                typer.echo(
                    say(
                        "REQUIRED: %(status)s (%(state)s): %(detail)s",
                        status=status.name,
                        state=status.state.value,
                        detail=status.detail,
                    ),
                    err=True,
                )
                if status.install_command:
                    typer.echo(
                        say(
                            "  install: %(install_command)s", install_command=status.install_command
                        ),
                        err=True,
                    )
        elif verdict.degraded:
            typer.echo(
                say(
                    "preflight DEGRADED: %(degraded)s optional engine(s) not ready "
                    "(tolerated via --allow-missing-engines).",
                    degraded=len(verdict.degraded),
                ),
                err=True,
            )
            for status in verdict.degraded:
                typer.echo(
                    say(
                        "OPTIONAL: %(status)s (%(state)s): %(detail)s",
                        status=status.name,
                        state=status.state.value,
                        detail=status.detail,
                    ),
                    err=True,
                )
                if status.install_command:
                    typer.echo(
                        say(
                            "  install: %(install_command)s", install_command=status.install_command
                        ),
                        err=True,
                    )
        else:
            typer.echo(
                say(
                    "preflight OK: %(required)s required engine(s) present.",
                    required=len(verdict.required),
                )
            )
    raise typer.Exit(code=verdict.exit_code)


@app.command("verify-evidence")
def engines_verify_evidence(
    path: Path = typer.Argument(..., help="Signed engine-run evidence JSON to verify."),
    public_key: Path = typer.Option(
        ..., "--public-key", help="Pinned Ed25519 public key used to verify the signature."
    ),
    output_format: OutputFormat = typer.Option(
        OutputFormat.TABLE, "--format", help="table or json."
    ),
) -> None:
    """Verify signed run evidence with the single pinned-key verifier.

    The detached ``PATH.sig`` envelope is never trusted by itself: its embedded
    key must match ``--public-key`` and the signature must cover the canonical
    evidence bytes. Missing, altered or differently-signed evidence fails
    closed with exit 6.
    """
    from olympus.engines.evidence import EvidenceError, verify_evidence

    try:
        trusted_public_key = read_regular_text(
            public_key,
            max_bytes=_MAX_PUBLIC_KEY_BYTES,
            label="evidence verification public key",
        )
        report = verify_evidence(path, public_pem=trusted_public_key)
    except (EvidenceError, OSError, ValueError) as exc:
        typer.echo(
            safe_terminal_text(say("olympus: evidence verification failed: %(exc)s", exc=exc)),
            err=True,
        )
        raise typer.Exit(code=ExitCode.FAILED) from exc
    if output_format is OutputFormat.JSON:
        typer.echo(json.dumps(report.model_dump(mode="json"), indent=2, sort_keys=True))
        return
    evidence = report.evidence
    typer.echo(
        render_table(
            ["valid", "run", "job", "engine", "state", "sha256"],
            [
                [
                    "yes",
                    evidence.run_id,
                    evidence.authorization.job_id or "-",
                    evidence.engine.name,
                    evidence.outcome.state,
                    report.evidence_sha256,
                ]
            ],
            title=say("signed engine-run evidence"),
        )
    )
