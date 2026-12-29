"""Command-line interface for authorized Helios surface discovery."""

from __future__ import annotations

import json
from pathlib import Path

import typer

from olympus.core.coverage import classify_run_status, exit_code_for, summarize
from olympus.core.execution import (
    AuthorizationRequiredError,
    CancellationRequested,
    ExecutionPolicyError,
    safe_terminal_text,
)
from olympus.core.exit_codes import ExitCode
from olympus.core.fileio import atomic_write_text, read_regular_text
from olympus.core.i18n import say
from olympus.core.paths import audit_log_path, output_path
from olympus.helios.application import SurfaceScanRequest, SurfaceScanService
from olympus.helios.attack_path import (
    AttackPathScopeError,
    DirectoryCollector,
    assess_attack_paths,
    load_scope,
)
from olympus.helios.export import export_scan_result
from olympus.helios.scanner import SocketConnector
from olympus.helios.scope import OutOfScopeError, ScopeError

app = typer.Typer(help="Helios — authorized network attack-surface mapper.", no_args_is_help=True)
DEFAULT_SCOPE = Path("examples/input/helios-scope.json")
DEFAULT_LOG = audit_log_path("helios-blocked.log")
DEFAULT_OUTPUT = output_path("helios-findings.json")


@app.command()
def scan(
    target: str,
    ports: str = typer.Option("80,443", "--ports"),
    scope: Path = typer.Option(DEFAULT_SCOPE, "--scope"),
    log: Path = typer.Option(DEFAULT_LOG, "--log"),
    asset_id: str = typer.Option(
        "AST-HELIOS-00001", "--asset-id", help="core.Asset id to attach findings to."
    ),
    output: Path = typer.Option(DEFAULT_OUTPUT, "--output"),
    timeout: float = typer.Option(1.0, "--timeout", help="Per-port TCP connect timeout."),
    deadline: float | None = typer.Option(
        None, "--deadline", help="Overall budget for the whole scan, in seconds."
    ),
    concurrency: int = typer.Option(
        1, "--concurrency", help="How many ports to probe in parallel (1-64)."
    ),
    banner: bool = typer.Option(
        False,
        "--banner",
        help="Read (never send) the greeting of services that speak first, to identify them.",
    ),
    i_am_authorized: bool = typer.Option(
        False, "--i-am-authorized", help="Confirm documented authorization for this live scan."
    ),
) -> None:
    """Perform bounded TCP discovery only after scope authorization.

    Exits ``0`` when every port answered and nothing was found, ``1`` on
    findings, ``5`` when some ports could not be answered, and ``6`` when none
    could — a scan that lost coverage never reports as clean.
    """
    try:
        requested_ports = [int(port) for port in ports.split(",")]
        outcome = SurfaceScanService(SocketConnector(read_banner=banner)).run(
            SurfaceScanRequest(
                target=target,
                ports=tuple(requested_ports),
                scope_path=scope,
                audit_log_path=log,
                asset_id=asset_id,
                authorized=i_am_authorized,
                timeout_seconds=timeout,
                deadline_seconds=deadline,
                max_concurrency=concurrency,
            )
        )
    except AuthorizationRequiredError as exc:
        typer.echo(say("helios: explicit authorization confirmation is required"), err=True)
        raise typer.Exit(code=ExitCode.NOT_AUTHORIZED) from exc
    except ScopeError as exc:
        typer.echo(say("helios: scope error: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    except OutOfScopeError as exc:
        typer.echo(say("helios: blocked, out of scope: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.OUT_OF_SCOPE) from exc
    except CancellationRequested as exc:
        typer.echo(say("helios: scan cancelled"), err=True)
        raise typer.Exit(code=ExitCode.CANCELLED) from exc
    except (ValueError, ExecutionPolicyError) as exc:
        typer.echo(say("helios: invalid scan request: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc

    export_scan_result(
        list(outcome.observations),
        list(outcome.findings),
        output,
        status=outcome.status,
        coverage=outcome.coverage,
    )
    typer.echo(
        say(
            "helios: exported %(observations)s observation(s) and %(findings)s "
            "finding(s) to %(output)s",
            observations=len(outcome.observations),
            findings=len(outcome.findings),
            output=output,
        )
    )
    typer.echo(
        say(
            "helios: %(summarize)s",
            summarize=summarize(outcome.status, outcome.coverage, len(outcome.findings)),
        ),
        err=True,
    )
    raise typer.Exit(code=exit_code_for(outcome.status))


DEFAULT_AD_SCOPE = Path("examples/input/helios-ad-scope.json")


class _SnapshotCollector:
    """A collector that replays one already-collected directory snapshot.

    Live collection against a lab directory (SharpHound / Impacket / NetExec)
    is the operator's step; its JSON export is fed here through the same
    :class:`~olympus.helios.attack_path.DirectoryCollector` port the live
    adapter implements, so the analysis path is identical.
    """

    def __init__(self, payload: str) -> None:
        self._payload = payload

    def collect(self) -> str:
        return self._payload


@app.command(name="attack-path")
def attack_path(
    snapshot: Path = typer.Option(
        ..., "--input", help="Collected directory snapshot JSON (SharpHound-style)."
    ),
    scope: Path = typer.Option(
        DEFAULT_AD_SCOPE, "--scope", help="Authorized AD attack-path scope JSON file."
    ),
    authorized: bool = typer.Option(
        False,
        "--i-am-authorized",
        help="Confirm documented authorization to analyse this directory.",
    ),
    output: Path | None = typer.Option(
        None, "--output", help="Write the path manifest to this file (0600)."
    ),
) -> None:
    """Analyse an authorized Active Directory snapshot for attack paths (BloodHound-style).

    Scope-gated and offline: only principals inside the scope's AD domains are
    analysed, no secret material is read, and the shortest escalation route from
    each owned foothold to each high-value target is reported with a remediation
    hint. A found path exits with the findings code.
    """
    try:
        scope_text = read_regular_text(scope, max_bytes=1_000_000, label="scope")
        parsed_scope = load_scope(scope_text)
        snapshot_text = read_regular_text(snapshot, max_bytes=50_000_000, label="snapshot")
    except (OSError, AttackPathScopeError) as exc:
        typer.echo(
            safe_terminal_text(say("helios: attack-path scope error: %(exc)s", exc=str(exc))),
            err=True,
        )
        raise typer.Exit(code=ExitCode.USAGE) from exc

    collector: DirectoryCollector = _SnapshotCollector(snapshot_text)
    try:
        run = assess_attack_paths(parsed_scope, collector=collector, authorized=authorized)
    except AuthorizationRequiredError as exc:
        typer.echo(safe_terminal_text(say("helios: attack-path: %(exc)s", exc=str(exc))), err=True)
        raise typer.Exit(code=ExitCode.NOT_AUTHORIZED) from exc
    except AttackPathScopeError as exc:
        typer.echo(safe_terminal_text(say("helios: attack-path: %(exc)s", exc=str(exc))), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc

    manifest = run.manifest()
    rendered = json.dumps(manifest, indent=2, sort_keys=True)
    if output is not None:
        atomic_write_text(output, rendered, mode=0o600)
        typer.echo(
            say("helios: wrote attack-path manifest to %(output)s", output=str(output)), err=True
        )
    else:
        typer.echo(rendered)

    for source, message in run.errors:
        typer.echo(
            safe_terminal_text(
                say(
                    "helios: attack-path %(source)s failed: %(error)s",
                    source=source,
                    error=message,
                )
            ),
            err=True,
        )
    typer.echo(
        safe_terminal_text(
            say(
                "helios: %(total)s attack path(s), %(critical)s critical, "
                "%(principals)s principal(s) in scope",
                total=run.total,
                critical=run.critical,
                principals=run.principals_in_scope,
            )
        ),
        err=True,
    )
    all_failed = bool(run.errors) and run.total == 0
    status = classify_run_status(
        run.total, partial=bool(run.errors) and not all_failed, failed=all_failed
    )
    raise typer.Exit(code=exit_code_for(status))
