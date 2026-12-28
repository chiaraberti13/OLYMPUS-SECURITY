"""Olympus CLI surface for specialist-engine integrations.

* ``olympus themis`` owns native execution, capability readiness, durable jobs,
  authenticated API/web services, schema migrations and workers.
* ``olympus vap`` is a deprecated alias that forwards to ``olympus themis``.

Optional web dependencies are imported lazily; missing dependencies, services,
or external scanner binaries fail gracefully with actionable guidance and are
never reported as working.
"""

from __future__ import annotations

import typer

from olympus.core.diagnostics import (
    Report,
    check_binary,
    check_python_module,
    check_writable_dir,
)
from olympus.core.exit_codes import normalize_exit_code
from olympus.core.i18n import say
from olympus.integrations import scanners as scanner_registry
from olympus.integrations.themis_cli import (
    api_scan,
    catalogue,
    environment,
    identities,
    jobs,
    legacy,
    retention,
    run,
    schedules,
    scope_files,
    services,
    workers,
)
from olympus.integrations.themis_cli.common import emit_report, report_flag

themis_app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Themis — Olympus vulnerability-assessment & scanner-orchestration platform.",
)
for _area in (services, legacy, workers, catalogue, environment, run, api_scan):
    themis_app.add_typer(_area.app)
themis_app.add_typer(jobs.app, name="jobs")
themis_app.add_typer(identities.app, name="identities")
themis_app.add_typer(scope_files.app, name="scope")
themis_app.add_typer(retention.app, name="retention")
themis_app.add_typer(schedules.app, name="schedules")


def register_vap_shim(parent: typer.Typer) -> None:
    """Register a deprecated ``vap`` passthrough that forwards to ``themis``.

    Planned removal: the ``vap`` alias will be removed in a future release. Use
    ``olympus themis`` instead.
    """

    @parent.command(
        "vap",
        context_settings={
            "allow_extra_args": True,
            "ignore_unknown_options": True,
            "help_option_names": [],
        },
        help="[DEPRECATED] Alias for 'olympus themis' — forwards all arguments.",
    )
    def _vap(ctx: typer.Context) -> None:
        from typer.main import get_command

        typer.echo(
            say(
                "olympus: 'olympus vap' is deprecated and will be removed in a future "
                "release; use 'olympus themis' instead."
            ),
            err=True,
        )
        command = get_command(themis_app)
        try:
            command.main(args=list(ctx.args), prog_name="olympus themis", standalone_mode=False)
        except SystemExit as exc:  # pragma: no cover - click may raise SystemExit
            raw_code = exc.code if isinstance(exc.code, int) else None
            raise typer.Exit(code=normalize_exit_code(raw_code)) from exc


def register_aegis_shim(parent: typer.Typer) -> None:
    """Register a deprecated ``aegis`` passthrough that forwards to ``themis``.

    The AEGIS subsystem was renamed to Themis (ROADMAP ``DEV-I``). The old
    command keeps working for at least one release, printing a deprecation
    warning and forwarding every argument to ``olympus themis`` — one
    implementation, no duplicated logic.
    """

    @parent.command(
        "aegis",
        context_settings={
            "allow_extra_args": True,
            "ignore_unknown_options": True,
            "help_option_names": [],
        },
        help="[DEPRECATED] Alias for 'olympus themis' — forwards all arguments.",
    )
    def _aegis(ctx: typer.Context) -> None:
        from typer.main import get_command

        typer.echo(
            say(
                "olympus: 'olympus aegis' is deprecated and will be removed in a future "
                "release; use 'olympus themis' instead."
            ),
            err=True,
        )
        command = get_command(themis_app)
        try:
            command.main(args=list(ctx.args), prog_name="olympus themis", standalone_mode=False)
        except SystemExit as exc:  # pragma: no cover - click may raise SystemExit
            raw_code = exc.code if isinstance(exc.code, int) else None
            raise typer.Exit(code=normalize_exit_code(raw_code)) from exc


def register_doctor(parent: typer.Typer) -> None:
    """Register the ecosystem-wide ``olympus doctor`` diagnostic command."""

    @parent.command("doctor", help="Diagnose the Olympus environment (binaries, services, deps).")
    def _doctor() -> None:
        report = Report("olympus doctor")
        # Core Olympus deps.
        for module in ("pydantic", "typer", "rich", "dns", "phonenumbers"):
            report.add(check_python_module(module, optional=True))
        # Common external tooling.
        for binary in ("git", "docker", "redis-cli", "curl"):
            report.add(check_binary(binary, optional=True))
        # Argus + Themis stacks (importable?).
        report.add(check_python_module("requests", optional=True))
        report.add(check_python_module("fastapi", optional=True))
        # Scanner binary coverage.
        binaries = sum(1 for s in scanner_registry.REGISTRY if s.available())
        report.add(
            report_flag(
                "themis:scanner_binaries",
                binaries > 0,
                f"{binaries}/{len(scanner_registry.REGISTRY)} scanner binaries on PATH",
            )
        )
        import tempfile

        report.add(check_writable_dir(tempfile.gettempdir(), optional=True))
        emit_report(report)
