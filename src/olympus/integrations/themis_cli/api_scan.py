"""One authorized scan driven through an API/daemon engine (e.g. OWASP ZAP).

The binary-spawning path is ``olympus themis run``; this is its HTTP sibling for
``distribution = "api"`` engines. It enforces the same authorization and scope
gates (inside :class:`~olympus.themis.api_engines.engine.ApiScanEngine`) and prints the
same ``olympus.themis-result`` document. The daemon API key is read only from the
environment, never a flag, so it never lands in shell history or the process list.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import typer

from olympus.core.exit_codes import ExitCode
from olympus.core.i18n import say

app = typer.Typer(add_completion=False)


def _env_names(scanner: str) -> tuple[str, str]:
    """Return the (URL, API key) environment variable names for an engine."""
    upper = scanner.upper().replace("-", "_")
    return f"THEMIS_{upper}_URL", f"THEMIS_{upper}_API_KEY"


@app.command("api-scan")
def themis_api_scan(
    scanner: str = typer.Argument(
        "", help="API engine name, e.g. 'zap' (see 'olympus themis api-scan --list')."
    ),
    target: str = typer.Option("", "--target", help="Authorized target URL to scan."),
    scope: str = typer.Option("", "--scope", help="Versioned Themis scope JSON file."),
    daemon_url: str = typer.Option(
        "", "--daemon-url", help="Engine daemon base URL. Default: THEMIS_<ENGINE>_URL."
    ),
    active: bool = typer.Option(
        True, "--active/--no-active", help="Run an active scan after the spider (attack payloads)."
    ),
    timeout: float = typer.Option(300.0, "--timeout", help="Per-request timeout in seconds."),
    deadline: float = typer.Option(900.0, "--deadline", help="Overall scan deadline in seconds."),
    max_findings: int = typer.Option(10_000, "--max-findings"),
    output: str = typer.Option("", "--output", help="Optional private result JSON path."),
    i_am_authorized: bool = typer.Option(
        False, "--i-am-authorized", help="Confirm documented authorization for a real scan."
    ),
    simulate: bool = typer.Option(
        False, "--simulate", help="Explicitly produce ILLUSTRATIVE output (never a real scan)."
    ),
    list_engines: bool = typer.Option(
        False, "--list", help="List implemented API engines and exit."
    ),
) -> None:
    """Scan an authorized target through an API/daemon engine, with explicit states.

    States: live / unavailable / failed / disabled / simulation — identical to
    'olympus themis run'. 'unavailable' means the daemon could not be reached;
    findings are never fabricated.
    """
    from olympus.core.execution import CancellationRequested
    from olympus.core.fileio import atomic_write_text
    from olympus.themis import config as themis_config
    from olympus.themis.api_engines import ApiEngineRequest, get_api_engine
    from olympus.themis.api_engines.registry import ApiEngineNotAvailableError, api_engine_names
    from olympus.themis.application import ThemisScopeError, load_scope
    from olympus.themis.base import NotAuthorizedError
    from olympus.themis.scope import (
        OutOfScopeError,
        SsrfBlockedError,
        TargetResolutionError,
        TargetValidationError,
    )

    if list_engines:
        typer.echo(json.dumps({"api_engines": api_engine_names()}, indent=2, sort_keys=True))
        return
    if not scanner:
        typer.echo(say("olympus: an engine name is required (or use --list)"), err=True)
        raise typer.Exit(code=ExitCode.USAGE)
    if not target:
        typer.echo(say("olympus: --target is required (or use --list)"), err=True)
        raise typer.Exit(code=ExitCode.USAGE)
    if not scope:
        typer.echo(say("olympus: --scope is required for every real or simulated target"), err=True)
        raise typer.Exit(code=ExitCode.USAGE)

    url_env, key_env = _env_names(scanner)
    base_url = daemon_url or os.environ.get(url_env, "")
    api_key = os.environ.get(key_env, "")
    if not simulate and (not base_url or not api_key):
        typer.echo(
            say(
                "olympus: a real API scan needs the daemon URL (--daemon-url or %(url)s) and "
                "the API key in %(key)s",
                url=url_env,
                key=key_env,
            ),
            err=True,
        )
        raise typer.Exit(code=ExitCode.USAGE)

    try:
        scope_model = load_scope(Path(scope))
        engine = get_api_engine(scanner)
        request = ApiEngineRequest(
            scanner=scanner,
            target=target,
            base_url=base_url or "http://localhost",
            api_key=api_key or "unused-in-simulation",
            allowed=scope_model.allowed_hosts,
            allowed_domains=scope_model.allowed_domains,
            allowed_cidrs=scope_model.allowed_cidrs,
            authorized=i_am_authorized,
            live_enabled=themis_config.live_enabled(),
            simulate=simulate,
            active_scan=active,
            timeout_seconds=timeout,
            deadline_seconds=deadline,
            max_findings=max_findings,
        )
        result = engine.run(request)
    except (OutOfScopeError, SsrfBlockedError) as exc:
        typer.echo(say("olympus: blocked, out of scope: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.OUT_OF_SCOPE) from exc
    except (TargetResolutionError, TargetValidationError) as exc:
        typer.echo(say("olympus: invalid target: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    except NotAuthorizedError as exc:
        typer.echo(say("olympus: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.NOT_AUTHORIZED) from exc
    except ApiEngineNotAvailableError as exc:
        typer.echo(say("olympus: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    except CancellationRequested as exc:
        typer.echo(say("olympus: Themis execution cancelled: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.CANCELLED) from exc
    except ThemisScopeError as exc:
        typer.echo(say("olympus: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    except (ValueError, OSError, TimeoutError) as exc:
        typer.echo(say("olympus: Themis execution error: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.FAILED) from exc

    document = json.dumps(result.to_dict(), indent=2, sort_keys=True)
    if output:
        atomic_write_text(Path(output), document + "\n")
    typer.echo(document)
    raise typer.Exit(code=_api_scan_exit_code(result.state, len(result.findings)))


def _api_scan_exit_code(state: object, finding_count: int) -> ExitCode:
    """Map an execution state to the canonical exit code (mirrors 'themis run')."""
    from olympus.core.coverage import RunStatus, classify_run_status, exit_code_for
    from olympus.themis.states import ExecutionState

    if state in {ExecutionState.FAILED, ExecutionState.UNAVAILABLE}:
        return exit_code_for(RunStatus.FAILED)
    if state is ExecutionState.DISABLED:
        return ExitCode.NOT_AUTHORIZED
    if state is ExecutionState.LIVE:
        return exit_code_for(classify_run_status(finding_count))
    return ExitCode.OK
