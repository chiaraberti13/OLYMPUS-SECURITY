"""Command-line interface for the Hermes secret scanner."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import typer

from olympus.core.contracts import ContractCompatibilityError
from olympus.core.coverage import RunStatus, classify_run_status, exit_code_for
from olympus.core.execution import (
    AuthorizationRequiredError,
    CancellationRequested,
    ExecutionPolicyError,
    safe_terminal_text,
)
from olympus.core.exit_codes import ExitCode
from olympus.core.fileio import read_regular_text
from olympus.core.http import UrllibHttpClient
from olympus.core.i18n import msg, say
from olympus.core.paths import output_path
from olympus.hermes.application import SecretScanRequest, SecretScanService
from olympus.hermes.exposure import (
    ExposureError,
    GitHubCodeSearchClient,
    S3BucketClient,
    assess_exposure,
    load_scope,
)
from olympus.hermes.sarif import write_sarif
from olympus.hermes.scanner import (
    DEFAULT_MAX_COMMITS,
    DEFAULT_MAX_FILE_BYTES,
    DEFAULT_MAX_FILES,
    DEFAULT_MAX_HISTORY_BYTES,
    ScanLimitError,
    write_baseline,
)

app = typer.Typer(help="Hermes — secret and configuration scanner.", no_args_is_help=True)
DEFAULT_OUTPUT = output_path("hermes-results.sarif")

#: Cap on a pasted exposure-scope document.
_EXPOSURE_SCOPE_MAX_BYTES = 1_000_000


def _echo_safe(message: str, *, err: bool = False) -> None:
    """Print human-readable Hermes output without terminal/log injection."""
    typer.echo(safe_terminal_text(message), err=err)


def _staged_files() -> list[Path]:
    """Return the added/copied/modified files staged in the current Git index."""
    git = shutil.which("git")
    if git is None:
        raise OSError(msg("git executable not found"))
    completed = subprocess.run(  # noqa: S603 - fixed executable and arguments
        [git, "diff", "--cached", "--name-only", "--diff-filter=ACM", "-z"],
        capture_output=True,
        check=True,
        timeout=30,
    )
    names = completed.stdout.decode("utf-8", errors="replace").split("\0")
    return [Path(name) for name in names if name]


@app.command()
def scan(
    paths: list[Path] = typer.Argument(...),
    output: Path = typer.Option(DEFAULT_OUTPUT, "--output"),
    entropy_threshold: float = typer.Option(4.5, "--entropy-threshold", min=0.0, max=8.0),
    history: bool = typer.Option(False, "--history"),
    baseline: Path | None = typer.Option(
        None, "--baseline", help="JSON baseline of accepted fingerprints to ignore."
    ),
    allowlist: Path | None = typer.Option(
        None,
        "--allowlist",
        help="JSON allowlist of path globs / value regexes to suppress by shape.",
    ),
    write_baseline_path: Path | None = typer.Option(
        None, "--write-baseline", help="Write current findings' fingerprints as a baseline."
    ),
    timeout: float = typer.Option(30.0, "--timeout", help="Per-Git-process timeout in seconds."),
    deadline: float = typer.Option(600.0, "--deadline", help="Overall scan deadline in seconds."),
    max_file_bytes: int = typer.Option(DEFAULT_MAX_FILE_BYTES, "--max-file-bytes"),
    max_files: int = typer.Option(DEFAULT_MAX_FILES, "--max-files"),
    max_history_bytes: int = typer.Option(DEFAULT_MAX_HISTORY_BYTES, "--max-history-bytes"),
    max_commits: int = typer.Option(DEFAULT_MAX_COMMITS, "--max-commits"),
) -> None:
    """Scan a path and optionally its Git history, emitting masked SARIF."""
    try:
        outcome = SecretScanService().run(
            SecretScanRequest(
                paths=tuple(paths),
                entropy_threshold=entropy_threshold,
                history=history,
                baseline_path=baseline,
                allowlist_path=allowlist,
                timeout_seconds=timeout,
                deadline_seconds=deadline,
                max_file_bytes=max_file_bytes,
                max_files=max_files,
                max_history_bytes=max_history_bytes,
                max_commits=max_commits,
                excluded_paths=tuple(
                    path
                    for path in (output, baseline, allowlist, write_baseline_path)
                    if path is not None
                ),
            )
        )
        findings = list(outcome.findings)
        if write_baseline_path is not None:
            write_baseline(findings, write_baseline_path)
        write_sarif(findings, output)
    except CancellationRequested as exc:
        _echo_safe(say("hermes: scan cancelled: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.CANCELLED) from exc
    except (
        ContractCompatibilityError,
        ExecutionPolicyError,
        OSError,
        ScanLimitError,
        subprocess.SubprocessError,
        TimeoutError,
        ValueError,
    ) as exc:
        _echo_safe(say("hermes: scan error: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc

    if write_baseline_path is not None:
        _echo_safe(
            say(
                "hermes: wrote baseline (%(findings)s fingerprint(s)) to %(write_baseline_path)s",
                findings=len(findings),
                write_baseline_path=write_baseline_path,
            )
        )
    _echo_safe(
        say(
            "hermes: %(findings)s potential secret(s) in %(scanned_files)s text "
            "file(s); ignored %(ignored_files)s; SARIF: %(output)s",
            findings=len(findings),
            scanned_files=outcome.scanned_files,
            ignored_files=len(outcome.ignored_files),
            output=output,
        )
    )
    if outcome.partial_errors:
        for error in outcome.partial_errors:
            _echo_safe(
                say(
                    "hermes: partial scan: %(path)s: %(reason)s",
                    path=error.path,
                    reason=error.reason,
                ),
                err=True,
            )
        raise typer.Exit(code=exit_code_for(RunStatus.PARTIAL))
    if findings:
        raise typer.Exit(code=exit_code_for(classify_run_status(len(findings))))


@app.command("pre-commit")
def pre_commit(
    paths: list[Path] = typer.Argument(
        None, help="Files to scan; when omitted, the Git-staged files are scanned."
    ),
    entropy_threshold: float = typer.Option(4.5, "--entropy-threshold", min=0.0, max=8.0),
    baseline: Path | None = typer.Option(None, "--baseline"),
    allowlist: Path | None = typer.Option(None, "--allowlist"),
    max_file_bytes: int = typer.Option(DEFAULT_MAX_FILE_BYTES, "--max-file-bytes"),
    max_files: int = typer.Option(DEFAULT_MAX_FILES, "--max-files"),
) -> None:
    """Scan staged (or given) files and block the commit on any finding.

    A developer/CI guard: it prints masked findings to the console (no SARIF
    file), exits 0 when clean, 1 when a secret is found, and 2 on an error. With
    no path arguments it scans the current Git index, so it drops straight into a
    pre-commit hook or a CI step.
    """
    try:
        targets = list(paths) if paths else _staged_files()
        targets = [path for path in targets if path.is_file() and not path.is_symlink()]
        if not targets:
            _echo_safe(say("hermes: no staged text files to scan"), err=True)
            return
        outcome = SecretScanService().run(
            SecretScanRequest(
                paths=tuple(targets),
                entropy_threshold=entropy_threshold,
                history=False,
                baseline_path=baseline,
                allowlist_path=allowlist,
                max_file_bytes=max_file_bytes,
                max_files=max_files,
            )
        )
    except CancellationRequested as exc:
        _echo_safe(say("hermes: pre-commit cancelled: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.CANCELLED) from exc
    except (
        ContractCompatibilityError,
        ExecutionPolicyError,
        OSError,
        ScanLimitError,
        subprocess.SubprocessError,
        TimeoutError,
        ValueError,
    ) as exc:
        _echo_safe(say("hermes: pre-commit error: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc

    for finding in outcome.findings:
        _echo_safe(
            say(
                "hermes: %(rule)s in %(path)s:%(line)s (%(masked)s)",
                rule=finding.rule,
                path=finding.path,
                line=finding.line,
                masked=finding.masked,
            )
        )
    if outcome.partial_errors:
        for error in outcome.partial_errors:
            _echo_safe(
                say(
                    "hermes: partial scan: %(path)s: %(reason)s",
                    path=error.path,
                    reason=error.reason,
                ),
                err=True,
            )
        raise typer.Exit(code=exit_code_for(RunStatus.PARTIAL))
    if outcome.findings:
        _echo_safe(
            say(
                "hermes: %(findings)s potential secret(s) found — commit blocked",
                findings=len(outcome.findings),
            ),
            err=True,
        )
        raise typer.Exit(code=exit_code_for(classify_run_status(len(outcome.findings))))
    _echo_safe(
        say(
            "hermes: clean (%(scanned_files)s file(s) scanned)", scanned_files=outcome.scanned_files
        )
    )


@app.command()
def exposure(
    scope: Path = typer.Option(..., "--scope", help="Authorized exposure-scope JSON file."),
    authorized: bool = typer.Option(
        False,
        "--i-am-authorized",
        help="Confirm documented authorization to assess this organization's exposure.",
    ),
    github_token: str = typer.Option(
        "",
        "--github-token",
        envvar="OLYMPUS_GITHUB_TOKEN",
        help="Token for GitHub code search (required by GitHub; never hard-code it).",
    ),
    skip_code: bool = typer.Option(False, "--no-code", help="Skip public code search."),
    skip_buckets: bool = typer.Option(False, "--no-buckets", help="Skip open-bucket listing."),
) -> None:
    """Assess an authorized organization's public exposure (code search, open buckets).

    This is a live, scope-gated assessment: it only queries for owners, domains
    and buckets declared in the scope, and it reports secrets only in masked
    form. Results print as a JSON manifest; findings exit with the findings code.
    """
    try:
        document = read_regular_text(scope, max_bytes=_EXPOSURE_SCOPE_MAX_BYTES, label="scope")
        parsed_scope = load_scope(document)
    except (OSError, ExposureError) as exc:
        _echo_safe(say("hermes: exposure scope error: %(exc)s", exc=str(exc)), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc

    http = UrllibHttpClient()
    code_client = (
        GitHubCodeSearchClient(http=http, token=github_token)
        if not skip_code and parsed_scope.github_owners
        else None
    )
    bucket_client = S3BucketClient(http=http) if not skip_buckets and parsed_scope.buckets else None

    try:
        run = assess_exposure(
            parsed_scope,
            code_client=code_client,
            bucket_client=bucket_client,
            authorized=authorized,
        )
    except AuthorizationRequiredError as exc:
        _echo_safe(say("hermes: exposure: %(exc)s", exc=str(exc)), err=True)
        raise typer.Exit(code=ExitCode.NOT_AUTHORIZED) from exc
    except (ExposureError, ExecutionPolicyError) as exc:
        _echo_safe(say("hermes: exposure: %(exc)s", exc=str(exc)), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc

    import json

    typer.echo(json.dumps(run.manifest(), indent=2, sort_keys=True))
    for source, message in run.errors:
        _echo_safe(
            say(
                "hermes: exposure source %(source)s failed: %(error)s", source=source, error=message
            ),
            err=True,
        )
    _echo_safe(
        say(
            "hermes: exposure found %(total)s item(s), %(secrets)s with secrets",
            total=run.total,
            secrets=run.with_secrets,
        ),
        err=True,
    )
    attempted = (1 if code_client else 0) + (len(parsed_scope.buckets) if bucket_client else 0)
    all_failed = attempted > 0 and len(run.errors) >= attempted and run.total == 0
    status = classify_run_status(
        run.total,
        partial=bool(run.errors) and not all_failed,
        failed=all_failed,
    )
    raise typer.Exit(code=exit_code_for(status))
