"""The durable job queue."""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING

import typer

from olympus.core.coverage import RunStatus, exit_code_for
from olympus.core.execution import safe_terminal_text
from olympus.core.exit_codes import ExitCode
from olympus.core.i18n import msg, say
from olympus.integrations.themis_cli.common import job_exit_code

if TYPE_CHECKING:
    from olympus.themis.jobs import ThemisJobStore

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Durable native Themis job queue (SQLite, no Redis/Celery required).",
)


def _emit_job(job: object) -> None:
    from pydantic import BaseModel

    if not isinstance(job, BaseModel):
        raise TypeError("Themis job output must be a validated contract")
    typer.echo(job.model_dump_json(indent=2))


def _open_store(database: str) -> ThemisJobStore:
    """Resolve the durable job store from ``--database`` through the backend factory.

    Routing every ``themis jobs`` maintenance command through
    :func:`~olympus.themis.persistence.resolve_job_store` (the single backend seam,
    DATA-2) means a Postgres DSN — or any unknown scheme — fails closed with a readable
    USAGE error, exactly like the worker, API and web control plane, instead of being
    silently treated as a filename and creating the wrong SQLite file. A local path or a
    ``sqlite://`` / ``file:`` URL yields the SQLite store as before.
    """
    from olympus.themis.persistence import UnsupportedBackendError, resolve_job_store

    try:
        return resolve_job_store(database)
    except UnsupportedBackendError as exc:
        typer.echo(say("olympus: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc


@app.command("init")
def themis_jobs_init(
    database: str = typer.Option(".olympus/themis-jobs.sqlite3", "--database", "-d"),
) -> None:
    """Initialize the private native job database."""
    store = _open_store(database)
    store.initialize()
    typer.echo(json.dumps({"database": str(store.path), "initialized": True}, indent=2))


@app.command("backup")
def themis_jobs_backup(
    destination: str = typer.Option(..., "--destination", help="Snapshot output path."),
    database: str = typer.Option(".olympus/themis-jobs.sqlite3", "--database", "-d"),
) -> None:
    """Create a verified snapshot of the Themis jobs database only."""
    from dataclasses import asdict

    info = _open_store(database).backup(Path(destination))
    typer.echo(json.dumps({"snapshot": str(Path(destination)), **asdict(info)}, indent=2))


@app.command("verify-backup")
def themis_jobs_verify_backup(
    backup: str = typer.Option(..., "--backup", help="Themis jobs snapshot to validate."),
) -> None:
    """Verify a Themis jobs snapshot's schema, SQLite integrity, and fingerprint."""
    from dataclasses import asdict

    from olympus.themis.jobs import ThemisJobStore

    info = ThemisJobStore.verify_backup(Path(backup))
    typer.echo(json.dumps({"verified": True, **asdict(info)}, indent=2))


@app.command("restore")
def themis_jobs_restore(
    backup: str = typer.Option(..., "--backup", help="Verified jobs snapshot to restore."),
    destination: str = typer.Option(..., "--destination", help="New, absent SQLite path."),
) -> None:
    """Restore a jobs snapshot to a new path; stop services before switching config."""
    from dataclasses import asdict

    from olympus.themis.jobs import ThemisJobStore

    destination_path = Path(destination)
    info = ThemisJobStore.restore_backup(Path(backup), destination_path)
    typer.echo(
        json.dumps(
            {
                "restored_to": str(destination_path),
                "services_must_be_stopped_before_switching_config": True,
                **asdict(info),
            },
            indent=2,
        )
    )


@app.command("submit")
def themis_jobs_submit(
    scanner: str = typer.Argument(...),
    target: str = typer.Option(..., "--target"),
    kind: str = typer.Option("host", "--kind"),
    scope: str = typer.Option(..., "--scope"),
    database: str = typer.Option(".olympus/themis-jobs.sqlite3", "--database", "-d"),
    idempotency_key: str | None = typer.Option(
        None,
        "--idempotency-key",
        help="Resubmitting the same key returns the existing job instead of queueing a second.",
    ),
    max_attempts: int = typer.Option(
        1, "--max-attempts", min=1, max=10, help="Execution attempts before the job is failed."
    ),
    engine_profile: str | None = typer.Option(
        None,
        "--engine-profile",
        help="Named engine profile from its manifest, e.g. nuclei 'quick'. Default: the full run.",
    ),
    timeout: int | None = typer.Option(
        None, "--timeout", min=1, max=3600, help="Longest run in seconds. Default: the engine's."
    ),
    signed_manifest: str = typer.Option(
        "",
        "--signed-manifest",
        help="Signed engagement manifest authorizing this exact target and scanner.",
    ),
    manifest_public_key: str = typer.Option(
        "",
        "--manifest-public-key",
        help="Pinned Ed25519 approver public key used to verify the manifest.",
    ),
    engagement_storage: str = typer.Option(
        "",
        "--engagement-storage",
        help="Directory holding the durable signed-manifest and revocation store.",
    ),
    i_am_authorized: bool = typer.Option(False, "--i-am-authorized"),
) -> None:
    """Persist one manifest-authorized scan job without executing it."""
    import sqlite3
    from datetime import UTC, datetime
    from pathlib import Path

    from olympus.core.fileio import read_regular_text
    from olympus.engagements.manifest import SignedEngagementManifest
    from olympus.engagements.store import (
        ENGAGEMENTS_DB_NAME,
        MAX_DOCUMENT_BYTES,
        SqliteEngagementStore,
    )
    from olympus.themis.jobs import QueueFullError

    if not i_am_authorized:
        typer.echo(say("olympus: queued live work requires --i-am-authorized"), err=True)
        raise typer.Exit(code=ExitCode.NOT_AUTHORIZED)
    if not signed_manifest or not manifest_public_key or not engagement_storage:
        typer.echo(
            say(
                "olympus: queued work requires --signed-manifest, --manifest-public-key "
                "and --engagement-storage"
            ),
            err=True,
        )
        raise typer.Exit(code=ExitCode.NOT_AUTHORIZED)

    engagement_store: SqliteEngagementStore | None = None
    try:
        signed = SignedEngagementManifest.model_validate_json(
            read_regular_text(
                Path(signed_manifest),
                max_bytes=MAX_DOCUMENT_BYTES,
                label="signed engagement manifest",
            )
        )
        trusted_public_key = read_regular_text(
            Path(manifest_public_key),
            max_bytes=64 * 1024,
            label="manifest public key",
        )
        engagement_store = SqliteEngagementStore(Path(engagement_storage) / ENGAGEMENTS_DB_NAME)
        engagement_store.authorize_and_save_manifest(
            signed,
            trusted_public_key_pem=trusted_public_key,
            target=target,
            technique=scanner,
            now=datetime.now(UTC),
        )
    except (OSError, sqlite3.Error, ValueError) as exc:
        typer.echo(
            safe_terminal_text(say("olympus: signed authorization refused: %(exc)s", exc=exc)),
            err=True,
        )
        raise typer.Exit(code=ExitCode.NOT_AUTHORIZED) from exc
    finally:
        if engagement_store is not None:
            engagement_store.close()

    store = _open_store(database)
    try:
        job = store.submit(
            scanner=scanner,
            target=target,
            target_kind=kind,
            scope_path=Path(scope),
            authorized=True,
            manifest_sha256=signed.manifest_sha256,
            idempotency_key=idempotency_key,
            max_attempts=max_attempts,
            engine_profile=engine_profile,
            timeout_seconds=timeout,
        )
    except QueueFullError as exc:
        typer.echo(say("olympus: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.FAILED) from exc
    except ValueError as exc:
        typer.echo(say("olympus: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    _emit_job(job)


@app.command("list")
def themis_jobs_list(
    database: str = typer.Option(".olympus/themis-jobs.sqlite3", "--database", "-d"),
    state: str | None = typer.Option(None, "--state"),
    limit: int = typer.Option(100, "--limit", min=1, max=1_000),
) -> None:
    """List durable jobs, optionally filtered by lifecycle state."""
    from olympus.themis.jobs import JobState

    try:
        selected = JobState(state) if state else None
    except ValueError as exc:
        typer.echo(say("olympus: invalid job state %(state)s", state=repr(state)), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    jobs = _open_store(database).list(limit=limit, state=selected)
    typer.echo(
        json.dumps(
            {
                "schema_name": "olympus.themis-job-list",
                "schema_version": "4.0.0",
                "count": len(jobs),
                "jobs": [job.model_dump(mode="json") for job in jobs],
            },
            indent=2,
            sort_keys=True,
        )
    )


@app.command("status")
def themis_jobs_status(
    job_id: str = typer.Argument(...),
    database: str = typer.Option(".olympus/themis-jobs.sqlite3", "--database", "-d"),
    output_format: str = typer.Option(
        "json",
        "--format",
        help="Output format: json (full contract) or table (human outcome summary).",
    ),
) -> None:
    """Return one durable job and its normalized result when complete.

    In ``table`` mode the job's result is rendered as an honest outcome summary
    (ROADMAP ``UX-B``) that keeps simulation, unavailable, failed, cancelled and
    partial outcomes distinct from a trustworthy empty, so a run that produced no
    findings for any of those reasons is never read as "no vulnerabilities".
    """
    from olympus.core.output import OutputFormat

    try:
        fmt = OutputFormat(output_format)
    except ValueError as exc:
        typer.echo(say("olympus: --format must be table or json"), err=True)
        raise typer.Exit(code=int(ExitCode.USAGE)) from exc

    store = _open_store(database)
    try:
        job = store.get(job_id)
    except KeyError as exc:
        typer.echo(say("olympus: %(exc)s", exc=exc.args[0]), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc

    if fmt is OutputFormat.JSON:
        _emit_job(job)
        return

    from olympus.themis.outcome import from_mapping

    typer.echo(say("Job:       %(job_id)s", job_id=safe_terminal_text(job.job_id)))
    typer.echo(say("Scanner:   %(scanner)s", scanner=safe_terminal_text(job.scanner)))
    typer.echo(say("State:     %(state)s", state=job.state.value))
    if job.result is not None:
        summary = from_mapping(job.result)
        typer.echo("\n".join(safe_terminal_text(line) for line in summary.lines()))
    else:
        typer.echo(say("Outcome:   (job has not produced a result yet)"))


@app.command("cancel")
def themis_jobs_cancel(
    job_id: str = typer.Argument(...),
    database: str = typer.Option(".olympus/themis-jobs.sqlite3", "--database", "-d"),
) -> None:
    """Cancel queued work or request cooperative cancellation of running work."""
    store = _open_store(database)
    try:
        _emit_job(store.cancel(job_id))
    except KeyError as exc:
        typer.echo(say("olympus: %(exc)s", exc=exc.args[0]), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc


@app.command("work")
def themis_jobs_work(
    database: str = typer.Option(".olympus/themis-jobs.sqlite3", "--database", "-d"),
    audit: str = typer.Option(".olympus/themis-audit.ndjson", "--audit"),
    evidence_dir: str = typer.Option(
        "",
        "--evidence-dir",
        help="Write immutable signed evidence per attempt; requires "
        "OLYMPUS_EVIDENCE_SIGNING_KEY_FILE.",
    ),
    worker_id: str | None = typer.Option(
        None, "--worker-id", help="Stable identity for this worker's leases."
    ),
) -> None:
    """Claim and execute at most one job; safe for cron/systemd/container loops."""
    from pathlib import Path

    from olympus.core.observability import (
        ObservabilityConfigurationError,
        observability_from_config,
    )
    from olympus.themis.config import live_enabled
    from olympus.themis.jobs import ThemisWorker, generate_worker_id
    from olympus.themis.sandbox import SandboxError, require_scanner_isolation

    store = _open_store(database)
    try:
        live = live_enabled()
        if live:
            if not evidence_dir:
                raise ValueError(
                    msg(
                        "live job execution requires --evidence-dir and "
                        "OLYMPUS_EVIDENCE_SIGNING_KEY_FILE"
                    )
                )
            require_scanner_isolation()
        observability = observability_from_config()
    except (ObservabilityConfigurationError, SandboxError, ValueError) as exc:
        typer.echo(say("olympus: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    evidence_directory: Path | None = None
    evidence_signer = None
    if evidence_dir:
        from olympus.engines.evidence import EvidenceError, signer_from_environment

        try:
            evidence_signer = signer_from_environment()
        except EvidenceError as exc:
            observability.shutdown()
            typer.echo(safe_terminal_text(say("olympus: %(exc)s", exc=exc)), err=True)
            raise typer.Exit(code=ExitCode.USAGE) from exc
        evidence_directory = Path(evidence_dir)
    try:
        worker = ThemisWorker(
            store,
            live_scans=live,
            worker_id=worker_id or generate_worker_id(),
            observability=observability,
            evidence_dir=evidence_directory,
            evidence_signer=evidence_signer,
            require_signed_evidence=live,
        )
    except ValueError as exc:
        observability.shutdown()
        typer.echo(say("olympus: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    try:
        job = worker.run_next(audit_path=Path(audit))
    finally:
        observability.shutdown()
    if job is None:
        typer.echo(json.dumps({"claimed": False, "reason": "queue-empty"}, indent=2))
        return
    _emit_job(job)
    code = job_exit_code(job)
    if code is not ExitCode.OK:
        raise typer.Exit(code=code)


@app.command("prune")
def themis_jobs_prune(
    older_than_days: int = typer.Option(
        30, "--older-than-days", min=0, max=3_650, help="Keep finished jobs for this long."
    ),
    database: str = typer.Option(".olympus/themis-jobs.sqlite3", "--database", "-d"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Report what would be deleted."),
) -> None:
    """Delete finished jobs past the retention window; queued/running work is kept."""
    count, job_ids = _open_store(database).prune(older_than_days=older_than_days, dry_run=dry_run)
    typer.echo(
        json.dumps(
            {
                "pruned": count,
                "job_ids": list(job_ids),
                "older_than_days": older_than_days,
                "dry_run": dry_run,
            },
            indent=2,
            sort_keys=True,
        )
    )


@app.command("recover")
def themis_jobs_recover(
    database: str = typer.Option(".olympus/themis-jobs.sqlite3", "--database", "-d"),
) -> None:
    """Requeue (or fail) jobs whose worker stopped renewing its lease."""
    recovered = _open_store(database).recover_expired_leases()
    typer.echo(
        json.dumps(
            {
                "recovered": len(recovered),
                "jobs": [job.model_dump(mode="json") for job in recovered],
            },
            indent=2,
            sort_keys=True,
            default=str,
        )
    )


@app.command("health")
def themis_jobs_health(
    database: str = typer.Option(".olympus/themis-jobs.sqlite3", "--database", "-d"),
) -> None:
    """Read-only operational health of the execution engine (ARCH-3).

    Reports job counts by canonical state, how many are active, and how many running jobs hold
    an expired lease (orphaned). Exit 0 when healthy, 5 (partial) when degraded — so a monitor
    can act on the process exit code — and the full snapshot is printed as JSON.
    """
    import sqlite3

    from olympus.themis.persistence import resolve_job_store

    try:
        report = resolve_job_store(database).health()
    except ValueError as exc:  # unsupported backend / bad location (DATA-2)
        typer.echo(say("olympus: engine status unavailable: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    except (OSError, sqlite3.Error) as exc:
        typer.echo(say("olympus: engine status unavailable: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=exit_code_for(RunStatus.FAILED)) from exc
    typer.echo(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    if report.degraded:
        raise typer.Exit(code=exit_code_for(RunStatus.PARTIAL))
