"""The persistent worker pool."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING

import typer

from olympus.core.enums import Severity
from olympus.core.execution import safe_terminal_text
from olympus.core.exit_codes import ExitCode
from olympus.core.i18n import msg, say
from olympus.integrations.themis_cli.common import DEFAULT_THEMIS_AUDIT_LOG, job_exit_code

if TYPE_CHECKING:
    from olympus.themis.jobs import ThemisJob


app = typer.Typer(add_completion=False)


@app.command("workers")
def themis_workers(
    database: str = typer.Option(".olympus/themis-jobs.sqlite3", "--database", "-d"),
    audit: str = typer.Option(DEFAULT_THEMIS_AUDIT_LOG, "--audit"),
    evidence_dir: str = typer.Option(
        "",
        "--evidence-dir",
        help="Write one immutable signed run-evidence pair per job attempt here "
        "(<job_id>.attempt-N.json + .sig). Needs OLYMPUS_EVIDENCE_SIGNING_KEY_FILE to name an "
        "Ed25519 private key; without it the worker refuses to start.",
    ),
    engagement_storage: str = typer.Option(
        "",
        "--engagement-storage",
        help="Directory holding signed manifests and their revocation register.",
    ),
    manifest_public_key: str = typer.Option(
        "",
        "--manifest-public-key",
        help="Pinned Ed25519 approver public key used to revalidate bound manifests.",
    ),
    worker_id: str | None = typer.Option(None, "--worker-id", help="Stable lease owner."),
    max_concurrent_jobs: int = typer.Option(
        1,
        "--max-concurrent-jobs",
        min=1,
        max=4_096,
        help="Shared cap for running jobs across workers using this database.",
    ),
    poll_interval: float = typer.Option(1.0, "--poll-interval", min=0.05, max=30.0),
    once: bool = typer.Option(False, "--once", help="Process at most one job and exit."),
    notify_webhook: str | None = typer.Option(
        None,
        "--notify-webhook",
        help="Emit a redacted notification to this webhook (http/https) when a job "
        "finishes. Off by default — nothing leaves the host without it.",
    ),
    notify_email_to: list[str] = typer.Option(
        [], "--notify-email-to", help="Notification e-mail recipient(s) (repeatable)."
    ),
    notify_email_from: str | None = typer.Option(
        None, "--notify-email-from", help="Notification e-mail sender address."
    ),
    notify_smtp_host: str | None = typer.Option(
        None, "--notify-smtp-host", help="SMTP host for job notifications."
    ),
    notify_smtp_port: int = typer.Option(25, "--notify-smtp-port", help="SMTP port."),
    notify_finding_severity: Severity | None = typer.Option(
        None,
        "--notify-finding-severity",
        help="Also emit one notification per finding at or above this severity "
        "(bounded). Omit to notify only on job completion.",
    ),
) -> None:
    """Run the native worker; SIGINT/SIGTERM cancel the active scan and stop."""
    import sqlite3

    from olympus.core.notifications import (
        EmailChannel,
        NotificationChannel,
        NotificationDispatcher,
        PinnedWebhookPoster,
        SmtpEmailTransport,
        WebhookChannel,
    )
    from olympus.core.observability import observability_from_config
    from olympus.engagements.store import ENGAGEMENTS_DB_NAME, StoredManifestAuthorizer
    from olympus.themis.config import live_enabled
    from olympus.themis.jobs import JobStoreError, ThemisWorker, generate_worker_id
    from olympus.themis.persistence import resolve_job_store
    from olympus.themis.runtime import (
        WorkerStop,
        job_notifier,
        migrate_jobs,
        work_queue,
        worker_signals,
    )
    from olympus.themis.sandbox import SandboxError, require_scanner_isolation
    from olympus.themis.schedules import ScheduleStore

    try:
        migrate_jobs(database)
        live = live_enabled()
        if live and not evidence_dir:
            raise ValueError(
                msg("live workers require --evidence-dir and OLYMPUS_EVIDENCE_SIGNING_KEY_FILE")
            )
        if live and (not engagement_storage or not manifest_public_key):
            raise ValueError(
                msg("live workers require --engagement-storage and --manifest-public-key")
            )
        if bool(engagement_storage) != bool(manifest_public_key):
            raise ValueError(
                msg("--engagement-storage and --manifest-public-key must be configured together")
            )
        if live:
            require_scanner_isolation()
        telemetry = observability_from_config()
        manifest_authorizer = (
            StoredManifestAuthorizer(
                Path(engagement_storage) / ENGAGEMENTS_DB_NAME,
                trusted_public_key_pem=Path(manifest_public_key).read_text(encoding="utf-8"),
            )
            if manifest_public_key
            else None
        )
        notify_channels: list[NotificationChannel] = []
        if notify_webhook is not None:
            notify_channels.append(WebhookChannel(notify_webhook, PinnedWebhookPoster()))
        if notify_email_to:
            if notify_email_from is None or notify_smtp_host is None:
                raise ValueError(
                    msg("--notify-email-to requires --notify-email-from and --notify-smtp-host")
                )
            notify_channels.append(
                EmailChannel(
                    SmtpEmailTransport(notify_smtp_host, notify_smtp_port),
                    notify_email_from,
                    tuple(notify_email_to),
                )
            )
    except (OSError, sqlite3.Error, ValueError, JobStoreError, SandboxError) as exc:
        typer.echo(say("olympus: native worker unavailable: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc

    stop = WorkerStop()

    def emit_job(job: ThemisJob) -> None:
        typer.echo(json.dumps(job.model_dump(mode="json"), sort_keys=True))

    # Notifications are off unless a channel was configured: then each finished job
    # also dispatches a redacted notification, alongside the existing JSON output.
    on_job: Callable[[ThemisJob], None] = emit_job
    if notify_channels:
        on_job = job_notifier(
            NotificationDispatcher(tuple(notify_channels)),
            also=emit_job,
            finding_min_severity=notify_finding_severity,
        )

    evidence_directory: Path | None = None
    evidence_signer = None
    if evidence_dir:
        from olympus.engines.evidence import EvidenceError, signer_from_environment

        try:
            evidence_signer = signer_from_environment()
        except EvidenceError as exc:
            telemetry.shutdown()
            typer.echo(safe_terminal_text(say("olympus: %(exc)s", exc=exc)), err=True)
            raise typer.Exit(code=ExitCode.USAGE) from exc
        evidence_directory = Path(evidence_dir)

    try:
        worker = ThemisWorker(
            resolve_job_store(database),
            live_scans=live,
            observability=telemetry,
            worker_id=generate_worker_id() if worker_id is None else worker_id,
            manifest_authorizer=manifest_authorizer,
            max_concurrent_jobs=max_concurrent_jobs,
            evidence_dir=evidence_directory,
            evidence_signer=evidence_signer,
            require_signed_evidence=live,
        )
    except ValueError as exc:
        telemetry.shutdown()
        typer.echo(say("olympus: invalid worker settings: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    try:
        with worker_signals(stop):
            if not once:
                typer.echo(
                    json.dumps(
                        {
                            "ready": True,
                            "worker_id": worker.worker_id,
                            "live_scans": live,
                            "manifest_revalidation": manifest_authorizer is not None,
                            "signed_evidence": evidence_directory is not None,
                            "max_concurrent_jobs": max_concurrent_jobs,
                        },
                        sort_keys=True,
                    )
                )
            result = work_queue(
                worker,
                stop,
                audit_path=Path(audit) if audit else None,
                poll_seconds=poll_interval,
                once=once,
                on_job=on_job,
                before_claim=ScheduleStore(worker.store).submit_due,
            )
    except (OSError, sqlite3.Error, ValueError, JobStoreError) as exc:
        typer.echo(say("olympus: native worker failed: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.FAILED) from exc
    finally:
        telemetry.shutdown()
    if result.stopped:
        typer.echo(json.dumps({"stopped": True, "processed": result.processed}, sort_keys=True))
        raise typer.Exit(code=ExitCode.CANCELLED)
    if result.last_job is None:
        typer.echo(json.dumps({"claimed": False, "reason": "queue-empty"}, sort_keys=True))
        return
    code = job_exit_code(result.last_job)
    if code is not ExitCode.OK:
        raise typer.Exit(code=code)
