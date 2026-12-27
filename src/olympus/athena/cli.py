"""Command-line interface for Athena — assessment orchestration.

The CLI contains no domain decisions: it validates input, wires real adapters
into the application use cases, and translates outcomes into the canonical
Olympus exit codes (:mod:`olympus.core.exit_codes`):

* ``0`` succeeded with no findings;
* ``1`` succeeded with findings to review;
* ``2`` invalid input or configuration;
* ``3`` authorization/scope denial;
* ``5`` partial — some jobs did not complete, so the findings are not exhaustive;
* ``6`` execution or infrastructure failure;
* ``7`` cancelled before finishing.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable
from pathlib import Path

import typer

from olympus.athena.adapters.audit import SqliteAuditSink
from olympus.athena.adapters.report import VulcanReportRenderer
from olympus.athena.adapters.sqlite import AthenaBackupInfo, SqliteAssessmentRepository
from olympus.athena.adapters.system import CoreIdProvider, SystemClock
from olympus.athena.application.coordinator import Coordinator, RunOutcome
from olympus.athena.application.planning import load_plan_file
from olympus.athena.application.profiles import UnknownProfileError, get_profile
from olympus.athena.application.profiles import profiles as scan_profiles
from olympus.athena.application.registry import (
    SERVICE_HOSTS,
    UnknownAdapterError,
    available_adapters,
    resolve_adapters,
)
from olympus.athena.domain.assessment import AssessmentState
from olympus.athena.domain.contracts import AssessmentPlan, PlanValidationError, Target
from olympus.athena.scope import ensure_web_target_allowed, scoped_address_policy
from olympus.core.contracts import ContractCompatibilityError
from olympus.core.coverage import RunStatus, classify_run_status, exit_code_for
from olympus.core.execution import safe_terminal_text
from olympus.core.exit_codes import ExitCode
from olympus.core.fileio import read_regular_text
from olympus.core.http import UrllibHttpClient
from olympus.core.i18n import msg, say
from olympus.core.models import Finding
from olympus.core.observability import (
    Correlation,
    Observability,
    ObservabilityConfigurationError,
    observability_from_config,
)
from olympus.core.output import OutputFormat, render
from olympus.engines.evidence import EvidenceError, Signer, signer_from_environment
from olympus.vulcan.enrichment import (
    EnrichmentError,
    FindingEnrichment,
    LocalCatalogs,
    enrich_findings,
    parse_epss_response,
    parse_kev_catalog,
    prioritize,
)
from olympus.vulcan.pdf import PdfUnavailableError

app = typer.Typer(help="Athena — assessment orchestration.", no_args_is_help=True)
plan_app = typer.Typer(help="Plan validation utilities.", no_args_is_help=True)
store_app = typer.Typer(help="Back up and restore the Athena SQLite store.", no_args_is_help=True)
app.add_typer(plan_app, name="plan")
app.add_typer(store_app, name="store")

_DB_NAME = "athena.db"

#: Upper bound for a local KEV/EPSS feed file read during offline enrichment.
_MAX_FEED_BYTES = 25_000_000


def _open_repository(storage: Path) -> SqliteAssessmentRepository:
    return SqliteAssessmentRepository(storage / _DB_NAME)


def _backup_payload(info: AthenaBackupInfo) -> dict[str, object]:
    return {
        "schema_version": info.schema_version,
        "plan_count": info.plan_count,
        "assessment_count": info.assessment_count,
        "job_count": info.job_count,
        "result_count": info.result_count,
        "audit_event_count": info.audit_event_count,
        "size_bytes": info.size_bytes,
        "sha256": info.sha256,
    }


@store_app.command("backup")
def store_backup(
    storage: Path = typer.Option(..., "--storage", help="Directory holding athena.db."),
    output: Path = typer.Option(..., "--output", help="Snapshot destination."),
) -> None:
    """Create an atomic, verified snapshot of athena.db only."""
    database = storage / _DB_NAME
    if database.is_symlink() or not database.is_file():
        typer.echo(
            say("athena: backup failed: Athena database does not exist as a regular file"), err=True
        )
        raise typer.Exit(code=ExitCode.FAILED)
    repository = _open_repository(storage)
    try:
        info = repository.backup(output)
    except (OSError, ValueError, sqlite3.Error) as exc:
        typer.echo(say("athena: backup failed: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.FAILED) from exc
    finally:
        repository.close()
    typer.echo(json.dumps(_backup_payload(info), indent=2, sort_keys=True))


@store_app.command("verify-backup")
def store_verify_backup(
    backup: Path = typer.Option(..., "--backup", help="Snapshot file to verify."),
) -> None:
    """Verify one Athena snapshot, including stored plan/result contracts."""
    try:
        info = SqliteAssessmentRepository.verify_backup(backup)
    except (OSError, ValueError, sqlite3.Error) as exc:
        typer.echo(say("athena: backup verification failed: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.FAILED) from exc
    typer.echo(json.dumps(_backup_payload(info), indent=2, sort_keys=True))


@store_app.command("restore-backup")
def store_restore_backup(
    backup: Path = typer.Option(..., "--backup", help="Verified Athena snapshot."),
    storage: Path = typer.Option(..., "--storage", help="New empty storage directory."),
) -> None:
    """Restore athena.db to an absent destination; stop writers before cutover."""
    try:
        info = SqliteAssessmentRepository.restore_backup(backup, storage / _DB_NAME)
    except (OSError, ValueError, sqlite3.Error) as exc:
        typer.echo(say("athena: restore failed: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.FAILED) from exc
    typer.echo(json.dumps(_backup_payload(info), indent=2, sort_keys=True))


@plan_app.command("validate")
def plan_validate(
    path: Path = typer.Argument(..., help="Path to the assessment plan JSON file."),
) -> None:
    """Validate a plan file against the Athena contract and adapter registry."""
    try:
        plan = load_plan_file(path)
    except PlanValidationError as exc:
        typer.echo(say("athena: invalid plan: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    typer.echo(
        json.dumps(
            {
                "valid": True,
                "engagement_id": plan.engagement_id,
                "name": plan.name,
                "targets": len(plan.targets),
                "adapters": list(plan.adapters),
                "plan_digest": plan.digest(),
                "scope_digest": plan.scope_digest(),
            },
            indent=2,
            sort_keys=True,
        )
    )


def _parse_target(raw: str) -> Target:
    """Parse a ``kind:value`` CLI target into a validated :class:`Target`.

    The value may itself contain colons (a URL), so only the first colon
    separates the kind from the value. Normalization and shape validation are
    delegated to the contract, which rejects spaces and empty values.
    """
    kind, separator, value = raw.partition(":")
    if not separator or not value:
        raise PlanValidationError(
            msg(
                "target must be 'kind:value' (domain:example.com or url:https://host/app): %(raw)s",
                raw=repr(raw),
            )
        )
    if kind not in ("domain", "url"):
        raise PlanValidationError(
            msg(
                "target kind must be 'domain' or 'url', not %(kind)s: %(raw)s",
                kind=repr(kind),
                raw=repr(raw),
            )
        )
    return Target(kind=kind, value=value)  # type: ignore[arg-type]


@plan_app.command("from-profile")
def plan_from_profile(
    profile: str = typer.Argument(..., help="Profile id: 'light' or 'deep'."),
    engagement: str = typer.Option(
        ..., "--engagement", help="Engagement id; must match the authorization."
    ),
    approval: str = typer.Option(
        ..., "--approval", help="Authorization/approval reference (never a secret)."
    ),
    target: list[str] = typer.Option(
        ...,
        "--target",
        help="Target as kind:value (domain:example.com or url:https://host/app). Repeatable.",
    ),
    allowed_domain: list[str] = typer.Option(
        ..., "--allowed-domain", help="A domain the engagement authorizes. Repeatable."
    ),
    name: str | None = typer.Option(
        None, "--name", help="Plan name; defaults to the profile title."
    ),
    confirm: bool = typer.Option(
        False,
        "--confirm",
        help="Assert authorization is confirmed for this engagement. Required: "
        "a profile never self-authorizes a run.",
    ),
    report_format: list[str] | None = typer.Option(
        None, "--report-format", help="Report format(s): json, markdown, html, pdf. Repeatable."
    ),
    output: Path | None = typer.Option(
        None, "--output", help="Write the plan JSON here instead of to stdout."
    ),
) -> None:
    """Generate a validated assessment plan from a named scan profile.

    The profile supplies the adapters and safe limits; you supply the authorized
    target(s), the engagement scope and the authorization reference. No target
    is ever assumed, and ``--confirm`` is required, so a plan is never silently
    marked authorized. The emitted JSON can be run directly with ``athena run``.
    """
    if not confirm:
        typer.echo(
            say(
                "athena: authorization must be confirmed with --confirm; a profile never "
                "self-authorizes a run"
            ),
            err=True,
        )
        raise typer.Exit(code=ExitCode.USAGE)
    try:
        selected = get_profile(profile)
        targets = tuple(_parse_target(item) for item in target)
        plan = selected.build_plan(
            engagement_id=engagement,
            approval_reference=approval,
            targets=targets,
            allowed_domains=tuple(allowed_domain),
            name=name,
            confirmed=confirm,
            report_formats=tuple(report_format) if report_format else None,
        )
    except UnknownProfileError as exc:
        typer.echo(say("athena: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    except (PlanValidationError, ValueError) as exc:
        typer.echo(say("athena: cannot build plan: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc

    plan_json = json.dumps(plan.model_dump(mode="json"), indent=2, sort_keys=True)
    if output is not None:
        output.write_text(plan_json + "\n", encoding="utf-8")
        typer.echo(
            say(
                "athena: wrote %(profile_id)s plan to %(output)s",
                profile_id=selected.profile_id,
                output=output,
            ),
            err=True,
        )
    else:
        typer.echo(plan_json)


def _exit_code_for(outcome: RunOutcome) -> int:
    """Map an assessment's terminal state onto the canonical Olympus exit codes.

    These are the same codes every other module uses (see
    :mod:`olympus.core.exit_codes`): a partial run is ``5`` rather than being
    reported as findings, and a failure is ``6`` rather than ``4``, which is
    reserved for a missing authorization flag.
    """
    if outcome.state is AssessmentState.SUCCEEDED:
        status = classify_run_status(len(outcome.findings))
        return int(exit_code_for(status))
    if outcome.state is AssessmentState.PARTIAL:
        return int(exit_code_for(RunStatus.PARTIAL))
    if outcome.state is AssessmentState.CANCELLED:
        return int(exit_code_for(RunStatus.CANCELLED))
    return int(exit_code_for(RunStatus.FAILED))


@app.command()
def run(
    path: Path = typer.Argument(..., help="Path to the assessment plan JSON file."),
    storage: Path = typer.Option(..., "--storage", help="Directory for the Athena database."),
    report: bool = typer.Option(
        False, "--report", help="Write a findings report into the storage directory."
    ),
    enrich_kev: Path | None = typer.Option(
        None,
        "--enrich-kev",
        help="Local CISA KEV catalogue JSON: overlay known-exploited status on findings (offline).",
    ),
    enrich_epss: Path | None = typer.Option(
        None,
        "--enrich-epss",
        help="Local FIRST EPSS response JSON: overlay exploit-probability on findings (offline).",
    ),
    evidence_dir: Path | None = typer.Option(
        None,
        "--evidence-dir",
        help="Write immutable signed evidence for every Athena Themis attempt; requires "
        "OLYMPUS_EVIDENCE_SIGNING_KEY_FILE.",
    ),
) -> None:
    """Execute an assessment plan end to end and persist its results.

    With ``--enrich-kev``/``--enrich-epss`` the findings are overlaid with CISA
    KEV and FIRST EPSS from **local** feed files (no network) and re-ordered by
    real-world risk (KEV -> EPSS -> CVSS -> severity), so the report leads with
    what an operator should fix first. The enrichment overlay is also written as
    a ``<assessment_id>.enriched.json`` sidecar next to the report.
    """
    try:
        plan = load_plan_file(path)
    except PlanValidationError as exc:
        typer.echo(say("athena: invalid plan: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc

    try:
        observability = observability_from_config()
    except ObservabilityConfigurationError as exc:
        typer.echo(say("athena: observability configuration error: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc

    evidence_signer: Signer | None = None
    if evidence_dir is not None:
        try:
            evidence_signer = signer_from_environment()
        except EvidenceError as exc:
            observability.shutdown()
            typer.echo(safe_terminal_text(say("athena: %(exc)s", exc=exc)), err=True)
            raise typer.Exit(code=ExitCode.USAGE) from exc
    if "themis" in plan.adapters:
        from olympus.themis.config import ThemisConfigError, live_enabled

        try:
            live_themis = live_enabled()
        except ThemisConfigError as exc:
            observability.shutdown()
            typer.echo(say("athena: Themis execution error: %(exc)s", exc=exc), err=True)
            raise typer.Exit(code=ExitCode.FAILED) from exc
        if live_themis and (evidence_dir is None or evidence_signer is None):
            observability.shutdown()
            typer.echo(
                say(
                    "athena: live Themis steps require --evidence-dir and "
                    "OLYMPUS_EVIDENCE_SIGNING_KEY_FILE"
                ),
                err=True,
            )
            raise typer.Exit(code=ExitCode.USAGE)

    repository = _open_repository(storage)
    try:
        coordinator = _build_coordinator(
            plan,
            repository,
            observability,
            evidence_dir=evidence_dir,
            evidence_signer=evidence_signer,
        )
        try:
            outcome = coordinator.run(plan)
        except UnknownAdapterError as exc:
            typer.echo(say("athena: %(exc)s", exc=exc), err=True)
            raise typer.Exit(code=ExitCode.USAGE) from exc

        findings: list[Finding] = list(outcome.findings)
        enrichments: list[FindingEnrichment] | None = None
        if enrich_kev is not None or enrich_epss is not None:
            try:
                catalogs = _load_local_catalogs(enrich_kev, enrich_epss)
            except (EnrichmentError, OSError, ValueError) as exc:
                typer.echo(say("athena: enrichment feed error: %(exc)s", exc=exc), err=True)
                raise typer.Exit(code=ExitCode.USAGE) from exc
            enrichments = enrich_findings(findings, kev=catalogs.kev, epss=catalogs.epss)
            # Lead with real-world risk: KEV first, then EPSS, then CVSS/severity.
            findings = [finding for finding, _ in prioritize(findings, enrichments)]

        summary: dict[str, object] = {
            "assessment_id": outcome.assessment_id,
            "state": outcome.state.value,
            "findings": len(findings),
        }
        if enrichments is not None:
            summary["kev_hits"] = sum(1 for item in enrichments if item.in_kev)
        typer.echo(json.dumps(summary, indent=2, sort_keys=True))

        if report:
            _write_report(
                plan, outcome.assessment_id, findings, storage, observability, enrichments
            )
        if enrichments is not None:
            _write_enrichment(outcome.assessment_id, findings, enrichments, storage)
    finally:
        repository.close()
        observability.shutdown()
    raise typer.Exit(code=_exit_code_for(outcome))


def _load_local_catalogs(kev_path: Path | None, epss_path: Path | None) -> LocalCatalogs:
    """Load KEV/EPSS catalogues from local feed files for offline enrichment."""
    kev = {}
    epss = {}
    if kev_path is not None:
        kev = parse_kev_catalog(
            read_regular_text(kev_path, max_bytes=_MAX_FEED_BYTES, label="KEV catalogue")
        )
    if epss_path is not None:
        epss = parse_epss_response(
            read_regular_text(epss_path, max_bytes=_MAX_FEED_BYTES, label="EPSS feed")
        )
    return LocalCatalogs(kev=kev, epss=epss)


def _write_enrichment(
    assessment_id: str,
    findings: list[Finding],
    enrichments: list[FindingEnrichment],
    storage: Path,
) -> None:
    """Write the KEV/EPSS overlay as a risk-ordered sidecar next to the report."""
    by_id = {item.finding_id: item for item in enrichments}
    ordered = [by_id[finding.finding_id].to_dict() for finding in findings]
    target = storage / f"{assessment_id}.enriched.json"
    target.write_text(json.dumps(ordered, indent=2, sort_keys=True), encoding="utf-8")
    typer.echo(say("athena: wrote enrichment overlay to %(target)s", target=target), err=True)


def _build_coordinator(
    plan: AssessmentPlan,
    repository: SqliteAssessmentRepository,
    observability: Observability | None = None,
    *,
    evidence_dir: Path | None = None,
    evidence_signer: Signer | None = None,
) -> Coordinator:
    def _redirect_validator(allowed: tuple[str, ...]) -> Callable[[str], None]:
        def validate(url: str) -> None:
            # urllib invokes this before every redirect hop is followed. Re-run
            # both the scope and DNS-aware SSRF checks for the new location.
            ensure_web_target_allowed("url", url, allowed)

        return validate

    def _client(allowed: tuple[str, ...]) -> UrllibHttpClient:
        # The redirect validator authorizes each destination URL; the address
        # policy re-authorizes the host and pins the socket to the very address
        # it approved, so no DNS answer can change between check and connect.
        return UrllibHttpClient.from_config(
            redirect_validator=_redirect_validator(allowed),
            address_policy=scoped_address_policy(allowed),
        )

    # Target adapters may only reach the engagement's own hosts; the DoH/RDAP
    # adapters may only reach their fixed service hosts, which are never in the
    # engagement scope. One client each, so neither can reach the other's set.
    target_http = _client(plan.scope.allowed_domains)
    service_http = _client(SERVICE_HOSTS)
    return Coordinator(
        repository=repository,
        audit=SqliteAuditSink(repository),
        clock=SystemClock(),
        ids=CoreIdProvider(),
        resolver=lambda names: resolve_adapters(names, target_http, service_http=service_http),
        observability=observability,
        evidence_dir=evidence_dir,
        evidence_signer=evidence_signer,
    )


def _write_report(
    plan: AssessmentPlan,
    assessment_id: str,
    findings: list[Finding],
    storage: Path,
    observability: Observability | None = None,
    enrichments: list[FindingEnrichment] | None = None,
) -> None:
    telemetry = observability or Observability()
    renderer = VulcanReportRenderer(plan.engagement_id)
    suffixes = {"markdown": "md", "html": "html", "pdf": "pdf", "json": "json"}
    for fmt in plan.output.report_formats:
        target = storage / f"{assessment_id}.report.{suffixes.get(fmt, 'json')}"
        if fmt == "pdf":
            try:
                target.write_bytes(renderer.render_pdf(findings, enrichments))
            except PdfUnavailableError as exc:
                typer.echo(say("athena: %(exc)s", exc=exc), err=True)
                raise typer.Exit(code=ExitCode.USAGE) from exc
        else:
            target.write_text(renderer.render(findings, fmt), encoding="utf-8")
        with telemetry.span(
            "athena.report",
            Correlation(assessment_id=assessment_id, report_id=target.name),
        ):
            telemetry.artifact_created("athena", "report", fmt)
        typer.echo(
            say("athena: wrote %(fmt)s report to %(target)s", fmt=fmt, target=target), err=True
        )


@app.command()
def status(
    assessment_id: str = typer.Argument(..., help="Assessment ID to inspect."),
    storage: Path = typer.Option(..., "--storage", help="Directory for the Athena database."),
) -> None:
    """Print the persisted state of an assessment and its jobs."""
    repository = _open_repository(storage)
    try:
        assessment = repository.load_assessment(assessment_id)
        if assessment is None:
            typer.echo(
                say("athena: assessment not found: %(assessment_id)s", assessment_id=assessment_id),
                err=True,
            )
            raise typer.Exit(code=ExitCode.USAGE)
        payload = {
            "assessment_id": assessment.assessment_id,
            "plan_id": assessment.plan_id,
            "state": assessment.state.value,
            "jobs": [
                {
                    "job_id": job.job_id,
                    "adapter": job.adapter,
                    "target": job.target_value,
                    "state": job.state.value,
                    "error_code": job.error_code,
                }
                for job in assessment.jobs
            ],
        }
    finally:
        repository.close()
    typer.echo(json.dumps(payload, indent=2, sort_keys=True))


@app.command()
def cancel(
    assessment_id: str = typer.Argument(..., help="Assessment ID to cancel."),
    storage: Path = typer.Option(..., "--storage", help="Directory for the Athena database."),
) -> None:
    """Cancel a persisted, non-terminal assessment and its open jobs."""
    repository = _open_repository(storage)
    try:
        coordinator = Coordinator(
            repository=repository,
            audit=SqliteAuditSink(repository),
            clock=SystemClock(),
            ids=CoreIdProvider(),
            resolver=lambda names: {},
        )
        try:
            state = coordinator.cancel(assessment_id)
        except LookupError as exc:
            typer.echo(say("athena: %(exc)s", exc=exc), err=True)
            raise typer.Exit(code=ExitCode.USAGE) from exc
    finally:
        repository.close()
    typer.echo(json.dumps({"assessment_id": assessment_id, "state": state.value}, sort_keys=True))


@app.command()
def recover(
    storage: Path = typer.Option(..., "--storage", help="Directory for the Athena database."),
) -> None:
    """Settle assessments left running after a crash (interrupted jobs fail closed)."""
    repository = _open_repository(storage)
    try:
        coordinator = Coordinator(
            repository=repository,
            audit=SqliteAuditSink(repository),
            clock=SystemClock(),
            ids=CoreIdProvider(),
            resolver=lambda names: {},
        )
        settled = coordinator.recover()
    finally:
        repository.close()
    typer.echo(json.dumps({"recovered": settled}, sort_keys=True))


@app.command()
def adapters() -> None:
    """List the assessment adapters available in the closed registry."""
    typer.echo(json.dumps({"adapters": list(available_adapters())}, sort_keys=True))


@app.command("profiles")
def list_profiles() -> None:
    """List the named scan profiles and the adapters each one runs.

    Profiles are inspectable and carry no targets: use ``athena plan
    from-profile`` to turn one into a runnable plan for an authorized target.
    """
    typer.echo(
        json.dumps(
            {"profiles": [profile.describe() for profile in scan_profiles()]},
            indent=2,
            sort_keys=True,
        )
    )


@app.command()
def purple(
    events: Path = typer.Option(
        ...,
        "--events",
        help="Attack telemetry NDJSON to replay (olympus.event records). Scope-safe: "
        "it is replayed through the detections, nothing is executed against a target.",
    ),
    technique: list[str] = typer.Option(
        ...,
        "--technique",
        help="An ATT&CK technique the attack exercised (repeatable, min 1) — the red-team "
        "plan the detection outcome is scored against, e.g. T1059 or T1562.001.",
    ),
    rules: Path = typer.Option(
        Path("examples/input/apollo-ad"), "--rules", help="Directory of YAML detection rules."
    ),
    output_format: OutputFormat = typer.Option(
        OutputFormat.TABLE, "--format", help="Render as a table (human) or json (machine)."
    ),
    strict: bool = typer.Option(
        False, "--strict", help="Exit non-zero when any planned technique was missed (a gap)."
    ),
    deadline: float = typer.Option(600.0, "--deadline"),
) -> None:
    """Purple-team detection exercise: did the detections catch the attack (`PURPLE-1`)?

    Replays the attack telemetry through the Apollo detection set (the same engine
    as ``apollo run`` — never a parallel one) and scores each planned ATT&CK
    technique as **detected** (a rule fired carrying it) or **missed** (a real
    detection gap). It is an honest replay, not exploitation: no network activity,
    nothing attacked. A missed technique is never counted as detected because a
    rule exists on paper. Exit code ``1`` under ``--strict`` when any technique was
    missed. Demonstrating detection against a live authorized attack still needs
    the reproducible lab (`PURPLE-2`).
    """
    from olympus.apollo.application import ApolloApplicationService, ApolloRunRequest
    from olympus.athena.purple import PurpleExerciseReport, evaluate_detection_exercise

    try:
        outcome = ApolloApplicationService().run(
            ApolloRunRequest(rules_path=rules, events_path=events, deadline_seconds=deadline)
        )
        report: PurpleExerciseReport = evaluate_detection_exercise(
            outcome.alerts, technique, events_total=outcome.events
        )
    except (ContractCompatibilityError, OSError, TimeoutError, ValueError) as exc:
        typer.echo(
            safe_terminal_text(say("athena: purple exercise error: %(exc)s", exc=exc)), err=True
        )
        raise typer.Exit(code=ExitCode.USAGE) from exc

    if output_format is OutputFormat.JSON:
        typer.echo(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    else:
        records: list[dict[str, object]] = [
            {
                "technique": outcome_item.technique,
                "result": outcome_item.result.value,
                "fired_rules": ", ".join(outcome_item.fired_rules) or "—",
            }
            for outcome_item in report.outcomes
        ]
        typer.echo(
            render(
                records,
                ["technique", "result", "fired_rules"],
                output_format,
                title=say("Purple-team detection outcome (replay; not a live attack)"),
            )
        )
    summary = report.summary()
    typer.echo(
        safe_terminal_text(
            say(
                "athena: %(detected)s/%(planned)s technique(s) detected "
                "(%(missed)s missed), %(alerts)s alert(s) over %(events)s event(s)",
                **summary,
            )
        ),
        err=True,
    )
    if strict and report.has_gaps:
        raise typer.Exit(code=int(ExitCode.FINDINGS))
