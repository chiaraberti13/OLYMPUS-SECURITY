"""How jobs, findings, engines and reports are shown, shared by the page areas."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from datetime import UTC, datetime

from fastapi import HTTPException
from starlette.responses import Response

from olympus.core.enums import FindingStatus, Severity
from olympus.core.i18n import msg
from olympus.core.models import Asset, Finding
from olympus.integrations.activity import RiskClass
from olympus.themis.jobs import TERMINAL_STATES, JobCheckpoint, JobState, ThemisJob
from olympus.themis.web_context import safe
from olympus.vulcan.report import (
    ReportSection,
    build_report_model,
    render_report_csv,
    render_report_html,
    render_report_markdown,
)
from olympus.vulcan.sarif import findings_to_sarif
from olympus.vulcan.view import FindingView

#: Human labels for the job lifecycle. Sub-phases the store does not record
#: (parsing/normalising) are not invented here: an honest state never implies
#: coverage the worker has not reported.
STATE_LABELS: dict[JobState, str] = {
    JobState.QUEUED: msg("Queued"),
    JobState.RUNNING: msg("Running"),
    JobState.SUCCEEDED: msg("Completed"),
    JobState.PARTIAL: msg("Partial coverage"),
    JobState.FAILED: msg("Failed"),
    JobState.TIMED_OUT: msg("Timed out"),
    JobState.CANCELLED: msg("Cancelled"),
    JobState.POLICY_DENIED: msg("Blocked by policy"),
}


#: What the last recorded checkpoint tells the operator about the target.
CHECKPOINT_LABELS: dict[JobCheckpoint, str] = {
    JobCheckpoint.CHECKING: msg("Checking authorization and tools; the target was not contacted"),
    JobCheckpoint.SCANNING: msg("Scan started; the target may have been contacted"),
}


def when(moment: datetime) -> str:
    """Show an instant to a person: to the second, always in UTC."""
    return moment.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def present_job(job: ThemisJob) -> dict[str, object]:
    """Project one job into a redacted, interface-agnostic view for the UI."""
    result = job.result if isinstance(job.result, dict) else None
    finding_count = result.get("finding_count") if result else None
    return {
        "job_id": job.job_id,
        "scanner": job.scanner,
        "target": safe(job.target),
        "target_kind": job.target_kind,
        "scope_name": job.scope_name,
        "state": job.state.value,
        "state_label": STATE_LABELS.get(job.state, job.state.value),
        "is_terminal": job.state in TERMINAL_STATES,
        "attempts": job.attempts,
        "max_attempts": job.max_attempts,
        "engine_profile": job.engine_profile,
        "timeout_seconds": job.timeout_seconds,
        "checkpoint_label": CHECKPOINT_LABELS.get(job.checkpoint)
        if job.checkpoint and job.state not in {JobState.SUCCEEDED, JobState.PARTIAL}
        else None,
        "created_at": when(job.created_at),
        "updated_at": when(job.updated_at),
        "finished_at": when(job.finished_at) if job.finished_at else None,
        "error": safe(job.error) if job.error else None,
        "finding_count": finding_count if isinstance(finding_count, int) else None,
    }


#: Short, non-alarming label per risk class for badges in the guided flow.
RISK_LABELS: dict[RiskClass, str] = {
    RiskClass.PASSIVE: msg("Passive"),
    RiskClass.ACTIVE: msg("Active"),
    RiskClass.INTRUSIVE: msg("Intrusive"),
    RiskClass.DESTRUCTIVE_PROHIBITED: msg("Prohibited"),
}


def engine_preflight_summary(
    scanner: str | None, *, allow_missing: bool = False
) -> dict[str, object] | None:
    """Governed-engine readiness for ``scanner`` via the shared offline preflight (TOOLS-4.1).

    Read-only and advisory: reports whether the mandatory engines (``nmap``/``nuclei``/``httpx``)
    plus the named scanner (when supplied) are installed and pinned on this node, so Web surfaces
    can warn *before* a job is queued. ``allow_missing`` is passed to the same shared core used by
    CLI/API: it can degrade only an optional command dependency; mandatory and explicitly named
    engines still block. The worker remains the fail-closed authority. Returns ``None`` when the
    check cannot run, degrading to an honest note.
    """
    try:
        from olympus.engines.cli import system_environment
        from olympus.engines.preflight import build_preflight_report, preflight_for_scanner

        report = build_preflight_report(
            preflight_for_scanner(system_environment(), scanner, allow_missing=allow_missing)
        )
    except (OSError, ValueError):
        return None
    return {
        "ready": report.ready,
        "exit_code": report.exit_code,
        "required": list(report.required),
        "blocking": [
            {"name": item.name, "state": item.state, "install_command": item.install_command}
            for item in report.blocking
        ],
        "degraded": [
            {
                "name": item.name,
                "state": item.state,
                "detail": item.detail,
                "install_command": item.install_command,
            }
            for item in report.degraded
        ],
    }


#: Human labels for each severity, for a badge in the findings view.
SEVERITY_LABELS: dict[Severity, str] = {
    Severity.CRITICAL: msg("Critical"),
    Severity.HIGH: msg("High"),
    Severity.MEDIUM: msg("Medium"),
    Severity.LOW: msg("Low"),
    Severity.INFO: msg("Info"),
}


#: Human labels for each lifecycle status (ROADMAP ``WEB-C``). The workflow and
#: its legal transitions are owned by :mod:`olympus.core.finding_lifecycle`; the
#: page only renders these labels, it never decides what a transition means.
FINDING_STATUS_LABELS: dict[FindingStatus, str] = {
    FindingStatus.NEW: msg("New"),
    FindingStatus.TRIAGED: msg("Triaged"),
    FindingStatus.CONFIRMED: msg("Confirmed"),
    FindingStatus.FALSE_POSITIVE: msg("False positive"),
    FindingStatus.ACCEPTED: msg("Accepted risk"),
    FindingStatus.IN_REMEDIATION: msg("In remediation"),
    FindingStatus.CLOSED: msg("Closed"),
}


def present_finding_row(view: FindingView) -> dict[str, object]:
    """Project one finding into a redacted, interface-agnostic list row.

    The compact cells come from :meth:`FindingView.row` (the single tested place
    that renders list columns), so the browser shows the same risk, severity,
    status, asset, source, CVE and KEV values as the CLI and never re-derives
    them. ``title``/``asset`` are already terminal-safe from the view.
    """
    finding = view.finding
    row = view.row()
    return {
        "finding_id": finding.finding_id,
        "risk": row["risk"],
        "severity": finding.severity.value,
        "severity_label": SEVERITY_LABELS.get(finding.severity, finding.severity.value),
        "status": finding.status.value,
        "status_label": FINDING_STATUS_LABELS.get(finding.status, finding.status.value),
        "title": row["title"],
        "asset": row["asset"],
        "source": finding.source.value,
        "cve": row["cve"],
        "kev": finding.kev,
    }


#: The formats a report can be downloaded in, with media type and file extension.
REPORT_FORMATS: dict[str, tuple[str, str]] = {
    "json": ("application/json", "json"),
    "md": ("text/markdown; charset=utf-8", "md"),
    "html": ("text/html; charset=utf-8", "html"),
    "sarif": ("application/sarif+json", "sarif.json"),
    "csv": ("text/csv; charset=utf-8", "csv"),
    "pdf": ("application/pdf", "pdf"),
}


def report_format(requested: str) -> str:
    """Return the report format asked for, or refuse the request with 422."""
    chosen = requested.strip().lower()
    chosen = "md" if chosen == "markdown" else chosen
    if chosen not in REPORT_FORMATS:
        raise HTTPException(
            status_code=422, detail=msg("format must be one of json, md, html, sarif, csv, pdf")
        )
    return chosen


def report_download(
    label: str,
    assets: Sequence[Asset],
    findings: Sequence[Finding],
    chosen: str,
    *,
    section: ReportSection = "full",
) -> Response:
    """Render one report with the Vulcan engines and serve it as a download.

    ``label`` is the report's human heading. The download name uses a filesystem-safe
    slug of it, so it cannot inject into the ``Content-Disposition`` header. The section
    applies to Markdown and HTML; the other formats always hold everything.
    """
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", label).strip("-")[:64] or "olympus-findings"
    report = build_report_model(label, assets, findings, [])
    body: str | bytes
    if chosen == "json":
        body = json.dumps(report.model_dump(mode="json"), indent=2, sort_keys=True) + "\n"
    elif chosen == "sarif":
        body = json.dumps(findings_to_sarif(findings), indent=2, sort_keys=True) + "\n"
    elif chosen == "md":
        body = render_report_markdown(report, section=section)
    elif chosen == "csv":
        # The renderer neutralises spreadsheet formulas in the cells.
        body = render_report_csv(report)
    elif chosen == "pdf":
        # Needs the optional 'report' extra (reportlab).
        from olympus.vulcan.pdf import PdfUnavailableError, render_report_pdf

        try:
            body = render_report_pdf(report)
        except PdfUnavailableError as exc:
            raise HTTPException(status_code=503, detail=safe(str(exc))) from exc
    else:
        body = render_report_html(report, section=section)
    media_type, extension = REPORT_FORMATS[chosen]
    return Response(
        content=body,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="olympus-report-{slug}.{extension}"',
            "Cache-Control": "no-store",
            "Vary": "Accept-Language, Cookie",
        },
    )
