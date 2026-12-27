"""Native Themis web control plane (FastAPI + Jinja2 + server-sent events).

CLI, TUI, API and Web are different interfaces over the *same* core use cases.
This module adds a browser interface on top of the authenticated Themis API
without duplicating any security logic: it drives the identical
:class:`~olympus.themis.jobs.ThemisJobStore`, the identical registered-scope
resolution and the identical redacted audit trail, so a job started from the
browser is indistinguishable — by policy and by audit — from one started on the
command line.

There is no ``POST /run-command`` and no arbitrary shell: the browser only ever
submits a typed request (``scanner``/``target``/``scope``) that the server
translates into the same scope- and policy-gated execution the CLI performs.

Hardening (all :data:`ROADMAP` ``WEB-A`` **P0**):

* authentication is a signed, ``HttpOnly`` + ``Secure`` + ``SameSite=Strict``
  session cookie minted only from a valid API credential;
* every state-changing form carries a synchroniser CSRF token bound to the
  session, checked in constant time;
* a restrictive Content-Security-Policy with **no inline script or style**
  (scripts and styles are same-origin static files) plus the API's security
  headers and bounded request body;
* all target-influenced text is stripped of terminal control sequences and
  URL secrets before rendering, and Jinja2 autoescaping defuses HTML
  (``SEC-H``).
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import math
import re
import secrets
import sqlite3
import time
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, cast
from urllib.parse import urlencode

from fastapi import Depends, FastAPI, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import ValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.base import RequestResponseEndpoint
from starlette.responses import JSONResponse, Response

from olympus import __version__
from olympus.apollo.application import ApolloApplicationService
from olympus.apollo.attack import build_navigator_layer
from olympus.apollo.engine import evaluate_stream
from olympus.apollo.ingest import SkippedLine, parse_access_log, parse_windows_json, parse_zeek_json
from olympus.apollo.rules import DetectionRule
from olympus.argus.ct import CertificateTransparencyError, parse_crtsh_response
from olympus.artemis.fingerprint import Fingerprint, fingerprint_response
from olympus.artemis.http import HttpResponse
from olympus.athena.application.profiles import ScanProfile, UnknownProfileError, get_profile
from olympus.athena.application.profiles import profiles as scan_profiles
from olympus.athena.domain.contracts import AssessmentPlan, Target
from olympus.core.enums import FindingStatus, Severity, Source
from olympus.core.errors import format_validation_error
from olympus.core.execution import (
    StructuredAuditRecord,
    append_structured_audit,
    safe_terminal_text,
)
from olympus.core.finding_lifecycle import (
    SUPPRESSED_STATUSES,
    FindingTransitionError,
    allowed_transitions,
    close_after_retest,
    record_transition,
)
from olympus.core.i18n import LANGUAGES, Message, current_language, msg, say, tr
from olympus.core.models import Alert, Asset, Engagement, Event, Finding, Incident
from olympus.core.observability import Correlation, Observability, observability_from_config
from olympus.engagements.manifest import SignedEngagementManifest
from olympus.engagements.resolve import (
    EngagementStoreError,
    engagement_covers,
    load_engagements,
    require_engagement,
)
from olympus.findings.store import (
    FindingTransitionStoreError,
    SqliteFindingTransitionStore,
)
from olympus.helios.scanner import identify_banner, is_risky, sanitize_banner, service_for
from olympus.hermes.scanner import scan_text
from olympus.integrations.activity import (
    ACTIVITY_CATALOGUE,
    RISK_EXPLANATION,
    ActivityType,
    RiskClass,
    activity_info,
    profile,
    recommended_scanner,
    scanners_for_activity,
)
from olympus.integrations.capabilities import Capability, CapabilityState, inventory
from olympus.integrations.smartscan import (
    OBJECTIVE_SUMMARY,
    ScanObjective,
    SmartScanPlan,
    objectives,
    propose_pipeline,
)
from olympus.metis.extraction import EXTRACTION_FORMATS, extract_from_source
from olympus.minerva.custody import (
    CUSTODY_ED25519_PUBLIC_KEY_ENV,
    DEFAULT_MAX_ENTRIES,
    CustodyIntegrityError,
    LedgerInspection,
    inspect_ledger_text,
    load_custody_ed25519_public_key,
)
from olympus.minerva.triage import incident_status_breakdown, load_incidents
from olympus.proteus.campaign import validate_campaign_metadata
from olympus.themis.api import (
    MAX_REQUEST_BYTES,
    ApiSettings,
    JobSubmission,
    _registered_scope,
    _RegisterSource,
    _renew_request_lease,
    _trace_id,
    authorize_submission_manifest,
    verified_job_evidence,
)
from olympus.themis.concurrency import RequestConcurrencyGate
from olympus.themis.identity import IdentityError, RateLimiter
from olympus.themis.jobs import (
    TERMINAL_STATES,
    IdempotencyConflict,
    JobState,
    ThemisJob,
)
from olympus.themis.persistence import resolve_job_store
from olympus.themis.web_boundary import (
    READ_BUDGET_FACTOR,
    LoginThrottle,
    apply_security_headers,
    client_origin,
    is_https,
    parse_trusted_proxies,
)
from olympus.themis.web_language import (
    LANGUAGE_COOKIE,
    LANGUAGE_TTL_SECONDS,
    LanguageMiddleware,
    install_language_support,
    local_path,
)
from olympus.themis.web_nav import active_href, visible_groups
from olympus.themis.web_text import human_label
from olympus.vulcan.aggregate import (
    AggregationError,
    asset_breakdown,
    load_findings,
    severity_breakdown,
    source_breakdown,
)
from olympus.vulcan.attack import (
    ATTACK_MAP_VERSION,
    associate_all,
    tactic_counts,
    technique_counts,
)
from olympus.vulcan.compare import diff_findings
from olympus.vulcan.correlate import correlations_document
from olympus.vulcan.evidence_view import build_finding_evidence_view
from olympus.vulcan.explain import explain_finding
from olympus.vulcan.report import (
    ReportSection,
    build_report_model,
    render_report_csv,
    render_report_html,
    render_report_markdown,
)
from olympus.vulcan.sarif import findings_to_sarif
from olympus.vulcan.search import FindingFilter, search_findings
from olympus.vulcan.view import ABSENT, FindingView, rank_by_risk

#: Where bundled templates and static assets live, next to this module.
_PACKAGE_ROOT = Path(__file__).resolve().parent
TEMPLATES_DIR = _PACKAGE_ROOT / "web_templates"
STATIC_DIR = _PACKAGE_ROOT / "web_static"

SESSION_COOKIE = "olympus_session"
#: A browser session is deliberately short-lived; it is re-minted on login.
SESSION_TTL_SECONDS = 8 * 60 * 60
#: Upper bound on the pasted JSON for the correlations/explain knowledge views.
MAX_KNOWLEDGE_INPUT_BYTES = 2_000_000
#: Upper bound on findings correlated in one request (mirrors the API limit).
MAX_CORRELATION_FINDINGS = 2_000
#: Human labels for the job lifecycle. Sub-phases the store does not record
#: (parsing/normalising) are not invented here: an honest state never implies
#: coverage the worker has not reported.
_STATE_LABELS: dict[JobState, str] = {
    JobState.QUEUED: msg("Queued"),
    JobState.RUNNING: msg("Running"),
    JobState.SUCCEEDED: msg("Completed"),
    JobState.PARTIAL: msg("Partial coverage"),
    JobState.FAILED: msg("Failed"),
    JobState.TIMED_OUT: msg("Timed out"),
    JobState.CANCELLED: msg("Cancelled"),
    JobState.POLICY_DENIED: msg("Blocked by policy"),
}


def _return_path(request: Request) -> str:
    """Return the page to reopen after a language change.

    The answer to a submitted form has no address of its own, so its section opens.
    """
    if request.method in {"GET", "HEAD"}:
        query = request.url.query
        return local_path(f"{request.url.path}?{query}" if query else request.url.path)
    return active_href(request.url.path) or "/"


@dataclass(frozen=True)
class WebSession:
    """The authenticated identity behind one browser session."""

    identity_id: str
    nonce: str
    scopes: tuple[str, ...]


def _safe(text: str) -> str:
    """Render target-influenced text safely for a one-line web field.

    URL secrets and control characters are defanged centrally; Jinja2
    autoescaping then neutralises HTML before it reaches the page. A sentence of our
    own is shown in the reader's language; text from elsewhere is never translated.
    """
    return safe_terminal_text(tr(text) if isinstance(text, Message) else text)


def _when(moment: datetime) -> str:
    """Show an instant to a person: to the second, always in UTC."""
    return moment.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def _present_job(job: ThemisJob) -> dict[str, object]:
    """Project one job into a redacted, interface-agnostic view for the UI."""
    result = job.result if isinstance(job.result, dict) else None
    finding_count = result.get("finding_count") if result else None
    return {
        "job_id": job.job_id,
        "scanner": job.scanner,
        "target": _safe(job.target),
        "target_kind": job.target_kind,
        "scope_name": job.scope_name,
        "state": job.state.value,
        "state_label": _STATE_LABELS.get(job.state, job.state.value),
        "is_terminal": job.state in TERMINAL_STATES,
        "attempts": job.attempts,
        "max_attempts": job.max_attempts,
        "created_at": _when(job.created_at),
        "updated_at": _when(job.updated_at),
        "finished_at": _when(job.finished_at) if job.finished_at else None,
        "error": _safe(job.error) if job.error else None,
        "finding_count": finding_count if isinstance(finding_count, int) else None,
    }


#: Advanced-mode tool catalogue (WEB-7): grouped entry points for expert operators, each a
#: link to an endpoint that is *already* scope-gated server-side. The page only reads the
#: session's scopes to show what the identity may reach; it enforces nothing itself and adds
#: no security logic to the frontend. Tuple shape: (label, href, required_scope, description).
_ADVANCED_TOOLS: tuple[tuple[str, tuple[tuple[str, str, str, str], ...]], ...] = (
    (
        msg("Analysis"),
        (
            (
                msg("Correlations"),
                "/correlations",
                "findings:read",
                msg("Correlate findings and leads, each with its epistemic class."),
            ),
            (
                msg("Explain a finding"),
                "/explain",
                "findings:read",
                msg("Shared risk explanation for a single finding."),
            ),
            (
                msg("ATT&CK coverage"),
                "/findings/attack",
                "findings:read",
                msg("CWE→ATT&CK mapping with Navigator export."),
            ),
            (
                msg("Scan diff"),
                "/findings/diff",
                "findings:read",
                msg("Compare two scans to see what changed."),
            ),
        ),
    ),
    (
        msg("Execution"),
        (
            (
                msg("New assessment"),
                "/assessments/new",
                "jobs:write",
                msg("Launch a guided assessment on the shared engine."),
            ),
            (msg("Jobs"), "/jobs", "jobs:read", msg("Monitor, interpret and cancel jobs.")),
        ),
    ),
    (
        msg("Detection & CTI"),
        (
            (msg("Apollo"), "/apollo", "apollo:read", msg("Offline detection evaluation.")),
            (msg("Metis"), "/metis", "metis:read", msg("Extract and normalize IOCs offline.")),
            (
                msg("Minerva"),
                "/minerva",
                "minerva:read",
                msg("Verify custody-ledger integrity offline."),
            ),
        ),
    ),
)


#: Human, non-alarming titles for the uniform HTML error page (WEB-6), by HTTP status.
_ERROR_TITLES: dict[int, str] = {
    400: msg("Invalid request"),
    401: msg("Sign in required"),
    403: msg("Not allowed"),
    404: msg("Not found"),
    413: msg("Request too large"),
    422: msg("Invalid request"),
    429: msg("Too many requests"),
    503: msg("Service unavailable"),
}


#: Guided interpretation of each terminal job state (WEB-5): a plain-language headline, what
#: it means for trust, and a tone. The canonical states and their meaning are owned by
#: ``JobState``/``docs/run-status.md``; this only renders them for the operator and never
#: upgrades a partial or failed run into a clean one.
_OUTCOME_GUIDANCE: dict[str, tuple[str, str, str]] = {
    "succeeded": (
        msg("Assessment complete"),
        msg(
            "The scan finished with complete coverage. Review the findings below; no findings here "
            "means nothing was reported, not that the target is guaranteed safe."
        ),
        "ok",
    ),
    "partial": (
        msg("Complete, with partial coverage"),
        msg(
            "The scan ran but could not cover everything, so the result is not exhaustive. Treat a "
            "low or zero finding count with caution and re-run once the gap is resolved."
        ),
        "warn",
    ),
    "timed_out": (
        msg("Assessment timed out"),
        msg(
            "The scan was stopped at its deadline, so coverage is incomplete. Raise the timeout or "
            "narrow the scope and run it again."
        ),
        "warn",
    ),
    "failed": (
        msg("Assessment failed"),
        msg(
            "The scan did not complete, so there is no reliable result. Fix the cause shown below "
            "before relying on any output."
        ),
        "bad",
    ),
    "cancelled": (
        msg("Assessment cancelled"),
        msg("The scan was cancelled before it finished; no complete result was produced."),
        "bad",
    ),
    "policy_denied": (
        msg("Blocked by policy"),
        msg("The run was refused by an authorization or scope gate. Nothing was scanned."),
        "bad",
    ),
}


def _assessment_outcome(job: ThemisJob) -> dict[str, object] | None:
    """Interpret a terminal job for the guided wizard (WEB-5), or None while it is active.

    Renders the canonical state as guidance and makes partial coverage explicit (TOOLS-4.4):
    a partial run never reads as clean, and the partial reason or error is surfaced, not hidden.
    """
    if job.state not in TERMINAL_STATES:
        return None
    headline, explanation, tone = _OUTCOME_GUIDANCE.get(
        job.state.value, (job.state.value, "", "warn")
    )
    result = job.result if isinstance(job.result, dict) else None
    partial = bool(result.get("partial")) if result else job.state.value == "partial"
    reason = None
    if result and isinstance(result.get("partial_reason"), str):
        reason = _safe(str(result["partial_reason"]))
    elif job.error:
        reason = _safe(job.error)
    finding_count = result.get("finding_count") if result else None
    return {
        "headline": headline,
        "explanation": explanation,
        "tone": tone,
        "partial": partial,
        "reason": reason,
        "finding_count": finding_count if isinstance(finding_count, int) else None,
    }


def _present_engagement(engagement: Engagement) -> dict[str, object]:
    """Project one engagement into a redacted, interface-agnostic view.

    Scope entries, name and client originate from the operator, not a target,
    but they still pass through :func:`_safe` so the engagement list cannot be
    used to smuggle control bytes into the operator's terminal or page.
    """
    return {
        "engagement_id": engagement.engagement_id,
        "name": _safe(engagement.name),
        "client": _safe(engagement.client),
        "status": engagement.status.value,
        "included": [_safe(entry) for entry in engagement.scope.included],
        "excluded": [_safe(entry) for entry in engagement.scope.excluded],
        "authorization_reference": _safe(engagement.authorization_reference),
        "tags": [_safe(tag) for tag in engagement.tags],
        "digest": engagement.digest(),
        "created_at": engagement.created_at.isoformat(),
        "updated_at": engagement.updated_at.isoformat(),
    }


#: Human, non-alarming labels for each operational readiness state. The state
#: itself is computed by the capability system, never by the GUI, so the page
#: cannot make a non-adapted scanner look executable.
_CAPABILITY_STATE_LABELS: dict[CapabilityState, str] = {
    CapabilityState.READY: msg("Ready"),
    CapabilityState.ADAPTER_MISSING: msg("No Olympus adapter"),
    CapabilityState.DEPENDENCY_MISSING: msg("Engine not installed"),
    CapabilityState.CONFIGURATION_MISSING: msg("Not configured"),
}


def _present_capability(capability: Capability) -> dict[str, object]:
    """Project one capability record into an interface-agnostic view for the UI.

    Every field is taken verbatim from the capability/registry system
    (:func:`olympus.integrations.capabilities.inventory`) — the same source the
    CLI (``olympus themis capabilities``) and the API (``/api/v1/capabilities``)
    read. Nothing is hardcoded in the GUI, so an engine that is catalogued but
    not adapted is shown with its honest state and never as runnable.
    """
    return {
        "name": capability.name,
        "category": capability.category,
        "purpose": capability.purpose,
        "kind": capability.kind,
        "licence": capability.licence,
        "adapted": capability.adapted,
        "available": capability.available,
        "ready": capability.ready,
        "state": capability.state.value,
        "state_label": _CAPABILITY_STATE_LABELS.get(capability.state, capability.state.value),
        "missing": list(capability.missing),
        "maturity": capability.maturity.value,
        "evidence": capability.evidence,
        "blocker": capability.blocker,
        "distribution": capability.distribution,
        "version": capability.version,
    }


#: Short, non-alarming label per risk class for badges in the guided flow.
_RISK_LABELS: dict[RiskClass, str] = {
    RiskClass.PASSIVE: msg("Passive"),
    RiskClass.ACTIVE: msg("Active"),
    RiskClass.INTRUSIVE: msg("Intrusive"),
    RiskClass.DESTRUCTIVE_PROHIBITED: msg("Prohibited"),
}


def _native_activities() -> list[dict[str, str]]:
    """Return the activities that run as a Themis job, for the run form select."""
    return [
        {"value": info.activity.value, "title": info.title, "summary": info.summary}
        for info in ACTIVITY_CATALOGUE
        if info.themis_native
    ]


def _other_activities() -> list[dict[str, str]]:
    """Return the activities handled by other modules, surfaced honestly with a hint."""
    return [
        {
            "title": info.title,
            "summary": info.summary,
            "cli_hint": info.cli_hint or "",
        }
        for info in ACTIVITY_CATALOGUE
        if not info.themis_native
    ]


def _scanner_choices(ready: set[str]) -> list[dict[str, object]]:
    """Project every scanner into a guided-flow choice tagged with readiness.

    Activity and risk come from :mod:`olympus.integrations.activity`; readiness
    comes from the capability inventory. The GUI never decides either, so a
    non-adapted or uninstalled scanner is shown but honestly marked not-ready.
    """
    choices: list[dict[str, object]] = []
    for info in ACTIVITY_CATALOGUE:
        if not info.themis_native:
            continue
        for item in scanners_for_activity(info.activity):
            choices.append(
                {
                    "name": item.name,
                    "activity": item.activity.value,
                    "risk": item.risk.value,
                    "risk_label": _RISK_LABELS[item.risk],
                    "summary": item.summary,
                    "ready": item.name in ready,
                }
            )
    return choices


def _ready_scanner_names() -> set[str]:
    """Return the set of scanners that are runnable (adapted and available) here."""
    return {item.name for item in inventory() if item.ready}


def _engine_preflight_summary(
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
_SEVERITY_LABELS: dict[Severity, str] = {
    Severity.CRITICAL: msg("Critical"),
    Severity.HIGH: msg("High"),
    Severity.MEDIUM: msg("Medium"),
    Severity.LOW: msg("Low"),
    Severity.INFO: msg("Info"),
}
#: Human labels for each lifecycle status (ROADMAP ``WEB-C``). The workflow and
#: its legal transitions are owned by :mod:`olympus.core.finding_lifecycle`; the
#: page only renders these labels, it never decides what a transition means.
_FINDING_STATUS_LABELS: dict[FindingStatus, str] = {
    FindingStatus.NEW: msg("New"),
    FindingStatus.TRIAGED: msg("Triaged"),
    FindingStatus.CONFIRMED: msg("Confirmed"),
    FindingStatus.FALSE_POSITIVE: msg("False positive"),
    FindingStatus.ACCEPTED: msg("Accepted risk"),
    FindingStatus.IN_REMEDIATION: msg("In remediation"),
    FindingStatus.CLOSED: msg("Closed"),
}


class _FindingsUnavailable(Exception):
    """A findings bundle could not be read; the detail is already a safe string."""

    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail


def _as_finding_status(value: str) -> FindingStatus | None:
    """Parse a status filter value, returning ``None`` for anything unrecognised."""
    try:
        return FindingStatus(value)
    except ValueError:
        return None


def _as_severity(value: str) -> Severity | None:
    """Parse a severity filter value, returning ``None`` for anything unrecognised."""
    try:
        return Severity(value)
    except ValueError:
        return None


def _as_source(value: str) -> Source | None:
    """Parse a source filter value, returning ``None`` for anything unrecognised."""
    try:
        return Source(value)
    except ValueError:
        return None


def _present_finding_row(view: FindingView) -> dict[str, object]:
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
        "severity_label": _SEVERITY_LABELS.get(finding.severity, finding.severity.value),
        "status": finding.status.value,
        "status_label": _FINDING_STATUS_LABELS.get(finding.status, finding.status.value),
        "title": row["title"],
        "asset": row["asset"],
        "source": finding.source.value,
        "cve": row["cve"],
        "kev": finding.kev,
    }


#: The formats a report can be downloaded in, with media type and file extension.
_REPORT_FORMATS: dict[str, tuple[str, str]] = {
    "json": ("application/json", "json"),
    "md": ("text/markdown; charset=utf-8", "md"),
    "html": ("text/html; charset=utf-8", "html"),
    "sarif": ("application/sarif+json", "sarif.json"),
    "csv": ("text/csv; charset=utf-8", "csv"),
    "pdf": ("application/pdf", "pdf"),
}


def _report_format(requested: str) -> str:
    """Return the report format asked for, or refuse the request with 422."""
    chosen = requested.strip().lower()
    chosen = "md" if chosen == "markdown" else chosen
    if chosen not in _REPORT_FORMATS:
        raise HTTPException(
            status_code=422, detail=msg("format must be one of json, md, html, sarif, csv, pdf")
        )
    return chosen


def _report_download(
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
            raise HTTPException(status_code=503, detail=_safe(str(exc))) from exc
    else:
        body = render_report_html(report, section=section)
    media_type, extension = _REPORT_FORMATS[chosen]
    return Response(
        content=body,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="olympus-report-{slug}.{extension}"',
            "Cache-Control": "no-store",
            "Vary": "Accept-Language, Cookie",
        },
    )


#: Findings shown on a job page; the downloaded report always holds all of them.
_JOB_FINDINGS_SHOWN = 50


def _job_results(job: ThemisJob) -> tuple[list[Asset], list[Finding]] | None:
    """Return what a finished job recorded, ranked by risk, or ``None`` without a result.

    A record that no longer matches the contract raises ``ValueError``: showing the
    readable part alone would present an incomplete list as the whole result.
    """
    if job.state not in {JobState.SUCCEEDED, JobState.PARTIAL} or not isinstance(job.result, dict):
        return None
    findings, assets = job.result.get("findings"), job.result.get("assets", [])
    if findings is None:
        return None
    if not isinstance(findings, list) or not isinstance(assets, list):
        raise ValueError("job result has an unexpected shape")
    return (
        [Asset.model_validate(item) for item in assets],
        rank_by_risk([Finding.model_validate(item) for item in findings]),
    )


#: The form label behind each validated field of a job request.
_SUBMISSION_LABELS: dict[str, Message] = {
    "scanner": msg("Tool"),
    "target": msg("Target"),
    "target_kind": msg("Target kind"),
    "scope_id": msg("Registered scope"),
    "engagement_id": msg("Engagement"),
    "idempotency_key": msg("Idempotency key (optional)"),
    "max_attempts": msg("Max attempts"),
}


def _submission_problems(exc: ValidationError) -> Message:
    """Name the fields to correct, from the validation report the CLI and API use."""
    report = format_validation_error(exc, schema="olympus.themis-job-submission")
    names = dict.fromkeys(str(error["loc"][0]) for error in report.errors if error["loc"])
    fields = ", ".join(tr(_SUBMISSION_LABELS[name]) for name in names if name in _SUBMISSION_LABELS)
    if not fields:
        return msg("The request is not valid; check scanner, target and scope.")
    return msg("The request is not valid. Check these fields: %(fields)s.", fields=fields)


def _finding_filter_from_params(
    *,
    status_filter: str,
    severity: str,
    source: str,
    text: str,
    kev_only: str,
    has_cve: str,
    min_risk: str,
    engagement: str = "",
    tag: str = "",
    asset: str = "",
) -> tuple[FindingFilter, dict[str, str]]:
    """Build a :class:`FindingFilter` from raw query params, plus an echo dict.

    The single place the browser turns filter query parameters into the shared
    filter, so the findings list and the exported report narrow a finding set
    *identically* — a report is always exactly what the filtered table showed.
    Unrecognised enum values and an out-of-range risk simply do not constrain.
    ``tag`` is a comma-separated list; a finding must carry **all** of the tags
    (case-insensitive), exactly as the CLI ``--tag`` repeated option does.
    """
    status_value = _as_finding_status(status_filter)
    source_value = _as_source(source)
    min_severity = _as_severity(severity)
    try:
        min_risk_value: float | None = float(min_risk) if min_risk.strip() else None
    except ValueError:
        min_risk_value = None
    if min_risk_value is not None and not 0.0 <= min_risk_value <= 100.0:
        min_risk_value = None
    tags = frozenset(part.strip() for part in tag.split(",") if part.strip())
    query = FindingFilter(
        statuses=frozenset({status_value}) if status_value is not None else frozenset(),
        sources=frozenset({source_value}) if source_value is not None else frozenset(),
        min_severity=min_severity,
        engagement_id=engagement.strip() or None,
        asset_id=asset.strip() or None,
        kev_only=bool(kev_only),
        has_cve=True if has_cve else None,
        tags=tags,
        text=text.strip(),
        min_risk_score=min_risk_value,
    )
    echo = {
        "status": status_filter,
        "severity": severity,
        "source": source,
        "engagement": engagement,
        "asset": asset,
        "tag": tag,
        "text": text,
        "kev_only": "on" if kev_only else "",
        "has_cve": "on" if has_cve else "",
        "min_risk": min_risk,
    }
    return query, echo


def _present_finding_items(view: FindingView) -> list[tuple[str, str]]:
    """Return the detail rows with coded values spelled out for a reader."""
    coded = {"Severity", "Status", "Source", "Confidence", "CISA KEV"}
    return [
        (label, tr(human_label(value)) if label in coded and value != ABSENT else value)
        for label, value in view.display_items()
    ]


def _finding_filter_options() -> dict[str, list[dict[str, str]]]:
    """Offer the selectable filter values, drawn from the real contract enums."""
    return {
        "statuses": [
            {"value": status.value, "label": _FINDING_STATUS_LABELS[status]}
            for status in FindingStatus
        ],
        "severities": [
            {"value": severity.value, "label": _SEVERITY_LABELS[severity]}
            # Critical-first mirrors the risk ordering operators think in.
            for severity in (
                Severity.CRITICAL,
                Severity.HIGH,
                Severity.MEDIUM,
                Severity.LOW,
                Severity.INFO,
            )
        ],
        "sources": [{"value": source.value, "label": source.value} for source in Source],
    }


def create_web_app(settings: ApiSettings, observability: Observability | None = None) -> FastAPI:
    """Build the fail-closed native web control plane over the canonical store."""
    settings.validate()
    if not TEMPLATES_DIR.is_dir() or not STATIC_DIR.is_dir():  # pragma: no cover - packaging
        raise RuntimeError("Themis web assets are missing from the installation")

    owns_telemetry = observability is None
    telemetry = observability or observability_from_config()
    store = resolve_job_store(settings.database)
    store.initialize()
    scope_root = settings.scope_directory.resolve()
    registers = _RegisterSource(settings)
    limiter = RateLimiter()
    login_throttle = LoginThrottle()
    trusted_proxies = parse_trusted_proxies(settings.trusted_proxies)
    concurrency = RequestConcurrencyGate(settings.database, settings.max_concurrent_requests)
    # A per-process secret: restarting the server invalidates every session,
    # which is the safe default. It never leaves the process.
    session_secret = secrets.token_bytes(32)
    # Signed-out sessions, nonce -> expiry. The cookie is stateless, so clearing it
    # in the browser alone would leave a copied cookie valid until its expiry. The
    # register is per-process like ``session_secret``: a restart drops both together.
    revoked_sessions: dict[str, int] = {}
    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
    install_language_support(templates.env)

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        del application
        try:
            yield
        finally:
            if owns_telemetry:
                telemetry.shutdown()

    app = FastAPI(
        title="Olympus Themis Web",
        version=__version__,
        description="Browser control plane over the authenticated Themis API.",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    def _sign(payload: str) -> str:
        mac = hmac.new(session_secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"{payload}.{mac}"

    def _unsign(token: str) -> str | None:
        payload, separator, mac = token.rpartition(".")
        if not separator or not payload or not mac:
            return None
        expected = hmac.new(session_secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, mac):
            return None
        return payload

    def _csrf_token(nonce: str) -> str:
        return hmac.new(session_secret, f"csrf:{nonce}".encode(), hashlib.sha256).hexdigest()

    def _mint_session_cookie(identity_id: str) -> tuple[str, str]:
        nonce = secrets.token_urlsafe(16)
        expiry = int(time.time()) + SESSION_TTL_SECONDS
        return _sign(f"{identity_id}:{expiry}:{nonce}"), nonce

    def _load_session(request: Request) -> WebSession | None:
        token = request.cookies.get(SESSION_COOKIE)
        if not token:
            return None
        payload = _unsign(token)
        if payload is None:
            return None
        identity_id, _, remainder = payload.partition(":")
        expiry_text, _, nonce = remainder.partition(":")
        if not identity_id or not expiry_text or not nonce:
            return None
        try:
            expiry = int(expiry_text)
        except ValueError:
            return None
        now = datetime.now(UTC)
        if expiry < int(now.timestamp()) or nonce in revoked_sessions:
            return None
        identity = registers.current().find(identity_id)
        if identity is None or not identity.usable_at(now):
            # Revocation and expiry take effect without waiting for the cookie.
            return None
        return WebSession(identity_id, nonce, identity.validated_scopes())

    def _revoke_session(session: WebSession) -> None:
        """Refuse this session from now on, and forget entries that expired anyway."""
        now = int(time.time())
        for nonce in [key for key, expiry in revoked_sessions.items() if expiry < now]:
            revoked_sessions.pop(nonce, None)
        # A session cannot outlive one full TTL from now, whenever it was minted.
        revoked_sessions[session.nonce] = now + SESSION_TTL_SECONDS

    def _require_session(request: Request) -> WebSession:
        session = _load_session(request)
        if session is None:
            raise _Redirect("/login")
        request.state.identity_id = session.identity_id
        if request.method in {"GET", "HEAD"}:
            _spend(session, f"read:{session.identity_id}", READ_BUDGET_FACTOR)
        return session

    def _dashboard_session(request: Request) -> WebSession:
        """Land an identity without ``jobs:read`` on the page its scopes do allow.

        The shared key defaults to ``capabilities:read`` only, so the first page after
        a successful sign-in must not be a 403 whose only link leads back to itself.
        """
        session = _require_session(request)
        if "jobs:read" in session.scopes:
            return session
        if "capabilities:read" in session.scopes:
            raise _Redirect("/tools")
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=msg("session identity is not granted the jobs:read scope"),
        )

    def requires(scope: str) -> WebSession:
        def dependency(request: Request) -> WebSession:
            session = _require_session(request)
            if scope not in session.scopes:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=msg("session identity is not granted the %(scope)s scope", scope=scope),
                )
            return session

        # FastAPI resolves the dependency into a WebSession at request time.
        return cast(WebSession, Depends(dependency))

    reads_jobs = requires("jobs:read")
    opens_dashboard = cast(WebSession, Depends(_dashboard_session))
    writes_jobs = requires("jobs:write")
    cancels_jobs = requires("jobs:cancel")
    reads_engagements = requires("engagements:read")
    reads_capabilities = requires("capabilities:read")
    reads_findings = requires("findings:read")
    reads_incidents = requires("incidents:read")
    writes_findings = requires("findings:write")
    reads_apollo = requires("apollo:read")
    runs_apollo = requires("apollo:run")
    reads_metis = requires("metis:read")
    reads_athena = requires("athena:read")
    reads_argus = requires("argus:read")
    reads_artemis = requires("artemis:read")
    reads_helios = requires("helios:read")
    reads_hermes = requires("hermes:read")
    reads_proteus = requires("proteus:read")
    reads_minerva = requires("minerva:read")
    minerva_public_key = (
        load_custody_ed25519_public_key(
            env={CUSTODY_ED25519_PUBLIC_KEY_ENV: settings.minerva_custody_public_key_hex}
        )
        if settings.minerva_custody_public_key_hex is not None
        else None
    )
    engagements_database = settings.engagements_database
    findings_directory = settings.findings_directory
    findings_database = settings.findings_database
    baseline_findings_directory = settings.baseline_findings_directory
    incidents_directory = settings.incidents_directory
    apollo_rules_directory = settings.apollo_rules_directory

    def _apollo_rules() -> tuple[DetectionRule, ...] | None:
        if apollo_rules_directory is None:
            return None
        try:
            return ApolloApplicationService().list_rules(apollo_rules_directory)
        except (OSError, TimeoutError, ValueError):
            return ()

    def _apollo_context(
        session: WebSession,
        *,
        events_text: str = "",
        telemetry_format: str = "normalized",
        skipped: tuple[SkippedLine, ...] = (),
        alerts: list[Alert] | None = None,
        event_count: int = 0,
        error: str | None = None,
    ) -> dict[str, object]:
        rules = _apollo_rules()
        return {
            "configured": rules is not None,
            "unavailable": rules == (),
            "rules": list(rules or ()),
            "events_text": events_text,
            "telemetry_format": telemetry_format,
            "skipped": skipped,
            "alerts": alerts,
            "event_count": event_count,
            "error": error,
            "can_run": "apollo:run" in session.scopes,
            "csrf_token": _csrf_token(session.nonce),
        }

    def _minerva_context(
        session: WebSession,
        *,
        ledger_text: str = "",
        inspection: LedgerInspection | None = None,
        error: str | None = None,
    ) -> dict[str, object]:
        return {
            "ledger_text": ledger_text,
            "inspection": inspection,
            "key_configured": minerva_public_key is not None,
            "error": error,
            "csrf_token": _csrf_token(session.nonce),
        }

    _METIS_FORMAT_LABELS = (
        ("text", msg("Free text / report")),
        ("stix", msg("STIX 2.1 bundle (JSON)")),
        ("misp", msg("MISP event (JSON)")),
    )

    def _metis_context(
        session: WebSession,
        *,
        source_text: str = "",
        source_format: str = "text",
        result: object | None = None,
        error: str | None = None,
    ) -> dict[str, object]:
        return {
            "formats": _METIS_FORMAT_LABELS,
            "source_text": source_text,
            "source_format": source_format,
            "result": result,
            "error": error,
            "csrf_token": _csrf_token(session.nonce),
        }

    def _athena_profile_views() -> list[dict[str, object]]:
        return [profile.describe() for profile in scan_profiles()]

    def _athena_plan_result(plan: AssessmentPlan, profile: ScanProfile) -> dict[str, object]:
        """Project a built plan for the template: the identical offline core the
        CLI (`athena plan from-profile`) and the API (`/api/v1/athena/plan`) use."""
        return {
            "profile_id": profile.profile_id,
            "name": plan.name,
            "engagement_id": plan.engagement_id,
            "adapters": list(plan.adapters),
            "active": profile.active,
            "targets": [(item.kind, item.value) for item in plan.targets],
            "allowed_domains": list(plan.scope.allowed_domains),
            "report_formats": list(plan.output.report_formats),
            "authorized": plan.authorization.confirmed,
            "plan_digest": plan.digest(),
            "scope_digest": plan.scope_digest(),
            "limits": plan.limits.model_dump(mode="json"),
            "plan_json": json.dumps(plan.model_dump(mode="json"), indent=2, sort_keys=True),
        }

    def _athena_context(
        session: WebSession,
        *,
        form: dict[str, str] | None = None,
        plan: dict[str, object] | None = None,
        error: str | None = None,
    ) -> dict[str, object]:
        return {
            "profiles": _athena_profile_views(),
            "form": form or {},
            "plan": plan,
            "error": error,
            "csrf_token": _csrf_token(session.nonce),
        }

    def _argus_context(
        session: WebSession,
        *,
        domain: str = "",
        payload_text: str = "",
        result: dict[str, object] | None = None,
        error: str | None = None,
    ) -> dict[str, object]:
        return {
            "domain": domain,
            "payload_text": payload_text,
            "result": result,
            "error": error,
            "csrf_token": _csrf_token(session.nonce),
        }

    def _artemis_context(
        session: WebSession,
        *,
        url: str = "",
        status: str = "200",
        headers_text: str = "",
        body_text: str = "",
        fingerprints: list[Fingerprint] | None = None,
        analyzed: bool = False,
        error: str | None = None,
    ) -> dict[str, object]:
        return {
            "url": url,
            "status": status,
            "headers_text": headers_text,
            "body_text": body_text,
            "fingerprints": fingerprints,
            "analyzed": analyzed,
            "error": error,
            "csrf_token": _csrf_token(session.nonce),
        }

    def _load_findings_from(directory: Path) -> list[Finding]:
        """Load every ``*.json`` finding bundle in ``directory``, bounded.

        The bundles are the same read-only producer artifacts the CLI consumes
        (``olympus vulcan findings``), loaded through the identical strict,
        bounded :func:`load_findings`. A bundle that cannot be read or parsed
        raises :class:`_FindingsUnavailable` so the page is honest about a broken
        input rather than silently showing fewer findings than exist.
        """
        try:
            root = directory.resolve()
            if not root.is_dir():
                raise _FindingsUnavailable(msg("the findings directory is unavailable"))
            paths = sorted(path for path in root.glob("*.json") if path.is_file())
        except _FindingsUnavailable:
            raise
        except (OSError, RuntimeError) as exc:
            raise _FindingsUnavailable(msg("the findings directory is unavailable")) from exc
        if not paths:
            return []
        try:
            return load_findings(paths)
        except AggregationError as exc:
            raise _FindingsUnavailable(_safe(str(exc))) from exc
        except OSError as exc:
            raise _FindingsUnavailable(msg("a findings bundle could not be read")) from exc

    def _load_findings_catalogue() -> list[Finding]:
        """Load the configured current-findings directory (see :func:`_load_findings_from`)."""
        assert findings_directory is not None  # noqa: S101 - callers guard on configuration
        return _load_findings_from(findings_directory)

    def _load_incidents_catalogue() -> list[Incident] | None:
        """Load the configured incident directory, or ``None`` when unreadable.

        Each file is a read-only ``olympus.incident`` document produced by
        ``olympus minerva triage`` (:func:`load_incidents`). A missing, broken or
        malformed directory returns ``None`` so the dashboard and catalogue can
        display an explicit unavailable state rather than inventing a count.
        """
        assert incidents_directory is not None  # noqa: S101 - callers guard on configuration
        try:
            root = incidents_directory.resolve()
            if not root.is_dir():
                return None
            paths = sorted(path for path in root.glob("*.json") if path.is_file())
            return load_incidents(paths)
        except (OSError, RuntimeError, ValueError):
            return None

    def _open_transition_store() -> SqliteFindingTransitionStore | None:
        """Open the append-only lifecycle store, or ``None`` when not configured."""
        if findings_database is None:
            return None
        return SqliteFindingTransitionStore(findings_database)

    def _effective_finding(finding: Finding, store: SqliteFindingTransitionStore | None) -> Finding:
        """Return ``finding`` with its *current* status folded from recorded history.

        The bundle carries the status at production time; the durable lifecycle
        lives in the append-only transition store. The latest recorded transition
        is the finding's effective status, so a triage decision made in the
        browser is reflected everywhere the finding is shown — without ever
        rewriting the immutable producer artifact.
        """
        if store is None:
            return finding
        history = store.history(finding.finding_id)
        if not history:
            return finding
        return finding.model_copy(update={"status": history[-1].to_status})

    def _check_csrf(session: WebSession, supplied: str | None) -> None:
        if supplied is None or not hmac.compare_digest(supplied, _csrf_token(session.nonce)):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN, detail=msg("invalid CSRF token")
            )

    def _spend(session: WebSession, bucket: str, factor: int = 1) -> None:
        identity = registers.current().find(session.identity_id)
        limit = identity.rate_limit_per_minute if identity is not None else 60
        wait = limiter.check(bucket, limit * factor)
        if wait is not None:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=msg("rate limit exceeded for this identity"),
                headers={"Retry-After": str(max(1, math.ceil(wait)))},
            )

    def _rate_limit(session: WebSession) -> None:
        _spend(session, session.identity_id)

    def _harden(request: Request, response: Response) -> Response:
        peer = request.client.host if request.client is not None else None
        apply_security_headers(
            response.headers,
            https=is_https(
                request.url.scheme,
                peer,
                request.headers.get("x-forwarded-proto"),
                trusted_proxies,
            ),
            hostname=request.url.hostname,
        )
        return response

    @app.exception_handler(_Redirect)
    async def _redirect_handler(request: Request, exc: _Redirect) -> Response:
        del request
        return RedirectResponse(exc.location, status_code=status.HTTP_303_SEE_OTHER)

    @app.middleware("http")
    async def accountability(request: Request, call_next: RequestResponseEndpoint) -> Response:
        """Give every request an id, echo it, and record it in the redacted audit."""
        started_at = time.monotonic()
        request_id = _trace_id(request.headers.get("x-request-id"), "web")
        request.state.request_id = request_id
        response: Response | None = None
        try:
            with telemetry.span("themis.web.request"):
                response = await call_next(request)
        finally:
            route_object = request.scope.get("route")
            route = getattr(route_object, "path", "unmatched")
            telemetry.api_request(
                "themis-web",
                request.method,
                route,
                response.status_code if response is not None else 500,
                time.monotonic() - started_at,
            )
        assert response is not None  # noqa: S101 - call_next returned without raising
        response.headers["X-Request-ID"] = request_id
        if settings.audit_path is not None:
            append_structured_audit(
                settings.audit_path,
                StructuredAuditRecord(
                    timestamp=datetime.now(UTC).isoformat(),
                    execution_id=request_id,
                    action=f"themis.web {request.method} {request.url.path}",
                    outcome=str(response.status_code),
                    metadata={
                        "identity": getattr(request.state, "identity_id", "anonymous"),
                        "status": response.status_code,
                    },
                ),
            )
        return response

    @app.middleware("http")
    async def security_boundary(request: Request, call_next: RequestResponseEndpoint) -> Response:
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                declared = int(content_length)
                too_large = declared < 0 or declared > MAX_REQUEST_BYTES
            except ValueError:
                too_large = True
            if too_large:
                return _harden(
                    request,
                    JSONResponse(status_code=413, content={"detail": "request body too large"}),
                )
        bounded = bytearray()
        async for chunk in request.stream():
            if len(bounded) + len(chunk) > MAX_REQUEST_BYTES:
                return _harden(
                    request,
                    JSONResponse(status_code=413, content={"detail": "request body too large"}),
                )
            bounded.extend(chunk)
        request._body = bytes(bounded)

        return _harden(request, await call_next(request))

    @app.middleware("http")
    async def concurrency_boundary(
        request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        """Bound in-flight requests before buffering their bodies or dispatching them."""
        started_at = time.monotonic()
        request_id = _trace_id(request.headers.get("x-request-id"), "web")
        lease = concurrency.try_acquire()
        if lease is None:
            telemetry.api_request(
                "themis-web", request.method, "overloaded", 503, time.monotonic() - started_at
            )
            if settings.audit_path is not None:
                append_structured_audit(
                    settings.audit_path,
                    StructuredAuditRecord(
                        timestamp=datetime.now(UTC).isoformat(),
                        execution_id=request_id,
                        action=f"themis.web {request.method} request-overload",
                        outcome="503",
                        metadata={"identity": "anonymous", "status": 503},
                    ),
                )
            return _harden(
                request,
                JSONResponse(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    content={"detail": "Themis Web concurrency limit reached"},
                    headers={"Retry-After": "1", "X-Request-ID": request_id},
                ),
            )
        heartbeat = asyncio.create_task(_renew_request_lease(concurrency, lease))
        try:
            return await call_next(request)
        finally:
            heartbeat.cancel()
            with suppress(asyncio.CancelledError):
                await heartbeat
            concurrency.release(lease)

    # Added last, so it is the outermost layer: every page, error included, knows the
    # reader's language.
    app.add_middleware(LanguageMiddleware)

    def _page(request: Request, name: str, context: dict[str, object], code: int = 200) -> Response:
        session = _load_session(request)
        payload: dict[str, object] = {
            "version": __version__,
            "nav_groups": visible_groups(session.scopes) if session is not None else (),
            "active_nav": active_href(request.url.path),
            "language": current_language(),
            "return_to": _return_path(request),
            **context,
        }
        page = templates.TemplateResponse(request, name, payload, status_code=code)
        page.headers["Content-Language"] = current_language()
        page.headers["Vary"] = "Accept-Language, Cookie"
        return page

    # -- Uniform error model (WEB-6) --------------------------------------- #
    # A browser gets a coherent HTML error page with an actionable, human message;
    # a programmatic client (Accept: application/json, e.g. the Navigator export)
    # keeps the JSON { "detail": ... } shape. Internal errors never leak a stack
    # trace or exception text to the operator.
    def _wants_html(request: Request) -> bool:
        return "text/html" in request.headers.get("accept", "")

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(request: Request, exc: StarletteHTTPException) -> Response:
        detail = (
            exc.detail if isinstance(exc.detail, str) and exc.detail else msg("Request refused.")
        )
        if not _wants_html(request):
            return JSONResponse(
                {"detail": detail}, status_code=exc.status_code, headers=exc.headers
            )
        title = _ERROR_TITLES.get(exc.status_code, msg("Something went wrong"))
        page = _page(
            request,
            "error.html",
            {"status_code": exc.status_code, "title": title, "message": _safe(detail)},
            code=exc.status_code,
        )
        page.headers.update(exc.headers or {})
        return page

    @app.exception_handler(Exception)
    async def _unhandled_error(request: Request, exc: Exception) -> Response:
        # Fail closed and opaque: the operator sees a generic message, never ``str(exc)``.
        del exc
        message = msg("An unexpected error occurred. The request was not completed.")
        if not _wants_html(request):
            return _harden(
                request, JSONResponse({"detail": "internal server error"}, status_code=500)
            )
        # This handler runs outside the middleware stack, so it hardens its own response.
        return _harden(
            request,
            _page(
                request,
                "error.html",
                {"status_code": 500, "title": msg("Something went wrong"), "message": message},
                code=500,
            ),
        )

    @app.get("/health", include_in_schema=False)
    def health() -> dict[str, str]:
        return {"service": "themis-web", "status": "ok", "version": __version__}

    @app.get("/login", response_class=HTMLResponse, include_in_schema=False)
    def login_form(request: Request) -> Response:
        if _load_session(request) is not None:
            return RedirectResponse("/", status_code=status.HTTP_303_SEE_OTHER)
        return _page(request, "login.html", {"error": None})

    @app.post("/language", include_in_schema=False)
    def choose_language(
        lang: Annotated[str, Form()], next_path: Annotated[str, Form(alias="next")] = "/"
    ) -> Response:
        """Remember the interface language in this browser; it holds no other data."""
        if lang not in LANGUAGES:
            raise HTTPException(status_code=422, detail=msg("Choose English or Italian."))
        response = RedirectResponse(local_path(next_path), status_code=status.HTTP_303_SEE_OTHER)
        response.set_cookie(
            LANGUAGE_COOKIE,
            lang,
            max_age=LANGUAGE_TTL_SECONDS,
            httponly=True,
            secure=True,
            samesite="strict",
            path="/",
        )
        return response

    @app.post("/login", include_in_schema=False)
    def login(
        request: Request,
        api_key: Annotated[str, Form()],
    ) -> Response:
        # Only failures count, per origin: other people's mistakes never lock out
        # somebody holding a valid credential.
        origin = client_origin(
            request.client.host if request.client is not None else None,
            ",".join(request.headers.getlist("x-forwarded-for")),
            trusted_proxies,
        )
        wait = login_throttle.retry_after(origin)
        if wait is not None:
            refused = _page(
                request, "login.html", {"error": msg("Too many attempts; wait a minute.")}, code=429
            )
            refused.headers["Retry-After"] = str(max(1, math.ceil(wait)))
            return refused
        try:
            identity = registers.current().authenticate(api_key)
        except IdentityError:
            login_throttle.record_failure(origin)
            return _page(request, "login.html", {"error": msg("Invalid credential.")}, code=401)
        token, _ = _mint_session_cookie(identity.identity_id)
        response = RedirectResponse("/", status_code=status.HTTP_303_SEE_OTHER)
        response.set_cookie(
            SESSION_COOKIE,
            token,
            max_age=SESSION_TTL_SECONDS,
            httponly=True,
            secure=True,
            samesite="strict",
            path="/",
        )
        return response

    @app.post("/logout", include_in_schema=False)
    def logout(request: Request) -> Response:
        session = _load_session(request)
        response = RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        if session is not None:
            _revoke_session(session)
            response.delete_cookie(SESSION_COOKIE, path="/")
        return response

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def dashboard(request: Request, session: WebSession = opens_dashboard) -> Response:
        jobs = store.list(limit=200)
        histogram = store.counts_by_state()
        total_jobs = sum(histogram.values())
        recent = [_present_job(job) for job in jobs[:10]]
        # Assessment progress uses database aggregates so older jobs beyond the
        # recent-jobs page are included. TERMINAL_STATES remains the authoritative
        # partition for completed jobs; the widget is absent when there are no jobs.
        assessment_progress: dict[str, object] | None = None
        if total_jobs:
            done = sum(histogram[state.value] for state in TERMINAL_STATES)
            clean = histogram[JobState.SUCCEEDED.value]
            assessment_progress = {
                "total": total_jobs,
                "done": done,
                "active": total_jobs - done,
                "clean": clean,
                "percent": round(done * 100 / total_jobs),
            }
        # Findings-by-severity widget (WEB-G): only for an identity that may read
        # findings, and only when a findings directory is configured and readable —
        # otherwise the card is simply absent (the Findings page surfaces errors).
        findings_summary: dict[str, object] | None = None
        findings_unavailable = False
        if findings_directory is not None and "findings:read" in session.scopes:
            try:
                catalogue = _load_findings_catalogue()
            except _FindingsUnavailable:
                findings_unavailable = True
            else:
                breakdown = severity_breakdown(catalogue)
                sources = source_breakdown(catalogue)
                # Top assets by exposure (WEB-G asset aggregation): worst-exposed
                # first, capped so the card stays compact. The drill-down uses the
                # exact asset filter so it shows only that asset's findings.
                assets = asset_breakdown(catalogue)[:5]
                attack_overlays = associate_all(catalogue)
                tactics = tactic_counts(attack_overlays)
                findings_summary = {
                    "total": len(catalogue),
                    "attack_mapped": sum(bool(item.associations) for item in attack_overlays),
                    "attack_techniques": len(technique_counts(attack_overlays)),
                    "attack_tactics": [
                        {"tactic": tactic, "techniques": count}
                        for tactic, count in sorted(
                            tactics.items(), key=lambda item: (-item[1], item[0])
                        )
                    ],
                    "levels": [
                        {"severity": level, "count": breakdown[level]}
                        for level in ("critical", "high", "medium", "low", "info")
                    ],
                    "sources": [
                        {"source": source, "count": count} for source, count in sources.items()
                    ],
                    "assets": [
                        {
                            "asset_id": exposure.asset_id,
                            "count": exposure.finding_count,
                            "severity": exposure.highest_severity.value,
                        }
                        for exposure in assets
                    ],
                }
        # Scanner-readiness widget (WEB-G): only for an identity that may read
        # capabilities. It is a faithful projection of the capability inventory
        # (the same source the Tools page and ``olympus themis capabilities`` use),
        # answering "which adapted scanners can actually run on this host now?".
        scanner_readiness: dict[str, object] | None = None
        if "capabilities:read" in session.scopes:
            capabilities = list(inventory())
            adapted = [item for item in capabilities if item.adapted]
            scanner_readiness = {
                "catalogued": len(capabilities),
                "adapted": len(adapted),
                "ready": sum(1 for item in adapted if item.ready),
                "available": sum(1 for item in adapted if item.available),
            }
        # Incidents-by-status widget (WEB-G): only for an identity that may read
        # incidents, and only when an incident directory is configured and
        # readable — otherwise the card is simply absent. "open" is the one
        # not-yet-worked status; the rest of the lifecycle is shown for context.
        incident_summary: dict[str, object] | None = None
        incidents_unavailable = False
        if incidents_directory is not None and "incidents:read" in session.scopes:
            incidents = _load_incidents_catalogue()
            if incidents is None:
                incidents_unavailable = True
            else:
                status_counts = incident_status_breakdown(incidents)
                incident_summary = {
                    "total": len(incidents),
                    "open": status_counts["open"],
                    "statuses": [
                        {"status": status, "count": status_counts[status]}
                        for status in (
                            "open",
                            "triaged",
                            "contained",
                            "eradicated",
                            "recovered",
                            "closed",
                        )
                    ],
                }
        # System-status card (WEB-4): platform version, the versioned ATT&CK map
        # in use, and an honest per-subsystem configuration status. Each row
        # reflects server configuration (which optional stores/inputs are wired
        # up), the same flags the runtime docs describe — never a secret or a
        # target. The job store is always active (the dashboard just read it).
        subsystems = [
            {"name": msg("Job store"), "detail": msg("SQLite (always on)"), "ready": True},
            {
                "name": msg("Findings catalogue"),
                "detail": "--findings-directory",
                "ready": findings_directory is not None,
            },
            {
                "name": msg("Findings lifecycle store"),
                "detail": "--findings-storage",
                "ready": findings_database is not None,
            },
            {
                "name": msg("Baseline findings"),
                "detail": "--baseline-findings-directory",
                "ready": baseline_findings_directory is not None,
            },
            {
                "name": msg("Engagements store"),
                "detail": "--engagement-storage",
                "ready": engagements_database is not None,
            },
            {
                "name": msg("Incidents"),
                "detail": "--incidents-directory",
                "ready": incidents_directory is not None,
            },
            {
                "name": msg("Apollo rule pack"),
                "detail": "--apollo-rules",
                "ready": apollo_rules_directory is not None,
            },
        ]
        system_status = {
            "version": __version__,
            "attack_map_version": ATTACK_MAP_VERSION,
            "configured": sum(1 for item in subsystems if item["ready"]),
            "subsystems": subsystems,
        }
        return _page(
            request,
            "dashboard.html",
            {
                "identity_id": session.identity_id,
                "scopes": session.scopes,
                "total": total_jobs,
                "histogram": histogram,
                "recent": recent,
                "assessment_progress": assessment_progress,
                "findings_summary": findings_summary,
                "findings_unavailable": findings_unavailable,
                "scanner_readiness": scanner_readiness,
                "incident_summary": incident_summary,
                "incidents_unavailable": incidents_unavailable,
                "system_status": system_status,
                "csrf_token": _csrf_token(session.nonce),
            },
        )

    @app.get("/incidents", response_class=HTMLResponse, include_in_schema=False)
    def incidents_page(request: Request, session: WebSession = reads_incidents) -> Response:
        """Render read-only Minerva incident artifacts with explicit store state."""
        if incidents_directory is None:
            return _page(request, "incidents.html", {"configured": False})
        incidents = _load_incidents_catalogue()
        if incidents is None:
            return _page(
                request,
                "incidents.html",
                {"configured": True, "unavailable": True, "incidents": []},
            )
        ordered = sorted(
            incidents, key=lambda item: (item.updated_at, item.incident_id), reverse=True
        )
        return _page(
            request,
            "incidents.html",
            {"configured": True, "unavailable": False, "incidents": ordered},
        )

    @app.get("/jobs", response_class=HTMLResponse, include_in_schema=False)
    def jobs_page(request: Request, session: WebSession = reads_jobs) -> Response:
        jobs = [_present_job(job) for job in store.list(limit=200)]
        return _page(
            request,
            "jobs.html",
            {"jobs": jobs, "csrf_token": _csrf_token(session.nonce)},
        )

    def _engagement_options() -> tuple[list[dict[str, str]], bool]:
        """Offer the operator the engagements they can scope a scan to.

        Best-effort: a missing or unreadable store simply offers no engagements
        (the engagement field stays optional) rather than failing the form.
        """
        if engagements_database is None:
            return [], False
        try:
            engagements = load_engagements(engagements_database)
        except (EngagementStoreError, OSError, sqlite3.Error):
            return [], True
        return (
            [
                {"engagement_id": item.engagement_id, "name": _safe(item.name)}
                for item in engagements
            ],
            False,
        )

    @app.get("/engagements", response_class=HTMLResponse, include_in_schema=False)
    def engagements_page(request: Request, session: WebSession = reads_engagements) -> Response:
        if engagements_database is None:
            return _page(
                request,
                "engagements.html",
                {"configured": False, "unavailable": False, "engagements": []},
            )
        try:
            engagements = [
                _present_engagement(item) for item in load_engagements(engagements_database)
            ]
        except (EngagementStoreError, OSError, sqlite3.Error):
            return _page(
                request,
                "engagements.html",
                {"configured": True, "unavailable": True, "engagements": []},
            )
        return _page(
            request,
            "engagements.html",
            {"configured": True, "unavailable": False, "engagements": engagements},
        )

    @app.get("/engagements/{engagement_id}", response_class=HTMLResponse, include_in_schema=False)
    def engagement_detail(
        request: Request, engagement_id: str, session: WebSession = reads_engagements
    ) -> Response:
        if engagements_database is None:
            return _page(request, "engagements.html", {"configured": False, "engagements": []})
        try:
            engagement = require_engagement(engagements_database, engagement_id)
        except EngagementStoreError:
            return _page(request, "not_found.html", {"job_id": _safe(engagement_id)}, code=404)
        return _page(
            request,
            "engagement_detail.html",
            {"engagement": _present_engagement(engagement)},
        )

    @app.get("/tools", response_class=HTMLResponse, include_in_schema=False)
    def tools_page(request: Request, session: WebSession = reads_capabilities) -> Response:
        """Render the tool catalogue straight from the real capability inventory.

        The page is a faithful projection of
        :func:`olympus.integrations.capabilities.inventory`; it never hardcodes a
        tool list, so it reflects exactly what Themis has adapted, what is
        installed/configured on this host, and what is therefore runnable.
        """
        del session
        capabilities = [_present_capability(item) for item in inventory()]
        summary = {
            "catalogued": len(capabilities),
            "adapted": sum(1 for item in capabilities if item["adapted"]),
            "available": sum(1 for item in capabilities if item["available"]),
            "ready": sum(1 for item in capabilities if item["ready"]),
        }
        # Web parity for the versioned engine preflight (TOOLS-4.1). This is a
        # read-only GET because it changes no state and performs no target/network
        # I/O. Only manifest-backed names are accepted; a crafted query cannot turn
        # an unknown engine into an apparently ready result.
        from olympus.engines.loader import load_all

        manifests = load_all()
        engine_options = sorted(
            name for name, manifest in manifests.items() if manifest.engine.distribution != "api"
        )
        preflight_requested = "preflight" in request.query_params
        selected_engine = request.query_params.get("engine", "").strip()
        allow_missing = request.query_params.get("allow_missing", "").lower() in {
            "1",
            "true",
            "yes",
            "on",
        }
        preflight_error: str | None = None
        preflight_report: dict[str, object] | None = None
        if preflight_requested:
            if selected_engine and selected_engine not in manifests:
                preflight_error = msg(
                    "Unknown governed engine; choose one from the manifest registry."
                )
            else:
                preflight_report = _engine_preflight_summary(
                    selected_engine or None, allow_missing=allow_missing
                )
                if preflight_report is None:
                    preflight_error = msg("Engine readiness could not be checked on this node.")
        return _page(
            request,
            "tools.html",
            {
                "capabilities": capabilities,
                "summary": summary,
                "engine_options": engine_options,
                "selected_engine": selected_engine,
                "allow_missing": allow_missing,
                "preflight_requested": preflight_requested,
                "preflight_error": preflight_error,
                "preflight_report": preflight_report,
            },
        )

    @app.get("/advanced", response_class=HTMLResponse, include_in_schema=False)
    def advanced_page(request: Request, session: WebSession = reads_capabilities) -> Response:
        """Advanced mode (WEB-7): a dense hub of expert tools on the same gated backend.

        Each entry links to an endpoint that is already scope-gated server-side; this page
        only reflects which ones the current identity may reach (so an operator sees what is
        available and what scope a locked tool needs). It holds no security logic of its own —
        following a link to a tool the identity lacks still returns 403 from that endpoint.
        """
        groups = [
            {
                "name": name,
                "tools": [
                    {
                        "label": label,
                        "href": href,
                        "scope": scope,
                        "description": description,
                        "accessible": scope in session.scopes,
                    }
                    for (label, href, scope, description) in tools
                ],
            }
            for (name, tools) in _ADVANCED_TOOLS
        ]
        return _page(request, "advanced.html", {"groups": groups})

    @app.get("/apollo", response_class=HTMLResponse, include_in_schema=False)
    def apollo_page(request: Request, session: WebSession = reads_apollo) -> Response:
        return _page(request, "apollo.html", _apollo_context(session))

    @app.post("/apollo/evaluate", response_class=HTMLResponse, include_in_schema=False)
    def apollo_evaluate(
        request: Request,
        events: Annotated[str, Form()],
        csrf_token: Annotated[str, Form()],
        telemetry_format: Annotated[str, Form()] = "normalized",
        session: WebSession = runs_apollo,
    ) -> Response:
        _check_csrf(session, csrf_token)
        _rate_limit(session)
        rules = _apollo_rules()
        if rules is None:
            return _page(
                request,
                "apollo.html",
                _apollo_context(session, events_text=events),
                code=503,
            )
        if not rules:
            return _page(
                request,
                "apollo.html",
                _apollo_context(
                    session,
                    events_text=events,
                    error=msg("The configured Apollo rule pack is unavailable or invalid."),
                ),
                code=503,
            )
        parsers = {
            "access-log": parse_access_log,
            "zeek-json": parse_zeek_json,
            "windows-json": parse_windows_json,
        }
        if telemetry_format not in {"normalized", *parsers}:
            raise HTTPException(status_code=422, detail=msg("Unsupported telemetry format"))
        lines = events.splitlines()
        if not 1 <= len(lines) <= 500:
            return _page(
                request,
                "apollo.html",
                _apollo_context(
                    session,
                    events_text=events,
                    telemetry_format=telemetry_format,
                    error=msg("Provide between 1 and 500 telemetry lines."),
                ),
                code=422,
            )
        try:
            skipped: tuple[SkippedLine, ...] = ()
            if telemetry_format == "normalized":
                parsed = [Event.model_validate_json(line) for line in lines if line.strip()]
            else:
                ingested = parsers[telemetry_format](events, max_lines=500)
                parsed = list(ingested.events)
                skipped = ingested.skipped
            if not parsed and not skipped:
                raise ValueError(msg("No telemetry records"))
            alerts = evaluate_stream(list(rules), parsed, max_evaluations=500_000)
        except (ValidationError, TimeoutError, ValueError):
            return _page(
                request,
                "apollo.html",
                _apollo_context(
                    session,
                    events_text=events,
                    telemetry_format=telemetry_format,
                    error=msg("Telemetry is invalid for the selected format or evaluation failed."),
                ),
                code=422,
            )
        return _page(
            request,
            "apollo.html",
            _apollo_context(
                session,
                events_text=events,
                telemetry_format=telemetry_format,
                skipped=skipped,
                alerts=alerts,
                event_count=len(parsed),
            ),
        )

    @app.get("/minerva", response_class=HTMLResponse, include_in_schema=False)
    def minerva_page(request: Request, session: WebSession = reads_minerva) -> Response:
        return _page(request, "minerva.html", _minerva_context(session))

    @app.post("/minerva/verify", response_class=HTMLResponse, include_in_schema=False)
    def minerva_verify(
        request: Request,
        ledger: Annotated[str, Form()],
        csrf_token: Annotated[str, Form()],
        session: WebSession = reads_minerva,
    ) -> Response:
        _check_csrf(session, csrf_token)
        _rate_limit(session)
        stripped = ledger.strip()
        if not stripped:
            return _page(
                request,
                "minerva.html",
                _minerva_context(
                    session,
                    ledger_text=ledger,
                    error=msg("Paste an olympus.custody ledger JSON document to verify."),
                ),
                code=422,
            )
        try:
            inspection = inspect_ledger_text(
                stripped,
                max_entries=DEFAULT_MAX_ENTRIES,
                ed25519_public_key=minerva_public_key,
            )
        except CustodyIntegrityError as exc:
            # The messages are static structural/signature statements; they never
            # echo the submitted content, so surfacing them is safe and useful.
            return _page(
                request,
                "minerva.html",
                _minerva_context(
                    session,
                    ledger_text=ledger,
                    error=msg("Verification failed: %(reason)s", reason=exc.args[0]),
                ),
                code=422,
            )
        return _page(
            request,
            "minerva.html",
            _minerva_context(session, ledger_text=ledger, inspection=inspection),
        )

    @app.get("/metis", response_class=HTMLResponse, include_in_schema=False)
    def metis_page(request: Request, session: WebSession = reads_metis) -> Response:
        return _page(request, "metis.html", _metis_context(session))

    @app.post("/metis/extract", response_class=HTMLResponse, include_in_schema=False)
    def metis_extract(
        request: Request,
        text: Annotated[str, Form()],
        csrf_token: Annotated[str, Form()],
        source_format: Annotated[str, Form()] = "text",
        session: WebSession = reads_metis,
    ) -> Response:
        _check_csrf(session, csrf_token)
        _rate_limit(session)
        if source_format not in EXTRACTION_FORMATS:
            raise HTTPException(status_code=422, detail=msg("Unsupported extraction format"))
        try:
            result = extract_from_source(source_format, text)
        except ValueError:
            return _page(
                request,
                "metis.html",
                _metis_context(
                    session,
                    source_text=text,
                    source_format=source_format,
                    error=msg(
                        "Input is invalid for the selected format, malformed, or exceeds "
                        "the accepted bounds."
                    ),
                ),
                code=422,
            )
        return _page(
            request,
            "metis.html",
            _metis_context(
                session,
                source_text=text,
                source_format=source_format,
                result=result,
            ),
        )

    def _parse_athena_targets(raw: str) -> tuple[Target, ...]:
        """Parse ``kind:value`` lines into validated targets (shape only, offline).

        Messages are static and structural: they never echo the submitted value,
        so surfacing them on the page reflects nothing the caller typed.
        """
        targets: list[Target] = []
        for line in raw.splitlines():
            item = line.strip()
            if not item:
                continue
            kind, separator, value = item.partition(":")
            if not separator or not value:
                raise ValueError(msg("each target must be 'kind:value' (domain:… or url:…)"))
            if kind not in ("domain", "url"):
                raise ValueError(msg("target kind must be 'domain' or 'url'"))
            targets.append(Target(kind=kind, value=value))  # type: ignore[arg-type]
        if not targets:
            raise ValueError(msg("at least one target is required"))
        return tuple(targets)

    @app.get("/athena", response_class=HTMLResponse, include_in_schema=False)
    def athena_page(request: Request, session: WebSession = reads_athena) -> Response:
        return _page(request, "athena.html", _athena_context(session))

    @app.post("/athena/plan", response_class=HTMLResponse, include_in_schema=False)
    def athena_plan(
        request: Request,
        csrf_token: Annotated[str, Form()],
        profile: Annotated[str, Form()],
        engagement: Annotated[str, Form()],
        approval: Annotated[str, Form()],
        targets: Annotated[str, Form()],
        allowed_domains: Annotated[str, Form()],
        name: Annotated[str, Form()] = "",
        report_formats: Annotated[str, Form()] = "",
        confirm: Annotated[str, Form()] = "",
        session: WebSession = reads_athena,
    ) -> Response:
        _check_csrf(session, csrf_token)
        _rate_limit(session)
        form = {
            "profile": profile,
            "engagement": engagement,
            "approval": approval,
            "targets": targets,
            "allowed_domains": allowed_domains,
            "name": name,
            "report_formats": report_formats,
            "confirm": confirm,
        }

        def _error(message: str) -> Response:
            return _page(
                request,
                "athena.html",
                _athena_context(session, form=form, error=message),
                code=422,
            )

        if confirm != "on":
            # A profile never self-authorizes a run: the plan is marked authorized
            # only on an explicit, confirmed assertion by the operator.
            return _error(
                msg(
                    "Authorization must be confirmed: tick the confirmation box only for an "
                    "engagement you are authorized to assess. A profile never self-authorizes "
                    "a run."
                )
            )
        domains = tuple(
            item.strip() for item in re.split(r"[\n,]", allowed_domains) if item.strip()
        )
        if not domains:
            return _error(
                msg("At least one allowed domain is required to embed the engagement scope.")
            )
        formats = tuple(item.strip() for item in report_formats.split(",") if item.strip())
        try:
            # Static, structural messages that never echo the submitted value.
            parsed_targets = _parse_athena_targets(targets)
        except ValueError as exc:
            return _error(str(exc))
        try:
            selected = get_profile(profile)
            plan = selected.build_plan(
                engagement_id=engagement,
                approval_reference=approval,
                targets=parsed_targets,
                allowed_domains=domains,
                name=name or None,
                confirmed=True,
                report_formats=formats or None,
            )
        except UnknownProfileError:
            return _error(msg("Unknown profile: choose 'light' or 'deep'."))
        except ValueError:
            # Static, structural: the inputs are out of shape or bounds (empty
            # scope, unknown report format, or a mismatched engagement id).
            return _error(
                msg(
                    "The plan could not be built: check that the profile, scope and "
                    "report formats are valid and within the accepted bounds."
                )
            )
        return _page(
            request,
            "athena.html",
            _athena_context(session, form=form, plan=_athena_plan_result(plan, selected)),
        )

    @app.get("/argus", response_class=HTMLResponse, include_in_schema=False)
    def argus_page(request: Request, session: WebSession = reads_argus) -> Response:
        return _page(request, "argus.html", _argus_context(session))

    @app.post("/argus/ct-subdomains", response_class=HTMLResponse, include_in_schema=False)
    def argus_ct_subdomains(
        request: Request,
        csrf_token: Annotated[str, Form()],
        domain: Annotated[str, Form()],
        payload: Annotated[str, Form()],
        session: WebSession = reads_argus,
    ) -> Response:
        _check_csrf(session, csrf_token)
        _rate_limit(session)
        try:
            subdomains = parse_crtsh_response(domain, payload)
        except CertificateTransparencyError:
            # Static, structural message: the pasted payload is not a crt.sh JSON
            # array. It never echoes the submitted content.
            return _page(
                request,
                "argus.html",
                _argus_context(
                    session,
                    domain=domain,
                    payload_text=payload,
                    error=msg(
                        "The payload is not a valid Certificate Transparency JSON array "
                        "(crt.sh ?output=json). Paste the exact response and try again."
                    ),
                ),
                code=422,
            )
        result = {
            "domain": domain.lower().rstrip("."),
            "subdomain_count": len(subdomains),
            "subdomains": subdomains,
        }
        return _page(
            request,
            "argus.html",
            _argus_context(session, domain=domain, payload_text=payload, result=result),
        )

    def _parse_header_lines(raw: str) -> dict[str, str]:
        """Parse ``Name: value`` lines into a header map (offline, shape only)."""
        headers: dict[str, str] = {}
        for line in raw.splitlines():
            item = line.strip()
            if not item:
                continue
            name, separator, value = item.partition(":")
            if not separator:
                raise ValueError(msg("each header line must be 'Name: value'"))
            headers[name.strip()] = value.strip()
        return headers

    @app.get("/artemis", response_class=HTMLResponse, include_in_schema=False)
    def artemis_page(request: Request, session: WebSession = reads_artemis) -> Response:
        return _page(request, "artemis.html", _artemis_context(session))

    @app.post("/artemis/fingerprint", response_class=HTMLResponse, include_in_schema=False)
    def artemis_fingerprint(
        request: Request,
        csrf_token: Annotated[str, Form()],
        url: Annotated[str, Form()],
        headers: Annotated[str, Form()],
        status: Annotated[str, Form()] = "200",
        body: Annotated[str, Form()] = "",
        session: WebSession = reads_artemis,
    ) -> Response:
        _check_csrf(session, csrf_token)
        _rate_limit(session)

        def _error(message: str) -> Response:
            return _page(
                request,
                "artemis.html",
                _artemis_context(
                    session,
                    url=url,
                    status=status,
                    headers_text=headers,
                    body_text=body,
                    error=message,
                ),
                code=422,
            )

        try:
            status_code = int(status)
        except ValueError:
            return _error(msg("The status code must be an integer between 100 and 599."))
        if not 100 <= status_code <= 599:
            return _error(msg("The status code must be an integer between 100 and 599."))
        try:
            header_map = _parse_header_lines(headers)
        except ValueError as exc:
            return _error(str(exc))
        response = HttpResponse(
            url=url,
            status=status_code,
            headers=header_map,
            body=body.encode("utf-8"),
        )
        fingerprints = fingerprint_response(response)
        return _page(
            request,
            "artemis.html",
            _artemis_context(
                session,
                url=url,
                status=status,
                headers_text=headers,
                body_text=body,
                fingerprints=fingerprints,
                analyzed=True,
            ),
        )

    def _helios_context(
        session: WebSession,
        *,
        banner: str = "",
        port: str = "",
        result: dict[str, object] | None = None,
        error: str | None = None,
    ) -> dict[str, object]:
        return {
            "banner": banner,
            "port": port,
            "result": result,
            "error": error,
            "csrf_token": _csrf_token(session.nonce),
        }

    @app.get("/helios", response_class=HTMLResponse, include_in_schema=False)
    def helios_page(request: Request, session: WebSession = reads_helios) -> Response:
        return _page(request, "helios.html", _helios_context(session))

    @app.post("/helios/identify", response_class=HTMLResponse, include_in_schema=False)
    def helios_identify(
        request: Request,
        csrf_token: Annotated[str, Form()],
        banner: Annotated[str, Form()] = "",
        port: Annotated[str, Form()] = "",
        session: WebSession = reads_helios,
    ) -> Response:
        _check_csrf(session, csrf_token)
        _rate_limit(session)

        def _error(message: str) -> Response:
            return _page(
                request,
                "helios.html",
                _helios_context(session, banner=banner, port=port, error=message),
                code=422,
            )

        port_number: int | None = None
        if port.strip():
            try:
                port_number = int(port)
            except ValueError:
                return _error(msg("The port must be an integer between 1 and 65535."))
            if not 1 <= port_number <= 65535:
                return _error(msg("The port must be an integer between 1 and 65535."))
        if not banner.strip() and port_number is None:
            return _error(msg("Provide a banner, a port, or both."))

        sanitized = sanitize_banner(banner.encode("utf-8", errors="replace"))
        banner_service, product = identify_banner(sanitized)
        if banner_service is not None:
            service, identified_from = banner_service, "banner"
        elif port_number is not None and service_for(port_number) != "unknown":
            service, identified_from = service_for(port_number), "port"
        else:
            service, identified_from = "unknown", "none"
        result: dict[str, object] = {
            "port": port_number,
            "service": service,
            "product": product,
            "risky": is_risky(service),
            "identified_from": identified_from,
        }
        return _page(
            request,
            "helios.html",
            _helios_context(session, banner=banner, port=port, result=result),
        )

    def _hermes_context(
        session: WebSession,
        *,
        text: str = "",
        path: str = "submitted",
        result: dict[str, object] | None = None,
        error: str | None = None,
    ) -> dict[str, object]:
        return {
            "text": text,
            "path": path,
            "result": result,
            "error": error,
            "csrf_token": _csrf_token(session.nonce),
        }

    @app.get("/hermes", response_class=HTMLResponse, include_in_schema=False)
    def hermes_page(request: Request, session: WebSession = reads_hermes) -> Response:
        return _page(request, "hermes.html", _hermes_context(session))

    @app.post("/hermes/scan", response_class=HTMLResponse, include_in_schema=False)
    def hermes_scan(
        request: Request,
        csrf_token: Annotated[str, Form()],
        text: Annotated[str, Form()] = "",
        path: Annotated[str, Form()] = "submitted",
        session: WebSession = reads_hermes,
    ) -> Response:
        _check_csrf(session, csrf_token)
        _rate_limit(session)
        label = path.strip() or "submitted"
        if not text:
            return _page(
                request,
                "hermes.html",
                _hermes_context(session, text=text, path=label, error=msg("Provide text to scan.")),
                code=422,
            )
        # The core masks every value before it is returned: a raw secret is never
        # rendered back into the page, only a masked rendering and a fingerprint.
        findings = scan_text(text, label)
        result = {
            "finding_count": len(findings),
            "findings": [
                {
                    "rule": item.rule,
                    "path": item.path,
                    "line": item.line,
                    "masked": item.masked,
                    "fingerprint": item.fingerprint,
                }
                for item in findings
            ],
        }
        return _page(
            request,
            "hermes.html",
            _hermes_context(session, text=text, path=label, result=result),
        )

    def _proteus_context(
        session: WebSession,
        *,
        form: dict[str, str] | None = None,
        result: dict[str, object] | None = None,
        error: str | None = None,
    ) -> dict[str, object]:
        return {
            "form": form or {"engagement": "", "subject": "", "sender": "", "landing_url": ""},
            "result": result,
            "error": error,
            "csrf_token": _csrf_token(session.nonce),
        }

    @app.get("/proteus", response_class=HTMLResponse, include_in_schema=False)
    def proteus_page(request: Request, session: WebSession = reads_proteus) -> Response:
        return _page(request, "proteus.html", _proteus_context(session))

    @app.post("/proteus/validate", response_class=HTMLResponse, include_in_schema=False)
    def proteus_validate(
        request: Request,
        csrf_token: Annotated[str, Form()],
        engagement: Annotated[str, Form()],
        subject: Annotated[str, Form()],
        sender: Annotated[str, Form()],
        landing_url: Annotated[str, Form()],
        session: WebSession = reads_proteus,
    ) -> Response:
        _check_csrf(session, csrf_token)
        _rate_limit(session)
        form = {
            "engagement": engagement,
            "subject": subject,
            "sender": sender,
            "landing_url": landing_url,
        }
        try:
            valid_engagement, valid_subject, valid_sender, valid_landing = (
                validate_campaign_metadata(engagement, subject, sender, landing_url)
            )
        except ValueError as exc:
            # ProteusScopeError is a ValueError; the message is a static validation
            # reason from the shared core, not an echo of the submitted content.
            return _page(
                request,
                "proteus.html",
                _proteus_context(session, form=form, error=exc.args[0]),
                code=422,
            )
        result: dict[str, object] = {
            "engagement": valid_engagement,
            "subject": valid_subject,
            "sender": valid_sender,
            "landing_url": valid_landing,
        }
        return _page(
            request,
            "proteus.html",
            _proteus_context(session, form=form, result=result),
        )

    # ----------------------------------------------------------------------- #
    # Knowledge views: correlations (CORR-2) and explainability (EXPL-2), on the
    # same offline cores as the CLI/API (WEB-8). A correlation's epistemic class
    # is always shown, so a hypothesis is never presented as a proven fact.
    # ----------------------------------------------------------------------- #

    def _parse_findings_json(text: str, *, max_items: int) -> list[Finding]:
        """Parse a pasted JSON array of ``olympus.finding`` objects, bounded.

        A single finding object is also accepted (wrapped into a one-item list).
        Raises :class:`ValueError` on anything else — malformed JSON, the wrong
        shape, or more than ``max_items`` — so the page fails closed with a static
        message rather than silently showing fewer findings than were submitted.
        """
        if len(text.encode("utf-8")) > MAX_KNOWLEDGE_INPUT_BYTES:
            raise ValueError(msg("input exceeds the accepted size"))
        try:
            raw = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(msg("input is not valid JSON")) from exc
        items = raw if isinstance(raw, list) else [raw]
        if not items:
            raise ValueError(msg("no findings were provided"))
        if len(items) > max_items:
            raise ValueError(
                msg("more than %(max_items)s findings were provided", max_items=max_items)
            )
        try:
            return [Finding.model_validate(item) for item in items]
        except ValidationError as exc:
            raise ValueError(msg("a finding does not match the olympus.finding contract")) from exc

    def _correlations_context(
        session: WebSession,
        *,
        findings_text: str = "",
        result: dict[str, object] | None = None,
        error: str | None = None,
    ) -> dict[str, object]:
        return {
            "findings_text": findings_text,
            "result": result,
            "error": error,
            "csrf_token": _csrf_token(session.nonce),
        }

    @app.get("/correlations", response_class=HTMLResponse, include_in_schema=False)
    def correlations_page(request: Request, session: WebSession = reads_findings) -> Response:
        return _page(request, "correlations.html", _correlations_context(session))

    @app.post("/correlations", response_class=HTMLResponse, include_in_schema=False)
    def correlations_run(
        request: Request,
        findings: Annotated[str, Form()],
        csrf_token: Annotated[str, Form()],
        session: WebSession = reads_findings,
    ) -> Response:
        _check_csrf(session, csrf_token)
        _rate_limit(session)
        try:
            parsed = _parse_findings_json(findings, max_items=MAX_CORRELATION_FINDINGS)
        except ValueError:
            return _page(
                request,
                "correlations.html",
                _correlations_context(
                    session,
                    findings_text=findings,
                    error=msg(
                        "Paste a JSON array of olympus.finding objects (or one object). "
                        "The input was malformed, the wrong shape, or over the limit."
                    ),
                ),
                code=422,
            )
        # The same offline core as `olympus vulcan correlate` and the API; it
        # performs no scan and no network access.
        result = correlations_document(parsed)
        return _page(
            request,
            "correlations.html",
            _correlations_context(session, findings_text=findings, result=result),
        )

    def _explain_context(
        session: WebSession,
        *,
        finding_text: str = "",
        explanation: dict[str, object] | None = None,
        error: str | None = None,
    ) -> dict[str, object]:
        return {
            "finding_text": finding_text,
            "explanation": explanation,
            "error": error,
            "csrf_token": _csrf_token(session.nonce),
        }

    @app.get("/explain", response_class=HTMLResponse, include_in_schema=False)
    def explain_page(request: Request, session: WebSession = reads_findings) -> Response:
        return _page(request, "explain.html", _explain_context(session))

    @app.post("/explain", response_class=HTMLResponse, include_in_schema=False)
    def explain_run(
        request: Request,
        finding: Annotated[str, Form()],
        csrf_token: Annotated[str, Form()],
        session: WebSession = reads_findings,
    ) -> Response:
        _check_csrf(session, csrf_token)
        _rate_limit(session)
        try:
            parsed = _parse_findings_json(finding, max_items=1)
        except ValueError:
            return _page(
                request,
                "explain.html",
                _explain_context(
                    session,
                    finding_text=finding,
                    error=msg(
                        "Paste a single olympus.finding JSON object. The input was "
                        "malformed or did not match the contract."
                    ),
                ),
                code=422,
            )
        # The same offline core as `olympus vulcan explain` and the API: derived
        # only from the finding's own fields, nothing fetched or invented.
        explanation = explain_finding(parsed[0]).to_dict()
        return _page(
            request,
            "explain.html",
            _explain_context(session, finding_text=finding, explanation=explanation),
        )

    def _assessment_context(
        session: WebSession, form: dict[str, str] | None = None, error: str | None = None
    ) -> dict[str, object]:
        """Shared context for the guided New Assessment form (step 1)."""
        ready = _ready_scanner_names()
        engagements, engagements_unavailable = _engagement_options()
        return {
            "error": error,
            "form": form or {},
            "engagements": engagements,
            "engagement_store_unavailable": engagements_unavailable,
            "activities": _native_activities(),
            "other_activities": _other_activities(),
            "scanners": _scanner_choices(ready),
            "ready_count": len(ready),
            "manifest_required": settings.trusted_manifest_public_key_pem is not None,
            "csrf_token": _csrf_token(session.nonce),
        }

    @app.get("/assessments/new", response_class=HTMLResponse, include_in_schema=False)
    def new_assessment(request: Request, session: WebSession = writes_jobs) -> Response:
        return _page(request, "new_assessment.html", _assessment_context(session))

    @app.post("/assessments/preview", response_class=HTMLResponse, include_in_schema=False)
    def preview_assessment(
        request: Request,
        activity: Annotated[str, Form()],
        target: Annotated[str, Form()],
        scope_id: Annotated[str, Form()],
        csrf_token: Annotated[str, Form()],
        target_kind: Annotated[str, Form()] = "host",
        scanner: Annotated[str, Form()] = "",
        engagement_id: Annotated[str | None, Form()] = None,
        idempotency_key: Annotated[str | None, Form()] = None,
        signed_manifest: Annotated[str | None, Form()] = None,
        max_attempts: Annotated[int, Form()] = 1,
        session: WebSession = writes_jobs,
    ) -> Response:
        """Render the "Olympus is about to run" preview before any launch.

        Nothing is queued here: the step re-validates the scope and engagement,
        resolves the scanner (honouring automatic mode), and shows the risk
        class. Only the explicit launch form on this page submits to ``/jobs``.
        """
        _check_csrf(session, csrf_token)
        _rate_limit(session)
        form = {
            "scanner": scanner,
            "target": target,
            "target_kind": target_kind,
            "scope_id": scope_id,
            "max_attempts": str(max_attempts),
            "idempotency_key": idempotency_key or "",
            "activity": activity,
            "engagement_id": engagement_id or "",
            "signed_manifest": signed_manifest or "",
        }

        def _back(message: str, code: int = 400) -> Response:
            return _page(
                request, "new_assessment.html", _assessment_context(session, form, message), code
            )

        try:
            chosen_activity = ActivityType(activity)
        except ValueError:
            return _back(msg("Choose a valid activity type."), code=422)
        if not activity_info(chosen_activity).themis_native:
            hint = activity_info(chosen_activity).cli_hint or msg("the relevant Olympus module")
            return _back(
                msg("That activity is not run from the web yet; use %(hint)s.", hint=hint), code=422
            )

        ready = _ready_scanner_names()
        resolved = scanner.strip() or recommended_scanner(chosen_activity, ready)
        if resolved is None:
            return _back(
                msg(
                    "No scanner for this activity is ready on this host. "
                    "Check the Tools page for what is missing."
                ),
                code=422,
            )
        scanner_profile = profile(resolved)
        if scanner_profile is None:
            return _back(msg("Unknown scanner."), code=422)
        if scanner_profile.activity is not chosen_activity:
            return _back(msg("That scanner does not belong to the chosen activity."), code=422)
        if resolved not in ready:
            return _back(
                msg(
                    "'%(resolved)s' is not ready on this host; pick a ready tool or automatic "
                    "mode.",
                    resolved=resolved,
                ),
                code=422,
            )

        chosen_engagement = (engagement_id or "").strip() or None
        parsed_manifest = None
        if signed_manifest:
            try:
                parsed_manifest = SignedEngagementManifest.model_validate_json(signed_manifest)
            except ValueError:
                return _back(msg("The signed engagement manifest is not valid JSON."), code=422)
        try:
            submission = JobSubmission(
                scanner=resolved,
                target=target,
                target_kind=target_kind,  # type: ignore[arg-type]
                scope_id=scope_id,
                authorized=True,
                engagement_id=chosen_engagement,
                signed_manifest=parsed_manifest,
                idempotency_key=(idempotency_key or None),
                max_attempts=max_attempts,
            )
        except ValidationError as exc:
            return _back(_submission_problems(exc), code=422)

        engagement_name: str | None = None
        if submission.engagement_id is not None:
            if engagements_database is None:
                return _back(msg("No engagement store is configured on this server."), code=400)
            try:
                engagement = require_engagement(engagements_database, submission.engagement_id)
            except EngagementStoreError:
                return _back(msg("The selected engagement does not exist."), code=404)
            if not engagement_covers(engagement, submission.target, submission.target_kind):
                return _back(
                    msg("That target is outside the selected engagement's scope."), code=422
                )
            engagement_name = _safe(engagement.name)

        try:
            scope_path = _registered_scope(scope_root, submission.scope_id)
        except HTTPException as exc:
            return _back(msg("Scope rejected: %(detail)s", detail=exc.detail), code=exc.status_code)

        try:
            manifest_sha256 = authorize_submission_manifest(settings, submission)
        except HTTPException as exc:
            return _back(
                msg("Authorization rejected: %(detail)s", detail=exc.detail), code=exc.status_code
            )

        # Redacted dry-run command (SEC-G): the exact argv the scan would run,
        # built offline from the same shared preview helper the CLI uses. Shown
        # before confirmation; ``None`` degrades to an honest "not shown" note.
        planned_command_tokens: list[str] | None = None
        try:
            from olympus.themis.application import load_scope
            from olympus.themis.preview import planned_command

            tokens = planned_command(
                resolved, submission.target, submission.target_kind, load_scope(scope_path)
            )
            planned_command_tokens = list(tokens) if tokens is not None else None
        except (OSError, ValueError):
            planned_command_tokens = None

        needs_confirmation = scanner_profile.risk is not RiskClass.PASSIVE
        return _page(
            request,
            "assessment_preview.html",
            {
                "scanner": resolved,
                "automatic": not scanner.strip(),
                "summary": scanner_profile.summary,
                "activity_title": activity_info(chosen_activity).title,
                "risk": scanner_profile.risk.value,
                "risk_label": _RISK_LABELS[scanner_profile.risk],
                "risk_explanation": RISK_EXPLANATION[scanner_profile.risk],
                "planned_command": planned_command_tokens,
                "engine_preflight": _engine_preflight_summary(resolved),
                "needs_confirmation": needs_confirmation,
                # The raw target is what the launch form must resubmit (and what
                # /jobs re-validates); the safe copy is only ever displayed.
                "target": submission.target,
                "target_display": _safe(submission.target),
                "target_kind": submission.target_kind,
                "scope_id": submission.scope_id,
                "engagement_id": submission.engagement_id or "",
                "engagement_name": engagement_name,
                "idempotency_key": submission.idempotency_key or "",
                "max_attempts": submission.max_attempts,
                "signed_manifest": signed_manifest or "",
                "manifest_sha256": manifest_sha256,
                "csrf_token": _csrf_token(session.nonce),
            },
        )

    def _smart_scan_context(
        session: WebSession, form: dict[str, str] | None = None, error: str | None = None
    ) -> dict[str, object]:
        """Shared context for the Smart Scan form (step 1, before any plan)."""
        engagements, engagements_unavailable = _engagement_options()
        return {
            "error": error,
            "form": form or {},
            "engagements": engagements,
            "engagement_store_unavailable": engagements_unavailable,
            "objectives": [
                {"value": item.value, "summary": OBJECTIVE_SUMMARY[item]} for item in objectives()
            ],
            "risk_levels": [
                {"value": level.value, "label": _RISK_LABELS[level]}
                for level in (RiskClass.PASSIVE, RiskClass.ACTIVE, RiskClass.INTRUSIVE)
            ],
            "manifest_required": settings.trusted_manifest_public_key_pem is not None,
            "plan": None,
            "csrf_token": _csrf_token(session.nonce),
        }

    def _present_smart_scan_plan(
        plan: SmartScanPlan, *, scope_id: str, engagement_name: str | None
    ) -> dict[str, object]:
        """Project a plan into a redacted, handoff-ready view for the template.

        Each stage carries the fields the existing ``/assessments/preview`` form
        needs, so launching a step still goes through the real scope,
        authorization and preview gate — the Smart Scan page only proposes.
        Target- and scanner-derived text is escaped with :func:`_safe` so a
        hostile hostname or rationale cannot inject markup (ROADMAP ``SEC-H``).
        """
        return {
            "objective": plan.objective.value,
            "objective_summary": OBJECTIVE_SUMMARY[plan.objective],
            "target": plan.target,
            "target_display": _safe(plan.target),
            "target_kind": plan.target_kind,
            "scope_id": scope_id,
            "engagement_id": plan.engagement_id or "",
            "engagement_name": engagement_name,
            "in_scope": plan.in_scope,
            "max_risk": plan.max_risk.value,
            "max_risk_label": _RISK_LABELS[plan.max_risk],
            "requires_authorization": plan.requires_authorization,
            "digest": plan.digest,
            "stages": [
                {
                    "order": stage.order,
                    "activity": stage.activity.value,
                    "activity_title": activity_info(stage.activity).title,
                    "scanner": stage.scanner,
                    "risk": stage.risk.value,
                    "risk_label": _RISK_LABELS[stage.risk],
                    "risk_explanation": RISK_EXPLANATION[stage.risk],
                    "needs_authorization": stage.needs_authorization,
                    "rationale": _safe(stage.rationale),
                }
                for stage in plan.stages
            ],
            "excluded": [
                {"activity": dropped.activity.value, "reason": _safe(dropped.reason)}
                for dropped in plan.excluded
            ],
        }

    @app.get("/assessments/smart", response_class=HTMLResponse, include_in_schema=False)
    def smart_scan(request: Request, session: WebSession = writes_jobs) -> Response:
        return _page(request, "smart_scan.html", _smart_scan_context(session))

    @app.post("/assessments/smart/plan", response_class=HTMLResponse, include_in_schema=False)
    def smart_scan_plan(
        request: Request,
        objective: Annotated[str, Form()],
        target: Annotated[str, Form()],
        scope_id: Annotated[str, Form()],
        csrf_token: Annotated[str, Form()],
        target_kind: Annotated[str, Form()] = "host",
        max_risk: Annotated[str, Form()] = "active",
        engagement_id: Annotated[str | None, Form()] = None,
        session: WebSession = writes_jobs,
    ) -> Response:
        """Propose a deterministic Smart Scan pipeline. Queues and runs nothing.

        The plan is built from the same interface-agnostic engine the CLI uses,
        so it is reproducible. When an engagement is chosen the target is
        scope-checked here: a target outside its perimeter yields a plan with no
        stages, so no branch is ever proposed out of scope.
        """
        _check_csrf(session, csrf_token)
        _rate_limit(session)
        form = {
            "objective": objective,
            "target": target,
            "target_kind": target_kind,
            "scope_id": scope_id,
            "max_risk": max_risk,
            "engagement_id": engagement_id or "",
        }

        def _back(message: str, code: int = 400) -> Response:
            return _page(
                request, "smart_scan.html", _smart_scan_context(session, form, message), code
            )

        try:
            chosen_objective = ScanObjective(objective)
        except ValueError:
            return _back(msg("Choose a valid objective."), code=422)
        try:
            ceiling = RiskClass(max_risk)
        except ValueError:
            return _back(msg("Choose a valid risk ceiling."), code=422)
        if target_kind not in {"host", "domain", "url"}:
            return _back(msg("Target kind must be host, domain or url."), code=422)
        if not target.strip():
            return _back(msg("Enter a target."), code=422)

        chosen_engagement = (engagement_id or "").strip() or None
        resolved_engagement = None
        engagement_name: str | None = None
        if chosen_engagement is not None:
            if engagements_database is None:
                return _back(msg("No engagement store is configured on this server."), code=400)
            try:
                resolved_engagement = require_engagement(engagements_database, chosen_engagement)
            except EngagementStoreError:
                return _back(msg("The selected engagement does not exist."), code=404)
            engagement_name = _safe(resolved_engagement.name)

        plan = propose_pipeline(
            objective=chosen_objective,
            target=target,
            target_kind=target_kind,
            ready=_ready_scanner_names(),
            engagement=resolved_engagement,
            max_risk=ceiling,
        )

        context = _smart_scan_context(session, form)
        context["plan"] = _present_smart_scan_plan(
            plan, scope_id=scope_id, engagement_name=engagement_name
        )
        return _page(request, "smart_scan.html", context)

    @app.post("/jobs", include_in_schema=False)
    def submit_job(
        request: Request,
        scanner: Annotated[str, Form()],
        target: Annotated[str, Form()],
        scope_id: Annotated[str, Form()],
        csrf_token: Annotated[str, Form()],
        target_kind: Annotated[str, Form()] = "host",
        authorized: Annotated[str | None, Form()] = None,
        engagement_id: Annotated[str | None, Form()] = None,
        idempotency_key: Annotated[str | None, Form()] = None,
        signed_manifest: Annotated[str | None, Form()] = None,
        max_attempts: Annotated[int, Form()] = 1,
        session: WebSession = writes_jobs,
    ) -> Response:
        _check_csrf(session, csrf_token)
        _rate_limit(session)
        form = {
            "scanner": scanner,
            "target": target,
            "target_kind": target_kind,
            "scope_id": scope_id,
            "max_attempts": str(max_attempts),
            "idempotency_key": idempotency_key or "",
            "engagement_id": engagement_id or "",
            "signed_manifest": signed_manifest or "",
        }

        def _error(message: str, code: int = 400) -> Response:
            return _page(
                request,
                "new_assessment.html",
                _assessment_context(session, form, message),
                code=code,
            )

        is_authorized = (authorized or "").strip().lower() in {"on", "true", "1", "yes"}
        if not is_authorized:
            return _error(msg("Documented authorization must be confirmed before an active scan."))
        chosen_engagement = (engagement_id or "").strip() or None
        parsed_manifest = None
        if signed_manifest:
            try:
                parsed_manifest = SignedEngagementManifest.model_validate_json(signed_manifest)
            except ValueError:
                return _error(msg("The signed engagement manifest is not valid JSON."), code=422)
        try:
            submission = JobSubmission(
                scanner=scanner,
                target=target,
                target_kind=target_kind,  # type: ignore[arg-type]
                scope_id=scope_id,
                authorized=True,
                engagement_id=chosen_engagement,
                signed_manifest=parsed_manifest,
                idempotency_key=(idempotency_key or None),
                max_attempts=max_attempts,
            )
        except ValidationError as exc:
            return _error(_submission_problems(exc), code=422)
        if submission.engagement_id is not None:
            if engagements_database is None:
                return _error(msg("No engagement store is configured on this server."), code=400)
            try:
                engagement = require_engagement(engagements_database, submission.engagement_id)
            except EngagementStoreError:
                return _error(msg("The selected engagement does not exist."), code=404)
            if not engagement_covers(engagement, submission.target, submission.target_kind):
                return _error(
                    msg("That target is outside the selected engagement's scope."), code=422
                )
        try:
            scope_path = _registered_scope(scope_root, submission.scope_id)
        except HTTPException as exc:
            return _error(
                msg("Scope rejected: %(detail)s", detail=exc.detail), code=exc.status_code
            )
        try:
            manifest_sha256 = authorize_submission_manifest(settings, submission)
        except HTTPException as exc:
            return _error(
                msg("Authorization rejected: %(detail)s", detail=exc.detail), code=exc.status_code
            )
        try:
            job = store.submit(
                scanner=submission.scanner,
                target=submission.target,
                target_kind=submission.target_kind,
                scope_path=scope_path,
                authorized=True,
                manifest_sha256=manifest_sha256,
                idempotency_key=submission.idempotency_key,
                max_attempts=submission.max_attempts,
            )
        except IdempotencyConflict as exc:
            return _error(
                msg(
                    "Idempotency key already used for a different request: %(reason)s",
                    reason=exc.args[0],
                ),
                code=409,
            )
        except ValueError as exc:
            return _error(msg("Rejected: %(reason)s", reason=exc.args[0]), code=422)
        with telemetry.span("themis.job.queued", Correlation(job_id=job.job_id)):
            return RedirectResponse(f"/jobs/{job.job_id}", status_code=status.HTTP_303_SEE_OTHER)

    @app.get("/jobs/{job_id}", response_class=HTMLResponse, include_in_schema=False)
    def job_detail(request: Request, job_id: str, session: WebSession = reads_jobs) -> Response:
        try:
            job = store.get(job_id)
        except KeyError:
            return _page(request, "not_found.html", {"job_id": _safe(job_id)}, code=404)
        evidence_view: dict[str, object] | None = None
        if settings.evidence_directory is not None:
            try:
                verification = verified_job_evidence(settings, job)
            except HTTPException as exc:
                evidence_view = {
                    "valid": False,
                    "pending": job.state not in TERMINAL_STATES,
                    "message": _safe(exc.detail),
                }
            else:
                evidence_view = {
                    "valid": True,
                    "pending": False,
                    "sha256": verification.evidence_sha256,
                    "run_id": _safe(verification.evidence.run_id),
                    "created_at": verification.evidence.created_at.isoformat(),
                    "engine": verification.evidence.engine.name,
                    "state": verification.evidence.outcome.state,
                }
        results: dict[str, object] | None = None
        if "findings:read" in session.scopes:
            try:
                recorded = _job_results(job)
            except ValueError:
                results = {"unreadable": True}
            else:
                if recorded is not None:
                    shown = recorded[1][:_JOB_FINDINGS_SHOWN]
                    results = {
                        "unreadable": False,
                        "total": len(recorded[1]),
                        "findings": [_present_finding_row(FindingView(item)) for item in shown],
                    }
        return _page(
            request,
            "job_detail.html",
            {
                "job": _present_job(job),
                "results": results,
                "outcome": _assessment_outcome(job),
                "evidence": evidence_view,
                "can_cancel": "jobs:cancel" in session.scopes,
                "csrf_token": _csrf_token(session.nonce),
            },
        )

    @app.get("/jobs/{job_id}/report", include_in_schema=False)
    def job_report(
        request: Request,
        job_id: str,
        format: str = "html",
        reader: WebSession = reads_jobs,
        session: WebSession = reads_findings,
    ) -> Response:
        """Download the report of what one job found (ROADMAP ``WEB-5``).

        It uses the renderers of ``/findings/report``. A partial run says so in the
        heading of the report, because the file is read away from the job page.
        """
        chosen = _report_format(format)
        try:
            job = store.get(job_id)
        except KeyError:
            return _page(request, "not_found.html", {"job_id": _safe(job_id)}, code=404)
        try:
            recorded = _job_results(job)
        except ValueError as exc:
            raise HTTPException(
                status_code=503, detail=msg("the recorded result of this job is not readable")
            ) from exc
        if recorded is None:
            raise HTTPException(status_code=409, detail=msg("this job has no result to report"))
        label = f"{job.job_id} · {_safe(job.target)}"
        if job.state is JobState.PARTIAL:
            label += " · " + say("partial coverage")
        return _report_download(label, recorded[0], recorded[1], chosen)

    @app.post("/jobs/{job_id}/cancel", include_in_schema=False)
    def cancel_job(
        request: Request,
        job_id: str,
        csrf_token: Annotated[str, Form()],
        session: WebSession = cancels_jobs,
    ) -> Response:
        _check_csrf(session, csrf_token)
        try:
            store.cancel(job_id)
        except KeyError:
            return _page(request, "not_found.html", {"job_id": _safe(job_id)}, code=404)
        return RedirectResponse(f"/jobs/{job_id}", status_code=status.HTTP_303_SEE_OTHER)

    @app.get("/findings", response_class=HTMLResponse, include_in_schema=False)
    def findings_page(
        request: Request,
        status_filter: str = "",
        severity: str = "",
        source: str = "",
        text: str = "",
        kev_only: str = "",
        has_cve: str = "",
        min_risk: str = "",
        engagement: str = "",
        tag: str = "",
        asset: str = "",
        session: WebSession = reads_findings,
    ) -> Response:
        """List findings, filtered and ranked exactly as the CLI does.

        Narrowing reuses :class:`FindingFilter`/:func:`search_findings` and the
        ordering reuses :func:`rank_by_risk`, so the browser produces the same
        result set the operator would get from ``olympus vulcan findings list``.
        Unrecognised filter values simply do not constrain the result.
        """
        query, filters = _finding_filter_from_params(
            status_filter=status_filter,
            severity=severity,
            source=source,
            text=text,
            kev_only=kev_only,
            has_cve=has_cve,
            min_risk=min_risk,
            engagement=engagement,
            tag=tag,
            asset=asset,
        )
        base_context: dict[str, object] = {
            "configured": findings_directory is not None,
            "filters": filters,
            "options": _finding_filter_options(),
            "findings": [],
            "total": 0,
            "matched": 0,
            "error": None,
            "lifecycle_enabled": findings_database is not None,
            "report_query": urlencode({k: v for k, v in filters.items() if v}),
        }
        if findings_directory is None:
            return _page(request, "findings.html", base_context)
        try:
            catalogue = _load_findings_catalogue()
        except _FindingsUnavailable as exc:
            return _page(request, "findings.html", {**base_context, "error": exc.detail})

        store = _open_transition_store()
        try:
            effective = [_effective_finding(finding, store) for finding in catalogue]
        finally:
            if store is not None:
                store.close()
        matched = rank_by_risk(search_findings(effective, query))
        rows = [_present_finding_row(FindingView(finding)) for finding in matched]
        return _page(
            request,
            "findings.html",
            {
                **base_context,
                "findings": rows,
                "total": len(catalogue),
                "matched": len(rows),
            },
        )

    @app.get("/findings/attack", response_class=HTMLResponse, include_in_schema=False)
    def findings_attack(
        request: Request,
        format: str = "html",
        session: WebSession = reads_findings,
    ) -> Response:
        """Expose the existing offline CWE overlay without implying detection coverage."""
        if format not in {"html", "navigator"}:
            raise HTTPException(status_code=422, detail=msg("format must be html or navigator"))
        context: dict[str, object] = {
            "configured": findings_directory is not None,
            "error": None,
            "rows": [],
            "total": 0,
            "mapped": 0,
            "techniques": 0,
            "map_version": ATTACK_MAP_VERSION,
        }
        if findings_directory is None:
            if format == "navigator":
                raise HTTPException(
                    status_code=400, detail=msg("no findings directory is configured")
                )
            return _page(request, "findings_attack.html", context)
        try:
            catalogue = _load_findings_catalogue()
        except _FindingsUnavailable as exc:
            if format == "navigator":
                raise HTTPException(status_code=503, detail=exc.detail) from exc
            return _page(request, "findings_attack.html", {**context, "error": exc.detail}, 503)
        overlays = associate_all(catalogue)
        counts = technique_counts(overlays)
        if format == "navigator":
            layer = build_navigator_layer(
                counts,
                name="Olympus Vulcan finding associations",
                description=(
                    f"Automatic CWE associations (map {ATTACK_MAP_VERSION}). Scores count "
                    "associations, not verified attacks or detection coverage."
                ),
            )
            return JSONResponse(
                layer,
                headers={"Content-Disposition": 'attachment; filename="olympus-attack.json"'},
            )
        titles = {finding.finding_id: _safe(finding.title) for finding in catalogue}
        return _page(
            request,
            "findings_attack.html",
            {
                **context,
                "total": len(overlays),
                "mapped": sum(bool(overlay.associations) for overlay in overlays),
                "techniques": len(counts),
                "rows": [
                    {
                        "finding_id": overlay.finding_id,
                        "title": titles[overlay.finding_id],
                        "associations": [item.to_dict() for item in overlay.associations],
                    }
                    for overlay in overlays
                ],
            },
        )

    @app.get("/findings/report", include_in_schema=False)
    def findings_report(
        request: Request,
        format: str = "md",
        engagement: str = "",
        status_filter: str = "",
        severity: str = "",
        source: str = "",
        text: str = "",
        kev_only: str = "",
        has_cve: str = "",
        min_risk: str = "",
        tag: str = "",
        asset: str = "",
        report_section: str = "full",
        session: WebSession = reads_findings,
    ) -> Response:
        """Export a Vulcan report of the *currently filtered* findings (ROADMAP ``WEB-I``).

        The report builder composes over Vulcan without duplicating any rendering
        logic: it narrows the catalogue with the **same** filter the table uses
        (:func:`_finding_filter_from_params`), builds the canonical
        :class:`~olympus.core.models.SecurityReport` with
        :func:`build_report_model`, and renders it with the existing
        :func:`render_report_markdown` / :func:`render_report_html` / the model's
        own JSON dump. The result is served as a download so what reaches the
        browser is a report, not a page.
        """
        chosen = _report_format(format)
        if findings_directory is None:
            raise HTTPException(status_code=400, detail=msg("no findings directory is configured"))
        try:
            catalogue = _load_findings_catalogue()
        except _FindingsUnavailable as exc:
            raise HTTPException(status_code=503, detail=exc.detail) from exc

        query, _ = _finding_filter_from_params(
            status_filter=status_filter,
            severity=severity,
            source=source,
            text=text,
            kev_only=kev_only,
            has_cve=has_cve,
            min_risk=min_risk,
            engagement=engagement,
            tag=tag,
            asset=asset,
        )
        store = _open_transition_store()
        try:
            effective = [_effective_finding(finding, store) for finding in catalogue]
        finally:
            if store is not None:
                store.close()
        matched = rank_by_risk(search_findings(effective, query))

        label = _safe(engagement.strip()) or "olympus-findings"
        # An unknown section is the full report.
        section: ReportSection = "executive" if report_section.strip() == "executive" else "full"
        return _report_download(label, [], matched, chosen, section=section)

    @app.get("/findings/diff", response_class=HTMLResponse, include_in_schema=False)
    def findings_diff(
        request: Request, format: str = "", session: WebSession = reads_findings
    ) -> Response:
        """Compare the baseline run against the current findings (ROADMAP ``WEB-I``).

        Shows what is **new** (a regression), **resolved** (the evidence a fix
        landed) and **persistent** between a configured baseline directory and the
        current findings directory, reusing :func:`diff_findings` — the same
        engine the CLI (``olympus vulcan diff``) uses — so both agree. It never
        rewrites either producer artifact. ``?format=json`` returns the machine
        -readable ``ScanDiff`` (the same projection as ``vulcan diff --format
        json``) for automation; the default renders the HTML page.
        """
        as_json = format.strip().lower()
        if as_json not in {"", "json"}:
            raise HTTPException(status_code=422, detail=msg("format must be json"))
        wants_json = as_json == "json"
        context: dict[str, object] = {
            "has_current": findings_directory is not None,
            "has_baseline": baseline_findings_directory is not None,
            "configured": findings_directory is not None
            and baseline_findings_directory is not None,
            "error": None,
            "summary": None,
            "new": [],
            "resolved": [],
            "persistent": [],
        }
        if findings_directory is None or baseline_findings_directory is None:
            if wants_json:
                raise HTTPException(
                    status_code=400,
                    detail=msg(
                        "scan diff needs both --findings-directory and --baseline-directory"
                    ),
                )
            return _page(request, "findings_diff.html", context)
        try:
            current = _load_findings_catalogue()
            baseline = _load_findings_from(baseline_findings_directory)
        except _FindingsUnavailable as exc:
            if wants_json:
                raise HTTPException(status_code=503, detail=exc.detail) from exc
            return _page(request, "findings_diff.html", {**context, "error": exc.detail})
        result = diff_findings(baseline, current)
        if wants_json:
            return Response(
                content=json.dumps(result.to_dict(), indent=2, sort_keys=True) + "\n",
                media_type="application/json",
                headers={
                    "Content-Disposition": 'attachment; filename="olympus-scan-diff.json"',
                    "Cache-Control": "no-store",
                },
            )
        return _page(
            request,
            "findings_diff.html",
            {
                **context,
                "summary": result.summary(),
                "new": [_present_finding_row(FindingView(f)) for f in result.new],
                "resolved": [_present_finding_row(FindingView(f)) for f in result.resolved],
                "persistent": [
                    {
                        **_present_finding_row(FindingView(item.current)),
                        "baseline_severity": item.baseline.severity.value,
                        "severity_changed": item.severity_changed,
                        "severity_worsened": item.severity_worsened,
                        "risk_delta": f"{item.risk_delta:+g}",
                    }
                    for item in result.persistent
                ],
            },
        )

    @app.get("/findings/{finding_id}", response_class=HTMLResponse, include_in_schema=False)
    def finding_detail(
        request: Request, finding_id: str, session: WebSession = reads_findings
    ) -> Response:
        """Show one finding's detail, evidence chain and lifecycle history.

        The detail cells come from :meth:`FindingView.display_items` and the
        evidence browser from :func:`build_finding_evidence_view` (custody is
        rendered honestly as "no custody record" when no ledger is wired in).
        The transition choices are exactly :func:`allowed_transitions` of the
        finding's effective status — the GUI never invents a workflow edge.
        """
        if findings_directory is None:
            return _page(request, "finding_detail.html", {"configured": False})
        try:
            catalogue = _load_findings_catalogue()
        except _FindingsUnavailable as exc:
            return _page(
                request, "finding_detail.html", {"configured": True, "error": exc.detail}, code=200
            )
        base = next((item for item in catalogue if item.finding_id == finding_id), None)
        if base is None:
            return _page(request, "not_found.html", {"job_id": _safe(finding_id)}, code=404)

        store = _open_transition_store()
        try:
            finding = _effective_finding(base, store)
            history = store.history(finding.finding_id) if store is not None else []
        finally:
            if store is not None:
                store.close()

        view = FindingView(finding)
        evidence = build_finding_evidence_view(finding)
        transitions = [
            {"value": target.value, "label": _FINDING_STATUS_LABELS[target]}
            for target in sorted(allowed_transitions(finding.status), key=lambda item: item.value)
        ]
        history_rows = [
            {
                "from": _FINDING_STATUS_LABELS.get(record.from_status, record.from_status.value),
                "to": _FINDING_STATUS_LABELS.get(record.to_status, record.to_status.value),
                "actor": _safe(record.actor),
                "reason": _safe(record.reason) if record.reason else None,
                "retest_evidence": (
                    _safe(record.retest_evidence) if record.retest_evidence else None
                ),
                "occurred_at": record.occurred_at.isoformat(),
            }
            for record in history
        ]
        return _page(
            request,
            "finding_detail.html",
            {
                "configured": True,
                "error": None,
                "finding_id": finding.finding_id,
                "title": _safe(finding.title),
                "description": _safe(finding.description) if finding.description else None,
                "status": finding.status.value,
                "status_label": _FINDING_STATUS_LABELS.get(finding.status, finding.status.value),
                "severity": finding.severity.value,
                "items": _present_finding_items(view),
                "evidence_rows": evidence.rows(),
                "custody_signature": evidence.custody_signature(),
                "transitions": transitions,
                "suppression_values": sorted(item.value for item in SUPPRESSED_STATUSES),
                "lifecycle_enabled": findings_database is not None,
                "can_transition": "findings:write" in session.scopes,
                "history": history_rows,
                "csrf_token": _csrf_token(session.nonce),
            },
        )

    @app.post("/findings/{finding_id}/transition", include_in_schema=False)
    def transition_finding(
        request: Request,
        finding_id: str,
        target: Annotated[str, Form()],
        csrf_token: Annotated[str, Form()],
        reason: Annotated[str, Form()] = "",
        retest_evidence: Annotated[str, Form()] = "",
        session: WebSession = writes_findings,
    ) -> Response:
        """Record a lifecycle transition for one finding, with audit.

        The move is validated by the shared state machine
        (:func:`record_transition`) against the finding's *effective* status and
        appended to the append-only store — the immutable bundle is never
        rewritten. Suppressing a finding (accepted-risk / false-positive) requires
        a non-empty reason, mirroring :func:`olympus.core.finding_lifecycle.suppress`.
        Closing a finding requires ``retest_evidence`` (a real ``olympus.evidence``
        custody id or SHA-256 digest) and goes through
        :func:`olympus.core.finding_lifecycle.close_after_retest`: a finding is
        never recorded as resolved without the proof of a retest (``VAL-2``).
        """
        _check_csrf(session, csrf_token)
        _rate_limit(session)
        if findings_directory is None:
            raise HTTPException(status_code=400, detail=msg("no findings directory is configured"))
        if findings_database is None:
            raise HTTPException(
                status_code=400,
                detail=msg("no finding lifecycle store is configured on this server"),
            )
        try:
            catalogue = _load_findings_catalogue()
        except _FindingsUnavailable as exc:
            raise HTTPException(status_code=503, detail=exc.detail) from exc
        base = next((item for item in catalogue if item.finding_id == finding_id), None)
        if base is None:
            return _page(request, "not_found.html", {"job_id": _safe(finding_id)}, code=404)

        target_status = _as_finding_status(target)
        if target_status is None:
            raise HTTPException(status_code=422, detail=msg("unknown target status"))
        if target_status in SUPPRESSED_STATUSES and not reason.strip():
            raise HTTPException(
                status_code=422,
                detail=msg("a reason is required to accept or dismiss a finding"),
            )
        if target_status is FindingStatus.CLOSED and not retest_evidence.strip():
            raise HTTPException(
                status_code=422,
                detail=msg(
                    "closing a finding requires retest evidence: an olympus.evidence "
                    "custody id (EVD-YYYY-NNNNN) or a SHA-256 digest"
                ),
            )

        store = _open_transition_store()
        assert store is not None  # noqa: S101 - guarded by the findings_database check above
        try:
            finding = _effective_finding(base, store)
            try:
                if target_status is FindingStatus.CLOSED:
                    _, built = close_after_retest(
                        finding,
                        actor=session.identity_id,
                        retest_evidence=retest_evidence.strip(),
                        reason=reason.strip(),
                    )
                else:
                    _, built = record_transition(
                        finding,
                        target_status,
                        actor=session.identity_id,
                        reason=reason.strip(),
                    )
            except (FindingTransitionError, ValidationError) as exc:
                raise HTTPException(status_code=422, detail=_safe(str(exc))) from exc
            # ``new_id`` restarts its counter per process, so a restarted worker
            # would regenerate ids already in this append-only ledger. append_next
            # allocates a store-unique id and inserts it in one transaction (with a
            # bounded retry on the primary key), so concurrent requests stay
            # collision-free without a surfaced duplicate error.
            try:
                store.append_next(built)
            except FindingTransitionStoreError as exc:
                raise HTTPException(status_code=409, detail=_safe(str(exc))) from exc
        finally:
            store.close()
        return RedirectResponse(
            f"/findings/{finding.finding_id}", status_code=status.HTTP_303_SEE_OTHER
        )

    @app.get("/jobs/{job_id}/events", include_in_schema=False)
    def job_events(request: Request, job_id: str, session: WebSession = reads_jobs) -> Response:
        del session
        language = current_language()
        # WEB-A-01 resume: on an automatic reconnect the browser re-sends the id
        # of the last event it delivered as ``Last-Event-ID``. Seeding the last
        # seen state from it means a dropped stream resumes without replaying the
        # state the client already has, while any transition it missed is emitted
        # on the next tick. The event id is the state name (states are distinct).
        resume_from = request.headers.get("last-event-id") or None

        async def stream() -> AsyncIterator[str]:
            last_state: str | None = resume_from
            # Reconnect hint so a dropped stream comes back promptly.
            yield "retry: 1000\n\n"
            # Bounded so a never-finishing job cannot hold the connection open
            # forever; the client reconnects with EventSource if it needs more.
            for _ in range(600):
                try:
                    job = store.get(job_id)
                except KeyError:
                    yield "event: error\ndata: job not found\n\n"
                    return
                view = _present_job(job)
                if view["state"] != last_state:
                    last_state = str(view["state"])
                    payload = json.dumps(
                        {
                            "state": view["state"],
                            "label": tr(str(view["state_label"]), language),
                            "terminal": view["is_terminal"],
                        }
                    )
                    yield f"id: {last_state}\nevent: state\ndata: {payload}\n\n"
                if view["is_terminal"]:
                    yield "event: end\ndata: terminal\n\n"
                    return
                await asyncio.sleep(0.5)

        return StreamingResponse(
            stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
        )

    return app


class _Redirect(Exception):
    """Internal signal that an unauthenticated page request must go to login."""

    def __init__(self, location: str) -> None:
        super().__init__(location)
        self.location = location
