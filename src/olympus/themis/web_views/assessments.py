"""The guided assessment and the smart scan, up to the queued job."""

from __future__ import annotations

import sqlite3
from typing import Annotated

from fastapi import APIRouter, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import ValidationError
from starlette.responses import Response

from olympus.core.errors import format_validation_error
from olympus.core.i18n import Message, msg, tr
from olympus.core.observability import Correlation
from olympus.core.risk import RiskClass
from olympus.engagements.manifest import SignedEngagementManifest
from olympus.engagements.resolve import (
    EngagementStoreError,
    engagement_covers,
    load_engagements,
    require_engagement,
)
from olympus.engines.loader import load_all
from olympus.integrations.activity import (
    ACTIVITY_CATALOGUE,
    RISK_EXPLANATION,
    ActivityType,
    activity_info,
    profile,
    recommended_scanner,
    scanners_for_activity,
)
from olympus.integrations.capabilities import inventory
from olympus.integrations.smartscan import (
    OBJECTIVE_SUMMARY,
    ScanObjective,
    SmartScanPlan,
    objectives,
    propose_pipeline,
)
from olympus.themis.api import JobSubmission, _registered_scope, authorize_submission_manifest
from olympus.themis.jobs import IdempotencyConflict, QueueFullError
from olympus.themis.resources import resolve_engine_runtime_budget
from olympus.themis.web_context import WebContext, WebSession, safe
from olympus.themis.web_views.presentation import RISK_LABELS, engine_preflight_summary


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
                    "risk_label": RISK_LABELS[item.risk],
                    "summary": item.summary,
                    "ready": item.name in ready,
                }
            )
    return choices


def _engine_profiles() -> list[dict[str, str]]:
    """List every profile a manifest offers, with the tool it belongs to."""
    return [
        {
            "value": f"{name}:{profile.name}",
            "scanner": name,
            "name": profile.name,
            "summary": profile.summary,
        }
        for name, manifest in load_all().items()
        if manifest.adapter is not None
        for profile in manifest.adapter.profiles
    ]


def _seconds(raw: str | None) -> int | str | None:
    """Read an optional number; other text reaches the contract, which names the field."""
    text = (raw or "").strip()
    return int(text) if text.isascii() and text.isdigit() and len(text) < 10 else text or None


def _ready_scanner_names() -> set[str]:
    """Return the set of scanners that are runnable (adapted and available) here."""
    return {item.name for item in inventory() if item.ready}


#: The form label behind each validated field of a job request.
_SUBMISSION_LABELS: dict[str, Message] = {
    "scanner": msg("Tool"),
    "target": msg("Target"),
    "target_kind": msg("Target kind"),
    "scope_id": msg("Registered scope"),
    "engagement_id": msg("Engagement"),
    "idempotency_key": msg("Idempotency key (optional)"),
    "max_attempts": msg("Max attempts"),
    "engine_profile": msg("Engine profile"),
    "timeout_seconds": msg("Longest run, in seconds"),
}


def _submission_problems(exc: ValidationError) -> Message:
    """Name the fields to correct, from the validation report the CLI and API use."""
    report = format_validation_error(exc, schema="olympus.themis-job-submission")
    names = dict.fromkeys(str(error["loc"][0]) for error in report.errors if error["loc"])
    fields = ", ".join(tr(_SUBMISSION_LABELS[name]) for name in names if name in _SUBMISSION_LABELS)
    if not fields:
        return msg("The request is not valid; check scanner, target and scope.")
    return msg("The request is not valid. Check these fields: %(fields)s.", fields=fields)


def _present_smart_scan_plan(
    plan: SmartScanPlan, *, scope_id: str, engagement_name: str | None
) -> dict[str, object]:
    """Project a plan into a redacted, handoff-ready view for the template.

    Each stage carries the fields the existing ``/assessments/preview`` form
    needs, so launching a step still goes through the real scope,
    authorization and preview gate — the Smart Scan page only proposes.
    Target- and scanner-derived text is escaped with :func:`safe` so a
    hostile hostname or rationale cannot inject markup (ROADMAP ``SEC-H``).
    """
    return {
        "objective": plan.objective.value,
        "objective_summary": OBJECTIVE_SUMMARY[plan.objective],
        "target": plan.target,
        "target_display": safe(plan.target),
        "target_kind": plan.target_kind,
        "scope_id": scope_id,
        "engagement_id": plan.engagement_id or "",
        "engagement_name": engagement_name,
        "in_scope": plan.in_scope,
        "max_risk": plan.max_risk.value,
        "max_risk_label": RISK_LABELS[plan.max_risk],
        "requires_authorization": plan.requires_authorization,
        "digest": plan.digest,
        "stages": [
            {
                "order": stage.order,
                "activity": stage.activity.value,
                "activity_title": activity_info(stage.activity).title,
                "scanner": stage.scanner,
                "risk": stage.risk.value,
                "risk_label": RISK_LABELS[stage.risk],
                "risk_explanation": RISK_EXPLANATION[stage.risk],
                "needs_authorization": stage.needs_authorization,
                "rationale": safe(stage.rationale),
            }
            for stage in plan.stages
        ],
        "excluded": [
            {"activity": dropped.activity.value, "reason": safe(dropped.reason)}
            for dropped in plan.excluded
        ],
    }


def register(router: APIRouter, web: WebContext) -> None:
    """Add the routes of this area over the shared web context."""
    writes_jobs = web.requires("jobs:write")
    settings = web.settings
    telemetry = web.telemetry
    store = web.store
    scope_root = web.scope_root
    engagements_database = web.settings.engagements_database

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
                {"engagement_id": item.engagement_id, "name": safe(item.name)}
                for item in engagements
            ],
            False,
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
            "profiles": _engine_profiles(),
            "ready_count": len(ready),
            "manifest_required": settings.trusted_manifest_public_key_pem is not None,
            "csrf_token": web.csrf_token(session.nonce),
        }

    @router.get("/assessments/new", response_class=HTMLResponse, include_in_schema=False)
    def new_assessment(request: Request, session: WebSession = writes_jobs) -> Response:
        return web.page(request, "new_assessment.html", _assessment_context(session))

    @router.post("/assessments/preview", response_class=HTMLResponse, include_in_schema=False)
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
        engine_profile: Annotated[str | None, Form()] = None,
        timeout_seconds: Annotated[str | None, Form()] = None,
        session: WebSession = writes_jobs,
    ) -> Response:
        """Render the "Olympus is about to run" preview before any launch.

        Nothing is queued here: the step re-validates the scope and engagement,
        resolves the scanner (honouring automatic mode), and shows the risk
        class. Only the explicit launch form on this page submits to ``/jobs``.
        """
        web.check_csrf(session, csrf_token)
        web.rate_limit(session)
        form = {
            "scanner": scanner,
            "target": target,
            "target_kind": target_kind,
            "scope_id": scope_id,
            "max_attempts": str(max_attempts),
            "idempotency_key": idempotency_key or "",
            "activity": activity,
            "engagement_id": engagement_id or "",
            "engine_profile": engine_profile or "",
            "timeout_seconds": timeout_seconds or "",
            "signed_manifest": signed_manifest or "",
        }

        def _back(message: str, code: int = 400) -> Response:
            return web.page(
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

        # The form names a profile together with its tool, because automatic mode has not
        # chosen the tool yet; the job itself carries the plain name.
        owner, _, chosen_profile = (engine_profile or "").partition(":")
        if owner and owner != resolved:
            return _back(
                msg(
                    "The engine profile belongs to %(owner)s, but this run uses %(resolved)s. "
                    "Choose that tool or the full run.",
                    owner=owner,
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
                engine_profile=chosen_profile or None,
                timeout_seconds=_seconds(timeout_seconds),  # type: ignore[arg-type]
            )
        except ValidationError as exc:
            return _back(_submission_problems(exc), code=422)
        try:
            budget = resolve_engine_runtime_budget(
                resolved,
                timeout_seconds=submission.timeout_seconds,
                deadline_seconds=None,
                enforce_memory=False,  # the worker checks its own host before it scans
                engine_profile=submission.engine_profile,
            )
        except ValueError as exc:
            return _back(msg("Rejected: %(reason)s", reason=exc.args[0]), code=422)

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
            engagement_name = safe(engagement.name)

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
            from olympus.themis.preview import planned_command, refused_scope

            scope = load_scope(scope_path)
            refusal = refused_scope(submission.target, submission.target_kind, scope)
            if refusal is not None:
                return _back(refusal, code=422)
            tokens = planned_command(
                resolved,
                submission.target,
                submission.target_kind,
                scope,
                engine_profile=submission.engine_profile,
            )
            planned_command_tokens = list(tokens) if tokens is not None else None
        except (OSError, ValueError):
            planned_command_tokens = None

        needs_confirmation = scanner_profile.risk is not RiskClass.PASSIVE
        return web.page(
            request,
            "assessment_preview.html",
            {
                "scanner": resolved,
                "automatic": not scanner.strip(),
                "summary": scanner_profile.summary,
                "activity_title": activity_info(chosen_activity).title,
                "risk": scanner_profile.risk.value,
                "risk_label": RISK_LABELS[scanner_profile.risk],
                "risk_explanation": RISK_EXPLANATION[scanner_profile.risk],
                "planned_command": planned_command_tokens,
                "engine_preflight": engine_preflight_summary(resolved),
                "needs_confirmation": needs_confirmation,
                # The raw target is what the launch form must resubmit (and what
                # /jobs re-validates); the safe copy is only ever displayed.
                "target": submission.target,
                "target_display": safe(submission.target),
                "target_kind": submission.target_kind,
                "scope_id": submission.scope_id,
                "engagement_id": submission.engagement_id or "",
                "engagement_name": engagement_name,
                "idempotency_key": submission.idempotency_key or "",
                "max_attempts": submission.max_attempts,
                "engine_profile": submission.engine_profile or "",
                "timeout_seconds": submission.timeout_seconds or "",
                "longest_run": f"{budget.timeout_seconds:.0f}",
                "signed_manifest": signed_manifest or "",
                "manifest_sha256": manifest_sha256,
                "csrf_token": web.csrf_token(session.nonce),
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
                {"value": level.value, "label": RISK_LABELS[level]}
                for level in (RiskClass.PASSIVE, RiskClass.ACTIVE, RiskClass.INTRUSIVE)
            ],
            "manifest_required": settings.trusted_manifest_public_key_pem is not None,
            "plan": None,
            "csrf_token": web.csrf_token(session.nonce),
        }

    @router.get("/assessments/smart", response_class=HTMLResponse, include_in_schema=False)
    def smart_scan(request: Request, session: WebSession = writes_jobs) -> Response:
        return web.page(request, "smart_scan.html", _smart_scan_context(session))

    @router.post("/assessments/smart/plan", response_class=HTMLResponse, include_in_schema=False)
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
        web.check_csrf(session, csrf_token)
        web.rate_limit(session)
        form = {
            "objective": objective,
            "target": target,
            "target_kind": target_kind,
            "scope_id": scope_id,
            "max_risk": max_risk,
            "engagement_id": engagement_id or "",
        }

        def _back(message: str, code: int = 400) -> Response:
            return web.page(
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
            engagement_name = safe(resolved_engagement.name)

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
        return web.page(request, "smart_scan.html", context)

    @router.post("/jobs", include_in_schema=False)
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
        engine_profile: Annotated[str | None, Form()] = None,
        timeout_seconds: Annotated[str | None, Form()] = None,
        session: WebSession = writes_jobs,
    ) -> Response:
        web.check_csrf(session, csrf_token)
        web.rate_limit(session)
        form = {
            "scanner": scanner,
            "target": target,
            "target_kind": target_kind,
            "scope_id": scope_id,
            "max_attempts": str(max_attempts),
            "idempotency_key": idempotency_key or "",
            "engagement_id": engagement_id or "",
            "signed_manifest": signed_manifest or "",
            "engine_profile": f"{scanner}:{engine_profile}" if engine_profile else "",
            "timeout_seconds": timeout_seconds or "",
        }

        def _error(message: str, code: int = 400) -> Response:
            return web.page(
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
                engine_profile=(engine_profile or None),
                timeout_seconds=_seconds(timeout_seconds),  # type: ignore[arg-type]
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
                engine_profile=submission.engine_profile,
                timeout_seconds=submission.timeout_seconds,
            )
        except QueueFullError:
            response = _error(
                msg(
                    "The queue is full (jobs waiting: %(limit)s). Nothing was queued. "
                    "Try again when some have finished, or cancel the ones you no longer need.",
                    limit=store.max_queued_jobs,
                ),
                code=503,
            )
            response.headers["Retry-After"] = "60"
            return response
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
