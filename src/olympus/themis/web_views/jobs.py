"""Job list, detail, report, live events and cancellation."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from typing import Annotated

from fastapi import APIRouter, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse, StreamingResponse
from starlette.responses import Response

from olympus.core.i18n import current_language, msg, say, tr
from olympus.core.models import Asset, Finding
from olympus.core.output import when
from olympus.themis.api import job_finding_explanation, verified_job_evidence
from olympus.themis.jobs import TERMINAL_STATES, JobState, ThemisJob
from olympus.themis.web_context import WebContext, WebSession, safe
from olympus.themis.web_views.presentation import (
    present_finding_row,
    present_job,
    report_download,
    report_format,
)
from olympus.vulcan.view import FindingView, rank_by_risk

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
        reason = safe(str(result["partial_reason"]))
    elif job.error:
        reason = safe(job.error)
    # Without a partial result the tool was missing or switched off: the target was not scanned.
    scanned = job.state is not JobState.PARTIAL or bool(result and partial)
    if not scanned:
        partial = False
        headline = msg("Nothing was scanned")
        explanation = msg(
            "The tool could not start on this server, so this job says nothing about the target. "
            "Solve the cause shown below, then start the assessment again."
        )
    # The worker records the class of the error first; this one has a remedy worth naming.
    if (job.error or "").startswith("EngineResourceError:"):
        explanation = msg(
            "This server did not have enough memory or disk space for the tool, so the target was "
            "not scanned. Free some, or ask the administrator to raise the limit named below, then "
            "start the assessment again."
        )
    finding_count = result.get("finding_count") if result else None
    return {
        "headline": headline,
        "explanation": explanation,
        "tone": tone,
        "partial": partial,
        "reason": reason,
        "finding_count": finding_count if scanned and isinstance(finding_count, int) else None,
    }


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


def register(router: APIRouter, web: WebContext) -> None:
    """Add the routes of this area over the shared web context."""
    reads_jobs = web.requires("jobs:read")
    cancels_jobs = web.requires("jobs:cancel")
    reads_findings = web.requires("findings:read")
    settings = web.settings
    store = web.store

    @router.get("/jobs", response_class=HTMLResponse, include_in_schema=False)
    def jobs_page(request: Request, session: WebSession = reads_jobs) -> Response:
        jobs = [present_job(job) for job in store.list(limit=200)]
        return web.page(
            request,
            "jobs.html",
            {"jobs": jobs, "csrf_token": web.csrf_token(session.nonce)},
        )

    @router.get("/jobs/{job_id}", response_class=HTMLResponse, include_in_schema=False)
    def job_detail(request: Request, job_id: str, session: WebSession = reads_jobs) -> Response:
        try:
            job = store.get(job_id)
        except KeyError:
            return web.page(request, "not_found.html", {"job_id": safe(job_id)}, code=404)
        evidence_view: dict[str, object] | None = None
        if settings.evidence_directory is not None:
            try:
                verification = verified_job_evidence(settings, job)
            except HTTPException as exc:
                evidence_view = {
                    "valid": False,
                    "pending": job.state not in TERMINAL_STATES,
                    "message": safe(exc.detail),
                }
            else:
                evidence_view = {
                    "valid": True,
                    "pending": False,
                    "sha256": verification.evidence_sha256,
                    "run_id": safe(verification.evidence.run_id),
                    "created_at": when(verification.evidence.created_at),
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
                        "findings": [present_finding_row(FindingView(item)) for item in shown],
                    }
        return web.page(
            request,
            "job_detail.html",
            {
                "job": present_job(job),
                "results": results,
                "outcome": _assessment_outcome(job),
                "evidence": evidence_view,
                "can_repeat": job.authorized and "jobs:write" in session.scopes,
                "can_cancel": "jobs:cancel" in session.scopes,
                "csrf_token": web.csrf_token(session.nonce),
            },
        )

    @router.get(
        "/jobs/{job_id}/findings/{finding_id}",
        response_class=HTMLResponse,
        include_in_schema=False,
    )
    def job_finding(
        request: Request, job_id: str, finding_id: str, session: WebSession = reads_findings
    ) -> Response:
        try:
            job = store.get(job_id)
        except KeyError:
            return web.page(request, "not_found.html", {"job_id": safe(job_id)}, code=404)
        explanation = job_finding_explanation(settings, job, finding_id)
        return web.page(
            request,
            "job_finding.html",
            {
                "job": present_job(job),
                "explanation": explanation.to_dict(),
                "csrf_token": web.csrf_token(session.nonce),
            },
        )

    @router.get("/jobs/{job_id}/report", include_in_schema=False)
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
        chosen = report_format(format)
        try:
            job = store.get(job_id)
        except KeyError:
            return web.page(request, "not_found.html", {"job_id": safe(job_id)}, code=404)
        try:
            recorded = _job_results(job)
        except ValueError as exc:
            raise HTTPException(
                status_code=503, detail=msg("the recorded result of this job is not readable")
            ) from exc
        if recorded is None:
            raise HTTPException(status_code=409, detail=msg("this job has no result to report"))
        label = f"{job.job_id} · {safe(job.target)}"
        if job.state is JobState.PARTIAL:
            label += " · " + say("partial coverage")
        return report_download(label, recorded[0], recorded[1], chosen)

    @router.post("/jobs/{job_id}/cancel", include_in_schema=False)
    def cancel_job(
        request: Request,
        job_id: str,
        csrf_token: Annotated[str, Form()],
        session: WebSession = cancels_jobs,
    ) -> Response:
        web.check_csrf(session, csrf_token)
        try:
            store.cancel(job_id)
        except KeyError:
            return web.page(request, "not_found.html", {"job_id": safe(job_id)}, code=404)
        return RedirectResponse(f"/jobs/{job_id}", status_code=status.HTTP_303_SEE_OTHER)

    @router.get("/jobs/{job_id}/events", include_in_schema=False)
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
                view = present_job(job)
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
