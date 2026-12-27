"""Recurring scans: list, creation from existing jobs, and what changed between runs."""

from __future__ import annotations

from datetime import UTC, datetime, time
from typing import Annotated

from fastapi import APIRouter, Form, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import ValidationError
from starlette.responses import Response

from olympus.core.i18n import Message, msg
from olympus.core.output import when
from olympus.themis.jobs import ThemisJob
from olympus.themis.schedules import (
    PAUSED_BY_CHANGE,
    PAUSED_BY_POLICY,
    ScanSchedule,
    ScheduleRun,
    ScheduleStore,
    compare_runs,
)
from olympus.themis.web_context import WebContext, WebSession, safe
from olympus.themis.web_views.presentation import present_finding_row, present_job
from olympus.vulcan.view import FindingView

#: The intervals offered on the page; the API and the CLI accept any number of hours.
_INTERVALS: tuple[tuple[int, str], ...] = (
    (24, msg("Every day")),
    (24 * 7, msg("Every week")),
    (24 * 14, msg("Every two weeks")),
    (24 * 30, msg("Every 30 days")),
)

_REASONS: dict[str, Message] = {str(item): item for item in (PAUSED_BY_POLICY, PAUSED_BY_CHANGE)}

#: Jobs offered for repetition.
_JOBS_OFFERED = 30


def _present(schedule: ScanSchedule, now: datetime) -> dict[str, object]:
    following = schedule.next_run(now)
    ended = now >= schedule.ends_at
    return {
        "schedule_id": schedule.schedule_id,
        "name": safe(schedule.name),
        "target": safe(schedule.target),
        "scope_name": safe(schedule.scope_name),
        "engines": ", ".join(
            step.scanner + (f" ({step.engine_profile})" if step.engine_profile else "")
            for step in schedule.steps
        ),
        "interval": dict(_INTERVALS).get(
            schedule.every_hours, msg("Every %(hours)s hours", hours=schedule.every_hours)
        ),
        "next_run": when(following) if following else None,
        "ends_at": when(schedule.ends_at),
        "enabled": schedule.enabled,
        "ended": ended,
        "state": "ended" if ended else "active" if schedule.enabled else "paused",
        "state_label": (
            msg("Ended") if ended else msg("Active") if schedule.enabled else msg("Paused")
        ),
        "paused_reason": _REASONS.get(schedule.paused_reason or ""),
    }


def _present_run(run: ScheduleRun) -> dict[str, object]:
    return {
        "planned_at": when(run.planned_at),
        "jobs": [present_job(job) for job in run.jobs],
    }


def _refusal(error: ValueError) -> str:
    """The reason in the reader's words; a contract error never shows its internals."""
    if isinstance(error, ValidationError):
        return msg(
            "Check the name, the first run and the end date: the end must come later, "
            "within one year."
        )
    return msg("Rejected: %(reason)s", reason=error.args[0])


def register(router: APIRouter, web: WebContext) -> None:
    """Add the routes of this area over the shared web context."""
    reads_jobs = web.requires("jobs:read")
    writes_jobs = web.requires("jobs:write")
    schedules = ScheduleStore(web.store)

    def listing(
        request: Request,
        session: WebSession,
        form: dict[str, object],
        error: str | None = None,
        code: int = 200,
    ) -> Response:
        now = datetime.now(UTC)
        offered: list[ThemisJob] = [
            job for job in web.store.list(limit=_JOBS_OFFERED) if job.authorized
        ]
        return web.page(
            request,
            "schedules.html",
            {
                "schedules": [_present(item, now) for item in schedules.all().schedules],
                "jobs": [present_job(job) for job in offered],
                "intervals": _INTERVALS,
                "form": form,
                "error": error,
                "today": now.date().isoformat(),
                "can_write": "jobs:write" in session.scopes,
                "csrf_token": web.csrf_token(session.nonce),
            },
            code=code,
        )

    @router.get("/schedules", response_class=HTMLResponse, include_in_schema=False)
    def schedules_page(request: Request, session: WebSession = reads_jobs) -> Response:
        return listing(request, session, {"job_ids": request.query_params.getlist("job")})

    @router.post("/schedules", include_in_schema=False)
    def create_schedule(
        request: Request,
        csrf_token: Annotated[str, Form()],
        name: Annotated[str, Form()] = "",
        every_hours: Annotated[int, Form()] = 168,
        ends_on: Annotated[str, Form()] = "",
        job_id: Annotated[list[str] | None, Form()] = None,
        authorized: Annotated[str | None, Form()] = None,
        session: WebSession = writes_jobs,
    ) -> Response:
        web.check_csrf(session, csrf_token)
        web.rate_limit(session)
        form: dict[str, object] = {
            "name": name,
            "every_hours": every_hours,
            "ends_on": ends_on,
            "job_ids": job_id or [],
        }
        if authorized != "on":
            return listing(
                request,
                session,
                form,
                msg("Confirm that the authorization covers every run until the end date."),
                code=400,
            )
        try:
            # The chosen day is included.
            end = datetime.combine(datetime.fromisoformat(ends_on).date(), time.max, UTC)
        except ValueError:
            return listing(request, session, form, msg("Choose an end date."), code=422)
        try:
            schedule = schedules.create(
                job_id or [], name=name, every_hours=every_hours, ends_at=end
            )
        except KeyError:
            return listing(
                request, session, form, msg("One of the chosen jobs no longer exists."), code=404
            )
        except ValueError as exc:
            return listing(request, session, form, _refusal(exc), code=422)
        return RedirectResponse(
            f"/schedules/{schedule.schedule_id}", status_code=status.HTTP_303_SEE_OTHER
        )

    @router.get("/schedules/{schedule_id}", response_class=HTMLResponse, include_in_schema=False)
    def schedule_page(
        request: Request, schedule_id: str, session: WebSession = reads_jobs
    ) -> Response:
        try:
            schedule = schedules.get(schedule_id)
        except KeyError:
            return missing(request, schedule_id)
        runs = schedules.runs(schedule)
        changes: dict[str, object] | None = None
        unreadable = False
        if "findings:read" in session.scopes:
            try:
                report = compare_runs(schedule, runs)
            except ValueError:
                unreadable = True
            else:
                if report is not None:
                    found = report.lifecycle
                    changes = {
                        "baseline": report.baseline_label,
                        "latest": report.latest_label,
                        "worse": report.has_regression,
                        "groups": [
                            (label, [present_finding_row(FindingView(item)) for item in items])
                            for label, items in (
                                (msg("Newly found"), found.new),
                                (
                                    msg("Reappeared"),
                                    tuple(item.current for item in found.reappeared),
                                ),
                                (
                                    msg("Persistent"),
                                    tuple(item.current for item in found.persistent),
                                ),
                                (msg("Resolved"), found.resolved),
                            )
                        ],
                    }
        return web.page(
            request,
            "schedule_detail.html",
            {
                "schedule": _present(schedule, datetime.now(UTC)),
                "runs": [_present_run(run) for run in reversed(runs)],
                "changes": changes,
                "unreadable": unreadable,
                "can_read_findings": "findings:read" in session.scopes,
                "can_write": "jobs:write" in session.scopes,
                "csrf_token": web.csrf_token(session.nonce),
            },
        )

    def missing(request: Request, schedule_id: str) -> Response:
        return web.page(request, "not_found.html", {"job_id": safe(schedule_id)}, code=404)

    def switch(
        request: Request, schedule_id: str, csrf_token: str, session: WebSession, enabled: bool
    ) -> Response:
        web.check_csrf(session, csrf_token)
        try:
            schedules.set_enabled(schedule_id, enabled)
        except KeyError:
            return missing(request, schedule_id)
        return RedirectResponse(f"/schedules/{schedule_id}", status_code=status.HTTP_303_SEE_OTHER)

    @router.post("/schedules/{schedule_id}/pause", include_in_schema=False)
    def pause_schedule(
        request: Request,
        schedule_id: str,
        csrf_token: Annotated[str, Form()],
        session: WebSession = writes_jobs,
    ) -> Response:
        return switch(request, schedule_id, csrf_token, session, enabled=False)

    @router.post("/schedules/{schedule_id}/resume", include_in_schema=False)
    def resume_schedule(
        request: Request,
        schedule_id: str,
        csrf_token: Annotated[str, Form()],
        session: WebSession = writes_jobs,
    ) -> Response:
        return switch(request, schedule_id, csrf_token, session, enabled=True)

    @router.post("/schedules/{schedule_id}/delete", include_in_schema=False)
    def delete_schedule(
        request: Request,
        schedule_id: str,
        csrf_token: Annotated[str, Form()],
        session: WebSession = writes_jobs,
    ) -> Response:
        web.check_csrf(session, csrf_token)
        try:
            schedules.delete(schedule_id)
        except KeyError:
            return missing(request, schedule_id)
        return RedirectResponse("/schedules", status_code=status.HTTP_303_SEE_OTHER)
