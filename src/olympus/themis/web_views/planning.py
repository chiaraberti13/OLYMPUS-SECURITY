"""Athena assessment plans."""

from __future__ import annotations

import json
import re
from typing import Annotated

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse
from starlette.responses import Response

from olympus.athena.application.profiles import ScanProfile, UnknownProfileError, get_profile
from olympus.athena.application.profiles import profiles as scan_profiles
from olympus.athena.domain.contracts import AssessmentPlan, Target
from olympus.core.i18n import msg
from olympus.themis.web_context import WebContext, WebSession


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


def register(router: APIRouter, web: WebContext) -> None:
    """Add the routes of this area over the shared web context."""
    reads_athena = web.requires("athena:read")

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
            "csrf_token": web.csrf_token(session.nonce),
        }

    @router.get("/athena", response_class=HTMLResponse, include_in_schema=False)
    def athena_page(request: Request, session: WebSession = reads_athena) -> Response:
        return web.page(request, "athena.html", _athena_context(session))

    @router.post("/athena/plan", response_class=HTMLResponse, include_in_schema=False)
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
        web.check_csrf(session, csrf_token)
        web.rate_limit(session)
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
            return web.page(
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
        return web.page(
            request,
            "athena.html",
            _athena_context(session, form=form, plan=_athena_plan_result(plan, selected)),
        )
