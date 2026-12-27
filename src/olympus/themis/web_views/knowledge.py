"""Correlations and finding explanations from pasted findings."""

from __future__ import annotations

import json
from typing import Annotated

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse
from pydantic import ValidationError
from starlette.responses import Response

from olympus.core.i18n import msg
from olympus.core.models import Finding
from olympus.themis.web_context import WebContext, WebSession
from olympus.vulcan.correlate import correlations_document
from olympus.vulcan.explain import explain_finding

#: Upper bound on the pasted JSON for the correlations/explain knowledge views.
MAX_KNOWLEDGE_INPUT_BYTES = 2_000_000


#: Upper bound on findings correlated in one request (mirrors the API limit).
MAX_CORRELATION_FINDINGS = 2_000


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
        raise ValueError(msg("more than %(max_items)s findings were provided", max_items=max_items))
    try:
        return [Finding.model_validate(item) for item in items]
    except ValidationError as exc:
        raise ValueError(msg("a finding does not match the olympus.finding contract")) from exc


def register(router: APIRouter, web: WebContext) -> None:
    """Add the routes of this area over the shared web context."""
    reads_findings = web.requires("findings:read")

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
            "csrf_token": web.csrf_token(session.nonce),
        }

    @router.get("/correlations", response_class=HTMLResponse, include_in_schema=False)
    def correlations_page(request: Request, session: WebSession = reads_findings) -> Response:
        return web.page(request, "correlations.html", _correlations_context(session))

    @router.post("/correlations", response_class=HTMLResponse, include_in_schema=False)
    def correlations_run(
        request: Request,
        findings: Annotated[str, Form()],
        csrf_token: Annotated[str, Form()],
        session: WebSession = reads_findings,
    ) -> Response:
        web.check_csrf(session, csrf_token)
        web.rate_limit(session)
        try:
            parsed = _parse_findings_json(findings, max_items=MAX_CORRELATION_FINDINGS)
        except ValueError:
            return web.page(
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
        return web.page(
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
            "csrf_token": web.csrf_token(session.nonce),
        }

    @router.get("/explain", response_class=HTMLResponse, include_in_schema=False)
    def explain_page(request: Request, session: WebSession = reads_findings) -> Response:
        return web.page(request, "explain.html", _explain_context(session))

    @router.post("/explain", response_class=HTMLResponse, include_in_schema=False)
    def explain_run(
        request: Request,
        finding: Annotated[str, Form()],
        csrf_token: Annotated[str, Form()],
        session: WebSession = reads_findings,
    ) -> Response:
        web.check_csrf(session, csrf_token)
        web.rate_limit(session)
        try:
            parsed = _parse_findings_json(finding, max_items=1)
        except ValueError:
            return web.page(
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
        return web.page(
            request,
            "explain.html",
            _explain_context(session, finding_text=finding, explanation=explanation),
        )
