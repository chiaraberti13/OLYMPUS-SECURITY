"""Read-only AI-workflow console: inspect a recorded pipeline result (AI-6).

The page takes an ``olympus.ai-pipeline-result`` document — what
``olympus.ai.pipeline`` emits for one goal — and renders it read-only: the task
graph with each action's gate and recorded status, the run state and costs, and
the independent verifier's verdict. It mirrors the other analysis pages: it runs
nothing, performs no network access and stores nothing, and it is gated by the
same ``athena:read`` scope as the assessment-orchestration views (the AI layer is
an orchestration layer over the capabilities). Honouring ``WEB-8``, every step
shows its epistemic standing and no gap is hidden.
"""

from __future__ import annotations

import json
from typing import Annotated

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse
from starlette.responses import Response

from olympus.ai.console import ConsoleError, summarize_pipeline_result
from olympus.core.i18n import msg
from olympus.themis.web_context import WebContext, WebSession

#: Upper bound on the pasted workflow JSON.
MAX_WORKFLOW_INPUT_BYTES = 2_000_000


def _parse_workflow(text: str) -> dict[str, object]:
    """Parse a pasted ``olympus.ai-pipeline-result`` document, bounded and fail-closed."""
    if len(text.encode("utf-8")) > MAX_WORKFLOW_INPUT_BYTES:
        raise ValueError(msg("input exceeds the accepted size"))
    try:
        raw = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(msg("input is not valid JSON")) from exc
    if not isinstance(raw, dict):
        raise ValueError(msg("the workflow must be a JSON object"))
    return raw


def register(router: APIRouter, web: WebContext) -> None:
    """Add the AI-console routes over the shared web context."""
    reads_athena = web.requires("athena:read")

    def _context(
        session: WebSession,
        *,
        workflow_text: str = "",
        view: dict[str, object] | None = None,
        error: str | None = None,
    ) -> dict[str, object]:
        return {
            "workflow_text": workflow_text,
            "view": view,
            "error": error,
            "csrf_token": web.csrf_token(session.nonce),
        }

    @router.get("/ai", response_class=HTMLResponse, include_in_schema=False)
    def ai_console_page(request: Request, session: WebSession = reads_athena) -> Response:
        return web.page(request, "ai_console.html", _context(session))

    @router.post("/ai", response_class=HTMLResponse, include_in_schema=False)
    def ai_console_run(
        request: Request,
        workflow: Annotated[str, Form()],
        csrf_token: Annotated[str, Form()],
        session: WebSession = reads_athena,
    ) -> Response:
        web.check_csrf(session, csrf_token)
        web.rate_limit(session)
        try:
            document = _parse_workflow(workflow)
            view = summarize_pipeline_result(document)
        except (ValueError, ConsoleError):
            return web.page(
                request,
                "ai_console.html",
                _context(
                    session,
                    workflow_text=workflow,
                    error=msg(
                        "Paste one olympus.ai-pipeline-result JSON object. The input was "
                        "malformed, the wrong schema, or over the limit."
                    ),
                ),
                code=422,
            )
        # Pure read-back of a recorded workflow: nothing is planned, executed,
        # fetched or stored here.
        return web.page(
            request,
            "ai_console.html",
            _context(session, workflow_text=workflow, view=view.to_dict()),
        )
