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
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from datetime import UTC, datetime
from pathlib import Path

from fastapi import FastAPI, Request, status
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.base import RequestResponseEndpoint
from starlette.responses import JSONResponse, Response

from olympus import __version__
from olympus.core.execution import StructuredAuditRecord, append_structured_audit
from olympus.core.i18n import msg
from olympus.core.observability import Observability, observability_from_config
from olympus.themis.api import MAX_REQUEST_BYTES, ApiSettings, _renew_request_lease, _trace_id
from olympus.themis.concurrency import RequestConcurrencyGate
from olympus.themis.web_context import SESSION_COOKIE, TEMPLATES_DIR, Redirect, WebContext, safe
from olympus.themis.web_language import LanguageMiddleware
from olympus.themis.web_views import (
    ai_console,
    assessments,
    detection,
    findings,
    jobs,
    knowledge,
    overview,
    planning,
    schedules,
    session,
    surface,
)

__all__ = ["SESSION_COOKIE", "TEMPLATES_DIR", "create_web_app"]

STATIC_DIR = Path(__file__).resolve().parent / "web_static"

#: The page areas, in the order in which their routes are matched.
_AREAS = (
    session,
    overview,
    detection,
    surface,
    planning,
    knowledge,
    ai_console,
    assessments,
    jobs,
    schedules,
    findings,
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


def create_web_app(settings: ApiSettings, observability: Observability | None = None) -> FastAPI:
    """Build the fail-closed native web control plane over the canonical store."""
    settings.validate()
    if not TEMPLATES_DIR.is_dir() or not STATIC_DIR.is_dir():  # pragma: no cover - packaging
        raise RuntimeError("Themis web assets are missing from the installation")

    owns_telemetry = observability is None
    telemetry = observability or observability_from_config()
    web = WebContext(settings, telemetry)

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
    _install_boundaries(app, web)
    _install_error_pages(app, web)
    for area in _AREAS:
        area.register(app.router, web)
    return app


def _install_boundaries(app: FastAPI, web: WebContext) -> None:
    """Install accountability, body and concurrency limits, and the reader's language."""
    settings = web.settings
    telemetry = web.telemetry
    concurrency = RequestConcurrencyGate(settings.database, settings.max_concurrent_requests)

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
                return web.harden(
                    request,
                    JSONResponse(status_code=413, content={"detail": "request body too large"}),
                )
        bounded = bytearray()
        async for chunk in request.stream():
            if len(bounded) + len(chunk) > MAX_REQUEST_BYTES:
                return web.harden(
                    request,
                    JSONResponse(status_code=413, content={"detail": "request body too large"}),
                )
            bounded.extend(chunk)
        request._body = bytes(bounded)

        return web.harden(request, await call_next(request))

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
            return web.harden(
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


def _install_error_pages(app: FastAPI, web: WebContext) -> None:
    """Install the uniform error model (WEB-6)."""

    @app.exception_handler(Redirect)
    async def _redirect_handler(request: Request, exc: Redirect) -> Response:
        del request
        return RedirectResponse(exc.location, status_code=status.HTTP_303_SEE_OTHER)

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
        page = web.page(
            request,
            "error.html",
            {"status_code": exc.status_code, "title": title, "message": safe(detail)},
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
            return web.harden(
                request, JSONResponse({"detail": "internal server error"}, status_code=500)
            )
        # This handler runs outside the middleware stack, so it hardens its own response.
        return web.harden(
            request,
            web.page(
                request,
                "error.html",
                {"status_code": 500, "title": msg("Something went wrong"), "message": message},
                code=500,
            ),
        )
