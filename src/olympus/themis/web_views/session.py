"""Sign-in, sign-out, language choice and the health probe."""

from __future__ import annotations

import math
from typing import Annotated

from fastapi import APIRouter, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from starlette.responses import Response

from olympus import __version__
from olympus.core.i18n import LANGUAGES, msg
from olympus.themis.identity import IdentityError
from olympus.themis.web_boundary import client_origin
from olympus.themis.web_context import SESSION_COOKIE, SESSION_TTL_SECONDS, WebContext
from olympus.themis.web_language import LANGUAGE_COOKIE, LANGUAGE_TTL_SECONDS, local_path


def register(router: APIRouter, web: WebContext) -> None:
    """Add the routes of this area over the shared web context."""
    registers = web.registers
    login_throttle = web.login_throttle
    trusted_proxies = web.trusted_proxies

    @router.get("/health", include_in_schema=False)
    def health() -> dict[str, str]:
        return {"service": "themis-web", "status": "ok", "version": __version__}

    @router.get("/login", response_class=HTMLResponse, include_in_schema=False)
    def login_form(request: Request) -> Response:
        if web.load_session(request) is not None:
            return RedirectResponse("/", status_code=status.HTTP_303_SEE_OTHER)
        return web.page(request, "login.html", {"error": None})

    @router.post("/language", include_in_schema=False)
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

    @router.post("/login", include_in_schema=False)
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
            refused = web.page(
                request, "login.html", {"error": msg("Too many attempts; wait a minute.")}, code=429
            )
            refused.headers["Retry-After"] = str(max(1, math.ceil(wait)))
            return refused
        try:
            identity = registers.current().authenticate(api_key)
        except IdentityError:
            login_throttle.record_failure(origin)
            return web.page(request, "login.html", {"error": msg("Invalid credential.")}, code=401)
        token, _ = web.mint_session_cookie(identity.identity_id)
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

    @router.post("/logout", include_in_schema=False)
    def logout(request: Request) -> Response:
        session = web.load_session(request)
        response = RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
        if session is not None:
            web.revoke_session(session)
            response.delete_cookie(SESSION_COOKIE, path="/")
        return response
