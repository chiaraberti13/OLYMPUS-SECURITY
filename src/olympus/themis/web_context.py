"""Shared state and request helpers of the web control plane.

Every page area receives one :class:`WebContext`, so sessions, CSRF, limits, headers
and page rendering are decided here once and never in a single page.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import secrets
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import cast

from fastapi import Depends, HTTPException, Request, status
from fastapi.templating import Jinja2Templates
from starlette.responses import Response

from olympus import __version__
from olympus.core.execution import safe_terminal_text
from olympus.core.i18n import Message, current_language, msg, tr
from olympus.core.observability import Observability
from olympus.themis.api import ApiSettings, _RegisterSource
from olympus.themis.identity import RateLimiter
from olympus.themis.persistence import resolve_job_store
from olympus.themis.web_boundary import (
    READ_BUDGET_FACTOR,
    LoginThrottle,
    apply_security_headers,
    is_https,
    parse_trusted_proxies,
)
from olympus.themis.web_language import install_language_support, local_path
from olympus.themis.web_nav import active_href, visible_groups

#: Where bundled templates live, next to this module.
TEMPLATES_DIR = Path(__file__).resolve().parent / "web_templates"

SESSION_COOKIE = "olympus_session"
#: A browser session is deliberately short-lived; it is re-minted on login.
SESSION_TTL_SECONDS = 8 * 60 * 60


@dataclass(frozen=True)
class WebSession:
    """The authenticated identity behind one browser session."""

    identity_id: str
    nonce: str
    scopes: tuple[str, ...]


class Redirect(Exception):
    """Internal signal that an unauthenticated page request must go to login."""

    def __init__(self, location: str) -> None:
        super().__init__(location)
        self.location = location


def return_path(request: Request) -> str:
    """Return the page to reopen after a language change.

    The answer to a submitted form has no address of its own, so its section opens.
    """
    if request.method in {"GET", "HEAD"}:
        query = request.url.query
        return local_path(f"{request.url.path}?{query}" if query else request.url.path)
    return active_href(request.url.path) or "/"


def safe(text: str) -> str:
    """Render target-influenced text safely for a one-line web field.

    URL secrets and control characters are defanged centrally; Jinja2
    autoescaping then neutralises HTML before it reaches the page. A sentence of our
    own is shown in the reader's language; text from elsewhere is never translated.
    """
    return safe_terminal_text(tr(text) if isinstance(text, Message) else text)


class WebContext:
    """What every page area shares: settings, stores, sessions, limits and rendering."""

    def __init__(self, settings: ApiSettings, telemetry: Observability) -> None:
        self.settings = settings
        self.telemetry = telemetry
        self.store = resolve_job_store(settings.database)
        self.store.initialize()
        self.scope_root = settings.scope_directory.resolve()
        self.registers = _RegisterSource(settings)
        self.limiter = RateLimiter()
        self.login_throttle = LoginThrottle()
        self.trusted_proxies = parse_trusted_proxies(settings.trusted_proxies)
        # A per-process secret: restarting the server invalidates every session,
        # which is the safe default. It never leaves the process.
        self.session_secret = secrets.token_bytes(32)
        # Signed-out sessions, nonce -> expiry. The cookie is stateless, so clearing it
        # in the browser alone would leave a copied cookie valid until its expiry. The
        # register is per-process like ``session_secret``: a restart drops both together.
        self.revoked_sessions: dict[str, int] = {}
        self.templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
        install_language_support(self.templates.env)

    def sign(self, payload: str) -> str:
        mac = hmac.new(self.session_secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"{payload}.{mac}"

    def unsign(self, token: str) -> str | None:
        payload, separator, mac = token.rpartition(".")
        if not separator or not payload or not mac:
            return None
        expected = hmac.new(
            self.session_secret, payload.encode("utf-8"), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(expected, mac):
            return None
        return payload

    def csrf_token(self, nonce: str) -> str:
        return hmac.new(self.session_secret, f"csrf:{nonce}".encode(), hashlib.sha256).hexdigest()

    def mint_session_cookie(self, identity_id: str) -> tuple[str, str]:
        nonce = secrets.token_urlsafe(16)
        expiry = int(time.time()) + SESSION_TTL_SECONDS
        return self.sign(f"{identity_id}:{expiry}:{nonce}"), nonce

    def load_session(self, request: Request) -> WebSession | None:
        token = request.cookies.get(SESSION_COOKIE)
        if not token:
            return None
        payload = self.unsign(token)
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
        if expiry < int(now.timestamp()) or nonce in self.revoked_sessions:
            return None
        identity = self.registers.current().find(identity_id)
        if identity is None or not identity.usable_at(now):
            # Revocation and expiry take effect without waiting for the cookie.
            return None
        return WebSession(identity_id, nonce, identity.validated_scopes())

    def revoke_session(self, session: WebSession) -> None:
        """Refuse this session from now on, and forget entries that expired anyway."""
        now = int(time.time())
        for nonce in [key for key, expiry in self.revoked_sessions.items() if expiry < now]:
            self.revoked_sessions.pop(nonce, None)
        # A session cannot outlive one full TTL from now, whenever it was minted.
        self.revoked_sessions[session.nonce] = now + SESSION_TTL_SECONDS

    def require_session(self, request: Request) -> WebSession:
        session = self.load_session(request)
        if session is None:
            raise Redirect("/login")
        request.state.identity_id = session.identity_id
        if request.method in {"GET", "HEAD"}:
            self.spend(session, f"read:{session.identity_id}", READ_BUDGET_FACTOR)
        return session

    def dashboard_session(self, request: Request) -> WebSession:
        """Land an identity without ``jobs:read`` on the page its scopes do allow.

        The shared key defaults to ``capabilities:read`` only, so the first page after
        a successful sign-in must not be a 403 whose only link leads back to itself.
        """
        session = self.require_session(request)
        if "jobs:read" in session.scopes:
            return session
        if "capabilities:read" in session.scopes:
            raise Redirect("/tools")
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=msg("session identity is not granted the jobs:read scope"),
        )

    def requires(self, scope: str) -> WebSession:
        def dependency(request: Request) -> WebSession:
            session = self.require_session(request)
            if scope not in session.scopes:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=msg("session identity is not granted the %(scope)s scope", scope=scope),
                )
            return session

        # Lets the published surface description read the scope from the route itself.
        dependency.required_scope = scope  # type: ignore[attr-defined]
        # FastAPI resolves the dependency into a WebSession at request time.
        return cast(WebSession, Depends(dependency))

    def check_csrf(self, session: WebSession, supplied: str | None) -> None:
        if supplied is None or not hmac.compare_digest(supplied, self.csrf_token(session.nonce)):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN, detail=msg("invalid CSRF token")
            )

    def spend(self, session: WebSession, bucket: str, factor: int = 1) -> None:
        identity = self.registers.current().find(session.identity_id)
        limit = identity.rate_limit_per_minute if identity is not None else 60
        wait = self.limiter.check(bucket, limit * factor)
        if wait is not None:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=msg("rate limit exceeded for this identity"),
                headers={"Retry-After": str(max(1, math.ceil(wait)))},
            )

    def rate_limit(self, session: WebSession) -> None:
        self.spend(session, session.identity_id)

    def harden(self, request: Request, response: Response) -> Response:
        peer = request.client.host if request.client is not None else None
        apply_security_headers(
            response.headers,
            https=is_https(
                request.url.scheme,
                peer,
                request.headers.get("x-forwarded-proto"),
                self.trusted_proxies,
            ),
            hostname=request.url.hostname,
        )
        return response

    def page(
        self, request: Request, name: str, context: dict[str, object], code: int = 200
    ) -> Response:
        session = self.load_session(request)
        payload: dict[str, object] = {
            "version": __version__,
            "nav_groups": visible_groups(session.scopes) if session is not None else (),
            "active_nav": active_href(request.url.path),
            "language": current_language(),
            "return_to": return_path(request),
            **context,
        }
        page = self.templates.TemplateResponse(request, name, payload, status_code=code)
        page.headers["Content-Language"] = current_language()
        page.headers["Vary"] = "Accept-Language, Cookie"
        return page
