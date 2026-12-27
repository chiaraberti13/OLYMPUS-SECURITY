"""Language of the Themis web UI: choice, templates and formatting (I18N-1)."""

from __future__ import annotations

from http.cookies import CookieError, SimpleCookie

from jinja2 import Environment
from starlette.datastructures import Headers
from starlette.types import ASGIApp, Receive, Scope, Send

from olympus.core.i18n import LANGUAGES, Message, negotiate_language, set_language, tr
from olympus.themis.web_text import human_label

#: Holds "en" or "it" and nothing else.
LANGUAGE_COOKIE = "olympus_lang"
LANGUAGE_TTL_SECONDS = 365 * 24 * 60 * 60


def request_language(headers: Headers) -> str:
    """Return the language chosen in this browser, or the one the browser prefers."""
    try:
        chosen = SimpleCookie(headers.get("cookie", "")).get(LANGUAGE_COOKIE)
    except CookieError:
        chosen = None
    if chosen is not None and chosen.value in LANGUAGES:
        return chosen.value
    return negotiate_language(headers.get("accept-language", ""))


class LanguageMiddleware:
    """Select the reader's language before any page is built.

    Plain ASGI on purpose: the selection must also reach the handler that renders
    unexpected errors, which runs outside the other layers.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            set_language(request_language(Headers(scope=scope)))
        await self.app(scope, receive, send)


def local_path(value: str) -> str:
    """Return ``value`` if it is a path of this site, otherwise the overview.

    A second slash or a backslash would let a browser read another site's name.
    """
    safe = (
        value.startswith("/")
        and value[1:2] not in {"/", "\\"}
        and len(value) <= 2048
        and value.isprintable()
    )
    return value if safe else "/"


def _finalize(value: object) -> object:
    return tr(value) if isinstance(value, Message) else value


def install_language_support(env: Environment) -> None:
    """Teach the templates to translate.

    ``_("...")`` and ``{% trans %}`` are for sentences written in a template: their
    translation may contain markup, so they must never receive a variable. A
    :class:`Message` handed to a template is translated and then escaped.
    """
    env.add_extension("jinja2.ext.i18n")
    env.install_gettext_callables(  # type: ignore[attr-defined]
        gettext=tr,
        ngettext=lambda one, many, count: tr(one if count == 1 else many),
        newstyle=True,
    )
    env.finalize = _finalize
    env.filters["label"] = lambda code: tr(human_label(code))
    env.filters["t"] = tr


__all__ = [
    "LANGUAGE_COOKIE",
    "LANGUAGE_TTL_SECONDS",
    "LanguageMiddleware",
    "install_language_support",
    "local_path",
    "request_language",
]
