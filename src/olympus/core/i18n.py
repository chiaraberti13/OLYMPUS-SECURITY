"""Interface languages: English is the source text, Italian comes from a catalogue (I18N-1).

The English sentence itself is the key, as in gettext, so a missing translation shows
English and never an internal code. :func:`msg` marks a sentence as translatable and
returns a normal ``str`` holding the English text: JSON contracts, logs and audits keep
that text, and only an interface that calls :func:`tr` shows another language.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from functools import cache
from importlib import resources

DEFAULT_LANGUAGE = "en"
LANGUAGES = ("en", "it")

_language: ContextVar[str] = ContextVar("olympus_language", default=DEFAULT_LANGUAGE)


class Message(str):
    """An English sentence that remembers how to be said in another language."""

    __slots__ = ("params", "template")

    template: str
    params: dict[str, object]

    def __new__(cls, template: str, params: dict[str, object] | None = None) -> Message:
        values = params or {}
        self = super().__new__(cls, template % values if values else template)
        self.template = template
        self.params = values
        return self

    def __reduce__(self) -> tuple[type[Message], tuple[str, dict[str, object]]]:
        return Message, (self.template, self.params)


def msg(template: str, **params: object) -> Message:
    """Mark ``template`` as translatable; ``%(name)s`` fields come from ``params``.

    A literal percent sign is written ``%%`` only when there are parameters.
    """
    return Message(template, params)


@cache
def catalogue(language: str) -> dict[str, str]:
    """Return the translations into ``language``, keyed by the English text."""
    if language == DEFAULT_LANGUAGE or language not in LANGUAGES:
        return {}
    source = resources.files("olympus").joinpath("locales", f"{language}.json")
    loaded: dict[str, str] = json.loads(source.read_text(encoding="utf-8"))
    return loaded


def current_language() -> str:
    """Return the language of the current request or command."""
    return _language.get()


def set_language(language: str) -> None:
    """Select ``language`` for the current context; an unknown one means English."""
    _language.set(language if language in LANGUAGES else DEFAULT_LANGUAGE)


@contextmanager
def use_language(language: str) -> Iterator[None]:
    """Select ``language`` for one block and then restore the previous one."""
    token = _language.set(language if language in LANGUAGES else DEFAULT_LANGUAGE)
    try:
        yield
    finally:
        _language.reset(token)


def tr(text: str, language: str | None = None) -> str:
    """Return ``text`` in ``language`` (default: the current one), or in English."""
    entries = catalogue(language or current_language())
    if not isinstance(text, Message):
        return entries.get(text, text)
    translated = entries.get(text.template)
    if translated is None:
        return str(text)
    if not text.params:
        return translated
    return translated % {name: _value(value, language) for name, value in text.params.items()}


def _value(value: object, language: str | None) -> object:
    """Translate a sentence used inside another one, also when an exception carries it."""
    if isinstance(value, BaseException) and value.args and str(value) == value.args[0]:
        value = value.args[0]
    return tr(value, language) if isinstance(value, Message) else value


def say(template: str, **params: object) -> str:
    """Return ``template`` in the current language at once, for text built on the spot."""
    return tr(msg(template, **params))


def negotiate_language(accept_language: str) -> str:
    """Return the supported language a browser prefers, from ``Accept-Language``."""
    best, best_quality = DEFAULT_LANGUAGE, 0.0
    for item in accept_language[:512].split(","):
        tag, _, options = item.partition(";")
        name, _, value = options.strip().partition("=")
        try:
            quality = float(value) if name.strip() == "q" else 1.0
        except ValueError:
            continue
        primary = tag.strip().partition("-")[0].lower()
        if primary in LANGUAGES and best_quality < quality <= 1.0:
            best, best_quality = primary, quality
    return best


__all__ = [
    "DEFAULT_LANGUAGE",
    "LANGUAGES",
    "Message",
    "catalogue",
    "current_language",
    "msg",
    "negotiate_language",
    "say",
    "set_language",
    "tr",
    "use_language",
]
