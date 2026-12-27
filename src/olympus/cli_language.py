"""The command line in the language of ``OLYMPUS_LANGUAGE`` (``I18N-2``).

English is the default and needs none of this. In Italian the help texts of the commands are
replaced as each command is loaded, and the few sentences that Typer writes itself (titles of
the panels, usage errors) are replaced for the duration of the command. Command names, option
names, JSON and exit codes never change.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from olympus.core.i18n import (
    DEFAULT_LANGUAGE,
    LANGUAGES,
    current_language,
    msg,
    say,
    tr,
    use_language,
)

LANGUAGE_VARIABLE = "OLYMPUS_LANGUAGE"

#: Module-level sentences of ``typer.rich_utils``.
TYPER_SENTENCES = {
    "DEPRECATED_STRING": msg("(deprecated) "),
    "DEFAULT_STRING": msg("[default: {}]"),
    "ENVVAR_STRING": msg("[env var: {}]"),
    "REQUIRED_LONG_STRING": msg("[required]"),
    "ARGUMENTS_PANEL_TITLE": msg("Arguments"),
    "OPTIONS_PANEL_TITLE": msg("Options"),
    "COMMANDS_PANEL_TITLE": msg("Commands"),
    "ERRORS_PANEL_TITLE": msg("Error"),
    "ABORTED_TEXT": msg("Aborted."),
    "RICH_HELP": msg("Try [blue]'{command_path} {help_option}'[/] for help."),
}
_USAGE = msg("Usage: ")
_HELP_OPTION = msg("Show this message and exit.")

#: Usage errors, written by Typer with the values already inside.
USAGE_ERRORS = (
    msg("Invalid value for %(parameter)s: %(detail)s", parameter="", detail=""),
    msg("Invalid value: %(detail)s", detail=""),
    msg("Missing argument %(parameter)s.", parameter=""),
    msg("Missing option %(parameter)s.", parameter=""),
    msg("Missing command."),
    msg("No such command %(name)s.", name=""),
    msg("No such option: %(name)s (Possible options: %(options)s)", name="", options=""),
    msg("No such option: %(name)s", name=""),
    msg("Got unexpected extra argument(s) (%(arguments)s)", arguments=""),
    msg("Option %(name)s requires an argument.", name=""),
    msg("Option %(name)s does not take a value.", name=""),
    msg("%(value)s is not in the range %(range)s.", value="", range=""),
    msg("%(value)s is not one of %(choices)s.", value="", choices=""),
    msg("%(value)s is not a valid %(type)s.", value="", type=""),
    msg("Could not open file %(name)s: %(detail)s", name="", detail=""),
)


def _pattern(template: str) -> re.Pattern[str]:
    escaped = re.sub(r"%\\\((\w+)\\\)s", r"(?P<\1>.+?)", re.escape(template))
    return re.compile(escaped, re.DOTALL)


_USAGE_PATTERNS = tuple((message.template, _pattern(message.template)) for message in USAGE_ERRORS)


def usage_error(text: str) -> str:
    """Return a usage error of Typer in the current language, if its form is known."""
    for template, pattern in _USAGE_PATTERNS:
        if found := pattern.fullmatch(text):
            values = found.groupdict()
            if "detail" in values:
                values["detail"] = usage_error(values["detail"])
            return say(template, **values) if values else say(template)
    return text


def translate_command(command: Any) -> Any:
    """Put the help of ``command``, and of the commands below it, in the current language."""
    if current_language() == DEFAULT_LANGUAGE:
        return command
    for name in ("help", "short_help", "epilog"):
        if text := getattr(command, name, None):
            setattr(command, name, tr(text))
    for parameter in command.params:
        if text := getattr(parameter, "help", None):
            parameter.help = tr(text)
    usage, help_option = command.get_usage, command.get_help_option

    def translated_usage(ctx: Any) -> str:
        return str(usage(ctx)).replace(_USAGE, tr(_USAGE), 1)

    def translated_help_option(ctx: Any) -> Any:
        option = help_option(ctx)
        if option is not None and option.help == _HELP_OPTION:
            option.help = tr(_HELP_OPTION)
        return option

    command.get_usage, command.get_help_option = translated_usage, translated_help_option
    # The tools of the root command are translated when they are loaded.
    below = getattr(command, "commands", None) or {}
    for child in getattr(below, "known", below).values():
        translate_command(child)
    return command


@contextmanager
def command_language(root: Any) -> Iterator[None]:
    """Run ``root`` in the language of the environment; an unknown one means English."""
    language = os.environ.get(LANGUAGE_VARIABLE, DEFAULT_LANGUAGE)
    if language == DEFAULT_LANGUAGE or language not in LANGUAGES:
        yield
        return
    from typer import rich_utils

    english = {name: getattr(rich_utils, name) for name in TYPER_SENTENCES}
    show_error = rich_utils.rich_format_error

    def translated_error(error: Any) -> None:
        text = usage_error(error.format_message())
        error.format_message = lambda: text
        show_error(error)

    with use_language(language):
        translate_command(root)
        try:
            for name, sentence in TYPER_SENTENCES.items():
                setattr(rich_utils, name, tr(sentence))
            setattr(rich_utils, "rich_format_error", translated_error)  # noqa: B010 - see above
            yield
        finally:
            for name, sentence in english.items():
                setattr(rich_utils, name, sentence)
            rich_utils.rich_format_error = show_error


__all__ = [
    "LANGUAGE_VARIABLE",
    "TYPER_SENTENCES",
    "USAGE_ERRORS",
    "command_language",
    "translate_command",
    "usage_error",
]
