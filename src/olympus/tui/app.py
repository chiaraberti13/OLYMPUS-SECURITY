"""Keyboard-first Norton-inspired terminal UI for every Olympus tool."""

from __future__ import annotations

import asyncio
import contextlib
import os
import shlex
import signal
import subprocess
import sys
from pathlib import Path
from typing import Any, ClassVar

from rich.text import Text
from textual import on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen, Screen
from textual.widgets import Button, Checkbox, Input, Label, OptionList, RichLog, Select, Static
from textual.widgets.option_list import Option

from olympus import __version__
from olympus.cli_forms import CommandForm, FieldKind, FormField, form_for, validate_values
from olympus.cli_language import LANGUAGE_VARIABLE
from olympus.core.execution import redact_arguments, safe_terminal_text
from olympus.core.exit_codes import ExitCode, normalize_exit_code
from olympus.core.i18n import current_language, msg, say, tr
from olympus.tui.catalog import TOOLS, CommandSpec, ToolSpec, commands_for

TOP_BAR = msg(" Menu     Configuration     Operations     Quit!")
STATUS_HINT = msg(" Enter: select/run   Tab: next panel   F1: help   F5: run   Esc: back   Q: quit")

#: The flag every Olympus command uses to gate a real authorized active operation.
#: Its presence in the built argv is the signal for a proportionate confirmation.
AUTHORIZATION_FLAG = "--i-am-authorized"

#: Explicit opt-in that may tolerate only optional engine dependencies. It is
#: safety-significant even though ``engines preflight`` itself is read-only: a
#: downstream operator/automation must treat its exit 5 as incomplete coverage.
ALLOW_MISSING_ENGINES_FLAG = "--allow-missing-engines"

#: Grace period before the kill switch escalates SIGTERM to SIGKILL.
KILL_GRACE_SECONDS = 3.0


def _signal_process_tree(process: asyncio.subprocess.Process, *, force: bool) -> None:
    """Signal the isolated command group, with a bounded Windows tree fallback."""
    if os.name == "posix":
        signum = signal.SIGKILL if force else signal.SIGTERM
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(process.pid, signum)
        return
    if os.name == "nt":
        if force:
            with contextlib.suppress(ProcessLookupError):
                process.kill()
        else:
            with contextlib.suppress(OSError, ProcessLookupError):
                process.send_signal(getattr(signal, "CTRL_BREAK_EVENT", signal.SIGTERM))
        return
    with contextlib.suppress(ProcessLookupError):
        process.kill() if force else process.terminate()


async def _force_kill_process_tree(process: asyncio.subprocess.Process) -> None:
    """Force-stop a process group, using Windows taskkill for its descendants."""
    if os.name == "nt":
        system_root = Path(os.environ.get("SYSTEMROOT", r"C:\\Windows"))
        taskkill = system_root / "System32" / "taskkill.exe"
        try:
            killer = await asyncio.create_subprocess_exec(
                str(taskkill),
                "/PID",
                str(process.pid),
                "/T",
                "/F",
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await asyncio.wait_for(killer.wait(), timeout=2)
            return
        except (OSError, subprocess.SubprocessError, TimeoutError):
            _signal_process_tree(process, force=True)
            return
    _signal_process_tree(process, force=True)


#: Distinct label and colour per canonical CLI exit code (``core.exit_codes``), so
#: the TUI never shows a partial, failed or cancelled run as a plain success —
#: "no findings" must not be confused with "could not look" (UX-B, honesty of state).
_EXIT_LABELS: dict[ExitCode, tuple[str, str]] = {
    ExitCode.OK: (msg("Success — full coverage, nothing to report"), "green"),
    ExitCode.FINDINGS: (msg("Findings present — review the output"), "yellow"),
    ExitCode.USAGE: (msg("Usage error — bad input or arguments"), "red"),
    ExitCode.OUT_OF_SCOPE: (msg("Blocked — target out of authorized scope"), "red"),
    ExitCode.NOT_AUTHORIZED: (msg("Refused — an authorization flag was required"), "red"),
    ExitCode.PARTIAL: (msg("Partial — coverage incomplete, NOT exhaustive"), "yellow"),
    ExitCode.FAILED: (msg("Failed — nothing completed"), "red"),
    ExitCode.CANCELLED: (msg("Cancelled — stopped on request"), "red"),
    ExitCode.ENGINE_MISSING: (
        msg("Blocked — a required engine is not ready. Review the engine diagnostics above."),
        "red",
    ),
}


#: The kind of value a field expects, as shown in its empty box.
_KIND_LABELS: dict[FieldKind, str] = {
    FieldKind.TEXT: msg("text"),
    FieldKind.INTEGER: msg("integer"),
    FieldKind.NUMBER: msg("number"),
    FieldKind.BOOLEAN: msg("boolean"),
    FieldKind.CHOICE: msg("choice"),
    FieldKind.PATH: msg("path"),
}


def describe_completion(cancelled: bool, return_code: int) -> tuple[str, str, str]:
    """Return ``(status, log_line, style)`` for a finished run, states kept distinct.

    A run the operator cancelled, or any non-zero/unknown exit, is labelled as its
    own state rather than being collapsed into "completed": a partial run (exit 5)
    or a failure (exit 6) must never read as a clean success.
    """
    if cancelled or return_code == ExitCode.CANCELLED:
        return (
            say("Cancelled — the process was terminated."),
            say("Run cancelled; the process was terminated. Output captured so far is kept above."),
            "red",
        )
    code = normalize_exit_code(return_code)
    label, style = _EXIT_LABELS[code]
    return (
        say("%(label)s (exit %(code)s).", label=label, code=return_code),
        say("Process exited with code %(code)s: %(label)s.", code=return_code, label=label),
        style,
    )


class HelpScreen(ModalScreen[None]):
    """Compact keyboard reference."""

    BINDINGS: ClassVar[list[Binding | tuple[str, str] | tuple[str, str, str]]] = [
        Binding("escape", "dismiss", "Close"),
        Binding("f1", "dismiss", "Close"),
    ]

    def compose(self) -> ComposeResult:
        with Vertical(id="help-dialog"):
            yield Static(say(" OLYMPUS HELP "), classes="dialog-title")
            yield Static(
                say(
                    "Arrow keys choose a module or command.\n"
                    "Tab moves between panels. Enter opens the selected command.\n"
                    "Type only that command's arguments; Olympus never invokes a shell.\n"
                    "F5 executes, Ctrl+C requests cancellation, Esc returns.\n\n"
                    "Network-active operations still require their normal scope and\n"
                    "authorization flags. The interface does not bypass policy gates."
                ),
                id="help-copy",
            )
            yield Button(say("CLOSE"), id="close-help", variant="primary")

    @on(Button.Pressed, "#close-help")
    def close_help(self) -> None:
        self.dismiss()


class ConfirmRunScreen(ModalScreen[bool]):
    """Proportionate confirmation before an authorized active operation (UX-B).

    Dismissed with ``True`` to proceed or ``False`` to cancel. It names the exact
    invocation and the target so the operator sees what will run against whom
    before anything starts; passive and local commands never reach this screen.
    """

    BINDINGS: ClassVar[list[Binding | tuple[str, str] | tuple[str, str, str]]] = [
        Binding("escape", "deny", "Cancel"),
        Binding("enter", "confirm", "Confirm"),
    ]

    def __init__(self, path: tuple[str, ...], arguments: list[str], target: str | None) -> None:
        super().__init__()
        self._invocation = " ".join(("olympus", *path, *arguments))
        self._target = target

    def compose(self) -> ComposeResult:
        with Vertical(id="confirm-dialog"):
            yield Static(say(" CONFIRM ACTIVE OPERATION "), classes="dialog-title")
            target_line = f"{say('Target:')}  {self._target}\n" if self._target else ""
            yield Static(
                f"{say('This command performs an authorized active operation.')}\n\n"
                f"{target_line}"
                f"{say('Command:')}  {self._invocation}\n\n"
                f"{say('It runs only against systems you are authorized to test. Proceed?')}",
                id="confirm-copy",
            )
            with Horizontal(id="confirm-actions"):
                yield Button(say("CONFIRM (Enter)"), id="confirm-run", variant="primary")
                yield Button(say("CANCEL (Esc)"), id="deny-run")

    @on(Button.Pressed, "#confirm-run")
    def confirm_pressed(self) -> None:
        self.dismiss(True)

    @on(Button.Pressed, "#deny-run")
    def deny_pressed(self) -> None:
        self.dismiss(False)

    def action_confirm(self) -> None:
        self.dismiss(True)

    def action_deny(self) -> None:
        self.dismiss(False)


class ConfirmDegradedScreen(ModalScreen[bool]):
    """Confirm the explicit choice to tolerate optional missing engines.

    Mandatory and explicitly named engines remain blocking. The modal exists so
    the TUI cannot turn the CLI opt-in into an unnoticed checkbox: accepting it
    means accepting a ``partial``/exit-5 verdict, never a clean assessment.
    """

    BINDINGS: ClassVar[list[Binding | tuple[str, str] | tuple[str, str, str]]] = [
        Binding("escape", "deny", "Cancel"),
        Binding("enter", "confirm", "Confirm"),
    ]

    def __init__(self, path: tuple[str, ...], arguments: list[str]) -> None:
        super().__init__()
        self._invocation = " ".join(("olympus", *path, *arguments))

    def compose(self) -> ComposeResult:
        with Vertical(id="confirm-dialog"):
            yield Static(say(" CONFIRM DEGRADED PREFLIGHT "), classes="dialog-title")
            yield Static(
                say("This opt-in may tolerate missing OPTIONAL engine dependencies.")
                + f"\n\n{say('Command:')}  {self._invocation}\n\n"
                + say(
                    "Mandatory and explicitly named engines still block. If an optional "
                    "dependency is missing, the verdict is PARTIAL (exit 5), never clean. "
                    "Proceed?"
                ),
                id="confirm-copy",
            )
            with Horizontal(id="confirm-actions"):
                yield Button(
                    say("ACCEPT PARTIAL (Enter)"), id="confirm-degraded", variant="warning"
                )
                yield Button(say("CANCEL (Esc)"), id="deny-degraded")

    @on(Button.Pressed, "#confirm-degraded")
    def confirm_pressed(self) -> None:
        self.dismiss(True)

    @on(Button.Pressed, "#deny-degraded")
    def deny_pressed(self) -> None:
        self.dismiss(False)

    def action_confirm(self) -> None:
        self.dismiss(True)

    def action_deny(self) -> None:
        self.dismiss(False)


class CommandScreen(Screen[None]):
    """Run one real Olympus command and stream its output."""

    BINDINGS: ClassVar[list[Binding | tuple[str, str] | tuple[str, str, str]]] = [
        Binding("f1", "help", "Help"),
        Binding("f5", "run_command", "Run", priority=True),
        Binding("ctrl+c", "cancel_command", "Cancel", priority=True),
        Binding("escape", "go_back", "Back"),
    ]

    def __init__(self, command: CommandSpec) -> None:
        super().__init__()
        self.command = command
        self.process: asyncio.subprocess.Process | None = None
        self._cancelled = False
        # The guided form is derived from the same interface-agnostic schema the
        # web UI consumes (UX-A); a group or a schema we cannot derive degrades to
        # the raw-arguments box rather than failing to open the screen.
        try:
            self.form: CommandForm | None = form_for(command.path)
        except (KeyError, ValueError):
            self.form = None

    @staticmethod
    def field_widget_id(field: FormField) -> str:
        return f"field-{field.name}"

    def compose(self) -> ComposeResult:
        yield Static(tr(TOP_BAR), id="menu-bar")
        yield Static(say("F1=Help"), id="help-key")
        with Vertical(id="command-frame"):
            yield Static(
                f" Olympus Security {__version__} :: {' '.join(self.command.path).upper()} ",
                id="brand",
            )
            with Vertical(id="command-details", classes="pane"):
                yield Label(self.command.description, id="command-description")
                yield Label(self.command.usage, id="command-usage")
            fields = self.form.fields if self.form is not None else ()
            with VerticalScroll(id="fields", classes="pane"):
                for field in fields:
                    yield from self._compose_field(field)
                if not fields:
                    yield Label(
                        say("This command takes no options; press F5 to run."),
                        classes="field-hint",
                    )
            # Raw-arguments mode: a clearly-separated expert path. When enabled the
            # typed fields are ignored and the string is split without a shell.
            yield Checkbox(say("Raw arguments mode (expert)"), id="raw-toggle")
            yield Label(say("Raw arguments"), classes="field-label", id="arguments-label")
            yield Input(placeholder=say("Options and arguments for this command"), id="arguments")
            with Horizontal(id="actions"):
                yield Button(say("RUN (F5)"), id="run", variant="primary")
                yield Button(say("CANCEL (Ctrl+C)"), id="cancel")
                yield Button(say("BACK (Esc)"), id="back")
            yield RichLog(id="output", wrap=True, markup=False, max_lines=5_000)
        yield Static(say(" Ready. Fill the fields, then press F5. "), id="status-bar")

    def _compose_field(self, field: FormField) -> ComposeResult:
        marker = " *" if field.required else ""
        repeat = say("(repeatable: space-separated)") if field.multiple else ""
        label = f"{field.flags[0] if field.flags else field.name}{marker}"
        detail = " ".join(part for part in (field.help, repeat) if part).strip()
        yield Label(f"{label}  {detail}".rstrip(), classes="field-label")
        widget_id = self.field_widget_id(field)
        if field.kind is FieldKind.BOOLEAN:
            yield Checkbox(value=field.default == "True", id=widget_id)
        elif field.kind is FieldKind.CHOICE and field.choices:
            options = [(choice, choice) for choice in field.choices]
            initial = field.default if field.default in field.choices else Select.BLANK
            yield Select(options, value=initial, allow_blank=True, id=widget_id)
        else:
            placeholder = self._placeholder(field)
            yield Input(value=field.default or "", placeholder=placeholder, id=widget_id)

    @staticmethod
    def _placeholder(field: FormField) -> str:
        bits: list[str] = [tr(_KIND_LABELS[field.kind])]
        if field.minimum is not None or field.maximum is not None:
            bits.append(say("range %(low)s..%(high)s", low=field.minimum, high=field.maximum))
        if field.default:
            bits.append(say("default %(value)s", value=field.default))
        return ", ".join(bits)

    def on_mount(self) -> None:
        first = self.query("#fields Input, #fields Select, #fields Checkbox")
        if first:
            first.first().focus()
        else:
            self.query_one("#arguments", Input).focus()

    @on(Input.Submitted, "#arguments")
    def submitted(self) -> None:
        self.action_run_command()

    @on(Button.Pressed, "#run")
    def run_pressed(self) -> None:
        self.action_run_command()

    @on(Button.Pressed, "#cancel")
    def cancel_pressed(self) -> None:
        self.action_cancel_command()

    @on(Button.Pressed, "#back")
    def back_pressed(self) -> None:
        self.action_go_back()

    def action_help(self) -> None:
        self.app.push_screen(HelpScreen())

    def action_go_back(self) -> None:
        if self.process is None:
            self.app.pop_screen()
        else:
            self.notify(say("Cancel the running command before leaving."), severity="warning")

    async def on_unmount(self) -> None:
        """Stop and reap a running command tree before the screen is removed."""
        await self.stop_for_shutdown()

    async def stop_for_shutdown(self) -> None:
        """Boundedly reap the command tree when the owning app is exiting."""
        process = self.process
        if process is None or process.returncode is not None:
            return
        self._cancelled = True
        _signal_process_tree(process, force=False)
        # App shutdown cannot leave a background escalation worker alive. Force
        # the owned process group/tree before returning so descendants cannot
        # outlive a closed interface on either supported process model.
        await _force_kill_process_tree(process)
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(process.wait(), timeout=1.0)
        self.process = None

    def action_run_command(self) -> None:
        if self.process is not None:
            self.notify(say("A command is already running."), severity="warning")
            return
        arguments = self._prepare_arguments()
        if arguments is None:
            return
        # ``--allow-missing-engines`` is an explicit acceptance of incomplete
        # coverage. Confirm it before any subprocess starts; the CLI remains the
        # authority and still refuses mandatory or explicitly named gaps.
        if ALLOW_MISSING_ENGINES_FLAG in arguments:
            self.app.push_screen(
                ConfirmDegradedScreen(self.command.path, arguments),
                self._resume_after_degraded_confirm,
            )
            return
        # Proportionate friction (UX-B): an authorized active operation asks for an
        # explicit confirmation naming the target; passive and local commands run
        # straight away. The authorization flag is the product's universal
        # active-operation gate, so it is the honest signal in a generic launcher.
        if AUTHORIZATION_FLAG in arguments:
            self.app.push_screen(
                ConfirmRunScreen(self.command.path, arguments, self._target_hint(arguments)),
                self._resume_after_confirm,
            )
            return
        self._start(arguments)

    def _resume_after_degraded_confirm(self, confirmed: bool | None) -> None:
        if not confirmed:
            self.query_one("#status-bar", Static).update(
                say(" Degraded preflight cancelled before launch. ")
            )
            return
        arguments = self._prepare_arguments()
        if arguments is None:
            return
        # Keep the independent active-operation confirmation if a future command
        # legitimately combines both opt-ins; neither acknowledgement subsumes the other.
        if AUTHORIZATION_FLAG in arguments:
            self.app.push_screen(
                ConfirmRunScreen(self.command.path, arguments, self._target_hint(arguments)),
                self._resume_after_confirm,
            )
            return
        self._start(arguments)

    def _prepare_arguments(self) -> list[str] | None:
        """Return the argv to run, or ``None`` after notifying about a problem."""
        form = self.form
        raw_mode = form is None or self.query_one("#raw-toggle", Checkbox).value
        if form is None or raw_mode:
            try:
                return shlex.split(self.query_one("#arguments", Input).value)
            except ValueError as exc:
                self.notify(say("Invalid arguments: %(reason)s", reason=exc), severity="error")
                return None
        values = self._collect_values(form)
        errors = validate_values(form, values)
        if errors:
            self.notify(
                "\n".join(tr(error) for error in errors[:6]),
                severity="error",
                title=say("Fix these fields"),
            )
            return None
        return self._build_argv(form, values)

    def _resume_after_confirm(self, confirmed: bool | None) -> None:
        if confirmed:
            arguments = self._prepare_arguments()
            if arguments is not None:
                self._start(arguments)
        else:
            self.query_one("#status-bar", Static).update(
                say(" Operation cancelled before launch. ")
            )

    @staticmethod
    def _target_hint(arguments: list[str]) -> str | None:
        """Best-effort target shown in the confirmation: the value after a target flag."""
        target_flags = ("--target", "--host", "--url", "--domain", "--base-url")
        for index, token in enumerate(arguments[:-1]):
            if token in target_flags:
                return arguments[index + 1]
        return None

    def _start(self, arguments: list[str]) -> None:
        self._cancelled = False
        output = self.query_one("#output", RichLog)
        output.clear()
        invoked = " ".join(redact_arguments((*self.command.path, *arguments)))
        output.write(Text(f"$ olympus {invoked}", style="bold yellow"))
        self._execute(arguments)

    def _collect_values(self, form: CommandForm) -> dict[str, object]:
        """Read the rendered widgets into a {field name: value} map for validation."""
        values: dict[str, object] = {}
        for field in form.fields:
            widget = self.query_one(f"#{self.field_widget_id(field)}")
            if isinstance(widget, Checkbox):
                values[field.name] = widget.value
            elif isinstance(widget, Select):
                selected = widget.value
                if selected is not Select.BLANK:
                    values[field.name] = str(selected)
            elif isinstance(widget, Input):
                text = widget.value.strip()
                if not text:
                    continue
                values[field.name] = text.split() if field.multiple else text
        return values

    @staticmethod
    def _build_argv(form: CommandForm, values: dict[str, object]) -> list[str]:
        """Turn validated field values into a safe argv list (never a shell string).

        Options are emitted as ``--flag value`` (a boolean only when true); a
        positional parameter (no leading ``-`` in its flags) is emitted as a bare
        value, in declaration order, so the argv matches what the CLI expects.
        """
        argv: list[str] = []
        for field in form.fields:
            if field.name not in values:
                continue
            value = values[field.name]
            flag = next((item for item in field.flags if item.startswith("--")), None)
            if flag is None and field.flags and field.flags[0].startswith("-"):
                flag = field.flags[0]
            if field.kind is FieldKind.BOOLEAN:
                if value is True and flag is not None:
                    argv.append(flag)
                continue
            entries = value if isinstance(value, list) else [value]
            for entry in entries:
                if flag is None:  # positional parameter: a bare value, in order
                    argv.append(str(entry))
                else:
                    argv.extend([flag, str(entry)])
        return argv

    def action_cancel_command(self) -> None:
        if self.process is None:
            self.notify(say("No command is running."))
            return
        self._cancelled = True
        _signal_process_tree(self.process, force=False)
        self.query_one("#status-bar", Static).update(
            say(" Cancelling… terminating the process (will force-kill if it ignores). ")
        )
        self._escalate_kill()

    @work(group="olympus-kill")
    async def _escalate_kill(self) -> None:
        """Force-kill if the process ignores the termination request within the grace period."""
        await asyncio.sleep(KILL_GRACE_SECONDS)
        process = self.process
        if process is not None:
            await _force_kill_process_tree(process)

    @work(exclusive=True, group="olympus-command")
    async def _execute(self, arguments: list[str]) -> None:
        status_bar = self.query_one("#status-bar", Static)
        output = self.query_one("#output", RichLog)
        status_bar.update(say(" Running… Ctrl+C cancels the process. "))
        argv = [sys.executable, "-m", "olympus.cli", *self.command.path, *arguments]
        try:
            process_options: dict[str, Any] = {}
            if os.name == "posix":
                process_options["start_new_session"] = True
            elif os.name == "nt":
                process_options["creationflags"] = getattr(
                    subprocess, "CREATE_NEW_PROCESS_GROUP", 0
                )
            self.process = await asyncio.create_subprocess_exec(
                *argv,
                cwd=Path.cwd(),
                env={**os.environ, LANGUAGE_VARIABLE: current_language()},
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
                **process_options,
            )
            stream = self.process.stdout
            if stream is None:
                raise RuntimeError("subprocess output stream is unavailable")
            while line := await stream.readline():
                output.write(safe_terminal_text(line.decode("utf-8", "replace").rstrip("\n")))
            return_code = await self.process.wait()
            status_text, log_text, style = describe_completion(self._cancelled, return_code)
            output.write(Text(log_text, style=f"bold {style}"))
            status_bar.update(f" {status_text} ")
        except (OSError, subprocess.SubprocessError) as exc:
            output.write(
                Text(
                    say("Unable to start command: %(reason)s", reason=safe_terminal_text(str(exc))),
                    style="bold red",
                )
            )
            status_bar.update(say(" Execution failed to start. "))
        finally:
            process = self.process
            if process is not None and process.returncode is None:
                _signal_process_tree(process, force=False)
                try:
                    await asyncio.wait_for(process.wait(), timeout=KILL_GRACE_SECONDS)
                except TimeoutError:
                    await _force_kill_process_tree(process)
                    with contextlib.suppress(TimeoutError):
                        await asyncio.wait_for(process.wait(), timeout=1.0)
            self.process = None


class OlympusTui(App[None]):
    """Unified interface over the complete Click/Typer command tree."""

    TITLE = "Olympus Security"
    SUB_TITLE = "Professional Security Operations Console"
    CSS_PATH = "olympus.tcss"
    ENABLE_COMMAND_PALETTE = False
    BINDINGS: ClassVar[list[Binding | tuple[str, str] | tuple[str, str, str]]] = [
        Binding("f1", "help", "Help"),
        Binding("f10", "focus_tools", "Menu"),
        Binding("q", "quit", "Quit"),
    ]

    def __init__(self, root: Any) -> None:
        # A Click/Typer command group (duck-typed: used only for its ``commands``
        # mapping). Typed ``Any`` because Typer's vendored ``TyperGroup`` does not
        # subclass the stdlib ``click.Group``.
        super().__init__()
        self.root_command = root
        self.current_tool = TOOLS[0]
        self.current_commands: tuple[CommandSpec, ...] = ()

    def compose(self) -> ComposeResult:
        yield Static(tr(TOP_BAR), id="menu-bar")
        yield Static(say("F1=Help"), id="help-key")
        with Vertical(id="workspace"):
            yield Static(f" Olympus Security {__version__} ", id="brand")
            with Horizontal(id="browser"):
                with Vertical(id="tools-pane", classes="pane"):
                    yield Static(say("Tools"), classes="pane-title")
                    yield OptionList(
                        *(
                            Option(f"{tr(tool.title):<10} {tr(tool.category)}", id=tool.command)
                            for tool in TOOLS
                        ),
                        id="tools",
                    )
                with Vertical(id="commands-pane", classes="pane"):
                    yield Static(say("Commands"), classes="pane-title")
                    yield OptionList(id="commands")
                with Vertical(id="description-pane", classes="pane"):
                    yield Static(say("Description"), classes="pane-title")
                    yield Static(id="tool-title")
                    yield Static(id="description")
                    yield Static(id="usage")
        yield Static(tr(STATUS_HINT), id="status-bar")

    def on_mount(self) -> None:
        tools = self.query_one("#tools", OptionList)
        tools.highlighted = 0
        tools.focus()
        self._show_tool(TOOLS[0])

    @on(OptionList.OptionHighlighted, "#tools")
    def tool_highlighted(self, event: OptionList.OptionHighlighted) -> None:
        if event.option_id is None:
            return
        tool = next(item for item in TOOLS if item.command == event.option_id)
        self._show_tool(tool)

    @on(OptionList.OptionSelected, "#tools")
    def tool_selected(self) -> None:
        commands = self.query_one("#commands", OptionList)
        if commands.option_count:
            commands.highlighted = 0
            commands.focus()

    @on(OptionList.OptionHighlighted, "#commands")
    def command_highlighted(self, event: OptionList.OptionHighlighted) -> None:
        if event.option_id is None:
            return
        index = int(event.option_id.removeprefix("command-"))
        self._show_command(self.current_commands[index])

    @on(OptionList.OptionSelected, "#commands")
    def command_selected(self, event: OptionList.OptionSelected) -> None:
        if event.option_id is None:
            return
        index = int(event.option_id.removeprefix("command-"))
        self.push_screen(CommandScreen(self.current_commands[index]))

    def _show_tool(self, tool: ToolSpec) -> None:
        self.current_tool = tool
        self.current_commands = commands_for(self.root_command, tool)
        commands = self.query_one("#commands", OptionList)
        commands.clear_options()
        commands.add_options(
            [
                Option(command.title, id=f"command-{index}")
                for index, command in enumerate(self.current_commands)
            ]
        )
        self.query_one("#tool-title", Static).update(
            Text(f"{tr(tool.title)}  [{tr(tool.category)}]", style="bold yellow")
        )
        self.query_one("#description", Static).update(tr(tool.description))
        self.query_one("#usage", Static).update(
            say("%(count)s executable command(s).", count=len(self.current_commands))
            + "\n\n"
            + say("Select a command to inspect its exact usage.")
        )
        if self.current_commands:
            commands.highlighted = 0

    def _show_command(self, command: CommandSpec) -> None:
        self.query_one("#tool-title", Static).update(
            Text(" ".join(command.path).upper(), style="bold yellow")
        )
        self.query_one("#description", Static).update(command.description)
        self.query_one("#usage", Static).update(
            f"\n{command.usage}\n\n{say('Enter opens the execution view.')}"
        )

    def action_help(self) -> None:
        self.push_screen(HelpScreen())

    def action_focus_tools(self) -> None:
        self.query_one("#tools", OptionList).focus()
