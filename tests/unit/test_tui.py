from __future__ import annotations

import asyncio
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import AsyncMock, Mock

import pytest
from textual.widgets import Checkbox, Input, RichLog
from typer.main import get_command
from typer.testing import CliRunner

from olympus.cli import app
from olympus.core.exit_codes import ExitCode
from olympus.tui.app import (
    CommandScreen,
    ConfirmDegradedScreen,
    ConfirmRunScreen,
    HelpScreen,
    OlympusTui,
    _force_kill_process_tree,
    _signal_process_tree,
    describe_completion,
)
from olympus.tui.catalog import TOOLS, commands_for


def _pid_is_terminated(pid: int) -> bool:
    """True once *pid* has stopped running — gone, or a zombie awaiting reaping.

    ``os.kill(pid, 0)`` keeps succeeding for a *defunct* (zombie) process: the
    PID stays in the table until the parent — or a subreaper — reaps it. The TUI
    kills the whole process group, so the child does die, but when an orphaned
    child is reparented to an init that is not a subreaper (e.g. a bare container
    whose PID 1 never reaps orphans) it lingers in the ``Z`` state and the plain
    ``os.kill`` probe never observes it leave. A zombie is a terminated process,
    which is exactly what this check asserts, so treat it as stopped. On systems
    without ``/proc`` (e.g. macOS) PID 1 is a reaper, so the orphan disappears and
    the ``ProcessLookupError`` branch already covers it.
    """
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    except (FileNotFoundError, ProcessLookupError, PermissionError):
        return False
    # ``/proc/<pid>/stat`` is ``pid (comm) state …``; ``comm`` may contain spaces
    # and parentheses, so take the state letter just past the final ``)``.
    marker = raw.rfind(")")
    return marker != -1 and raw[marker + 2 : marker + 3] == "Z"


def test_catalog_exposes_every_tool_and_real_leaf_commands() -> None:
    root = get_command(app)
    inventory = {tool.command: commands_for(root, tool) for tool in TOOLS}
    assert set(inventory) == {
        "themis",
        "engines",
        "apollo",
        "argus",
        "artemis",
        "athena",
        "core",
        "helios",
        "hermes",
        "metis",
        "minerva",
        "proteus",
        "vulcan",
    }
    assert all(inventory.values())
    assert ("argus", "pipeline") in {item.path for item in inventory["argus"]}
    assert ("themis", "jobs", "status") in {item.path for item in inventory["themis"]}
    assert ("metis", "case", "report") in {item.path for item in inventory["metis"]}


def test_tui_keyboard_navigation_and_help() -> None:
    async def scenario() -> None:
        interface = OlympusTui(get_command(app))
        async with interface.run_test(size=(140, 42)) as pilot:
            await pilot.pause()
            assert interface.query_one("#tools").option_count == len(TOOLS)
            assert interface.query_one("#commands").option_count == 16
            await pilot.press("f1")
            await pilot.pause()
            assert isinstance(interface.screen, HelpScreen)
            await pilot.press("escape")
            await pilot.press("tab", "enter")
            await pilot.pause()
            assert isinstance(interface.screen, CommandScreen)
            # The guided form renders typed fields derived from the CLI (UX-A), and
            # the first field is focused instead of a single free-text box.
            assert interface.screen.query("#fields Input, #fields Select, #fields Checkbox")
            assert interface.screen.query_one("#field-username").has_focus
            # The raw-arguments expert path stays available alongside the form.
            assert interface.screen.query_one("#raw-toggle")
            assert interface.screen.query_one("#arguments")
            await pilot.press("escape")
            assert not isinstance(interface.screen, CommandScreen)

    asyncio.run(scenario())


def test_command_screen_executes_real_cli_without_shell() -> None:
    async def scenario() -> None:
        root = get_command(app)
        core = next(tool for tool in TOOLS if tool.command == "core")
        command = next(c for c in commands_for(root, core) if c.path == ("core", "export-schemas"))
        interface = OlympusTui(root)
        async with interface.run_test(size=(140, 42)) as pilot:
            interface.push_screen(CommandScreen(command))
            await pilot.pause()
            await pilot.press("f5")
            # The command runs a real subprocess (python -m olympus.cli ...), whose
            # cold-interpreter startup can exceed a couple of seconds when the full
            # test suite saturates the CPU. Wait generously for completion so the
            # assertion reflects the command's real outcome, not scheduling latency.
            for _ in range(1500):
                screen = interface.screen
                if isinstance(screen, CommandScreen) and screen.process is None:
                    status = str(screen.query_one("#status-bar").render())
                    if "exit 0" in status:
                        break
                await asyncio.sleep(0.02)
            # A clean run is labelled Success distinctly, not an ambiguous "completed".
            status = str(interface.screen.query_one("#status-bar").render())
            assert "Success" in status and "exit 0" in status

    asyncio.run(scenario())


def test_describe_completion_keeps_states_distinct() -> None:
    """A partial/failed/cancelled run must never read as a plain success (UX-B)."""
    ok_status, _, ok_style = describe_completion(False, ExitCode.OK)
    assert "Success" in ok_status and ok_style == "green"

    partial_status, _, partial_style = describe_completion(False, ExitCode.PARTIAL)
    assert "Partial" in partial_status and "NOT exhaustive" in partial_status
    assert partial_style != "green"  # a partial run is not shown like a clean one

    failed_status, _, _ = describe_completion(False, ExitCode.FAILED)
    assert "Failed" in failed_status

    scope_status, _, _ = describe_completion(False, ExitCode.OUT_OF_SCOPE)
    assert "Blocked" in scope_status

    # An unknown external code is normalized to a failure, never silently success.
    unknown_status, _, unknown_style = describe_completion(False, 137)
    assert "Failed" in unknown_status and unknown_style == "red"


def test_describe_completion_reports_cancellation() -> None:
    """A cancelled run is labelled as terminated regardless of the raw signal code."""
    for return_code in (int(ExitCode.CANCELLED), -15, 143):
        status, log, style = describe_completion(True, return_code)
        assert "Cancelled" in status and "terminated" in status
        assert "terminated" in log
        assert style == "red"
    # Even without the flag, the canonical cancelled code is reported as cancelled.
    status, _, _ = describe_completion(False, ExitCode.CANCELLED)
    assert "Cancelled" in status


def test_kill_switch_marks_cancelled_and_terminates_process(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The always-available cancel sets the cancelled state and terminates the process."""

    class _FakeProcess:
        def __init__(self) -> None:
            self.terminated = False
            self.killed = False
            self.returncode = None

        def terminate(self) -> None:
            self.terminated = True

        def kill(self) -> None:
            self.killed = True

    async def scenario() -> None:
        screen = _screen_for(("core", "export-schemas"))
        interface = OlympusTui(get_command(app))
        async with interface.run_test(size=(140, 42)) as pilot:
            interface.push_screen(screen)
            await pilot.pause()
            fake = _FakeProcess()
            screen.process = fake  # type: ignore[assignment]
            monkeypatch.setattr(
                "olympus.tui.app._signal_process_tree",
                lambda process, *, force: setattr(
                    process, "killed" if force else "terminated", True
                ),
            )
            screen.action_cancel_command()
            await pilot.pause()
            assert fake.terminated
            assert screen._cancelled
            assert "Cancelling" in str(screen.query_one("#status-bar").render())
            # The fake process only models the signal path. The dedicated process
            # tree tests cover awaited shutdown with a real subprocess.
            screen.process = None

    asyncio.run(scenario())


@pytest.mark.skipif(os.name != "posix", reason="process-group probe requires POSIX")
def test_process_group_cancel_stops_parent_and_child(tmp_path: Path) -> None:
    async def scenario() -> None:
        child_pid_file = tmp_path / "child.pid"
        child_code = "import time; time.sleep(30)"
        parent_code = """
import pathlib
import signal
import subprocess
import sys
import time

child = subprocess.Popen([sys.executable, "-c", sys.argv[2]])
pathlib.Path(sys.argv[1]).write_text(str(child.pid))

def stop(*args):
    child.terminate()
    child.wait()
    raise SystemExit(0)

signal.signal(signal.SIGTERM, stop)
time.sleep(30)
"""
        parent = await asyncio.create_subprocess_exec(
            sys.executable,
            "-c",
            parent_code,
            str(child_pid_file),
            child_code,
            start_new_session=True,
        )
        for _ in range(100):
            if child_pid_file.exists():
                break
            await asyncio.sleep(0.01)
        assert child_pid_file.exists()
        child_pid = int(child_pid_file.read_text(encoding="utf-8"))

        _signal_process_tree(parent, force=False)
        await asyncio.wait_for(parent.wait(), timeout=2)
        with pytest.raises(ProcessLookupError):
            os.kill(child_pid, 0)

    asyncio.run(scenario())


@pytest.mark.skipif(os.name != "posix", reason="process-group probe requires POSIX")
def test_closing_tui_stops_running_command_process_tree(tmp_path: Path) -> None:
    async def scenario() -> None:
        child_pid_file = tmp_path / "closing-child.pid"
        parent_code = (
            "import pathlib,subprocess,sys,time; "
            "child=subprocess.Popen([sys.executable,'-c','import time; time.sleep(30)']); "
            "pathlib.Path(sys.argv[1]).write_text(str(child.pid)); time.sleep(30)"
        )
        interface = OlympusTui(get_command(app))
        screen = _screen_for(("core", "export-schemas"))
        process: asyncio.subprocess.Process | None = None
        child_pid: int | None = None
        async with interface.run_test(size=(140, 42)) as pilot:
            interface.push_screen(screen)
            await pilot.pause()
            process = await asyncio.create_subprocess_exec(
                sys.executable,
                "-c",
                parent_code,
                str(child_pid_file),
                start_new_session=True,
            )
            screen.process = process
            for _ in range(100):
                if child_pid_file.exists():
                    break
                await asyncio.sleep(0.01)
            assert child_pid_file.exists()
            child_pid = int(child_pid_file.read_text(encoding="utf-8"))

            await pilot.exit(None)
        assert process is not None and process.returncode is not None and process.returncode < 0
        assert child_pid is not None
        child_stopped = False
        for _ in range(100):
            if _pid_is_terminated(child_pid):
                child_stopped = True
                break
            await asyncio.sleep(0.01)
        assert child_stopped

    asyncio.run(scenario())


@pytest.mark.skipif(os.name != "nt", reason="Windows process-tree probe")
def test_windows_force_kill_stops_parent_and_child(tmp_path: Path) -> None:
    async def scenario() -> None:
        child_pid_file = tmp_path / "windows-child.pid"
        parent_code = (
            "import pathlib,subprocess,sys,time; "
            "child=subprocess.Popen([sys.executable,'-c','import time; time.sleep(30)']); "
            "pathlib.Path(sys.argv[1]).write_text(str(child.pid)); time.sleep(30)"
        )
        process = await asyncio.create_subprocess_exec(
            sys.executable,
            "-c",
            parent_code,
            str(child_pid_file),
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
        )
        for _ in range(100):
            if child_pid_file.exists():
                break
            await asyncio.sleep(0.01)
        assert child_pid_file.exists()
        child_pid = int(child_pid_file.read_text(encoding="utf-8"))

        await _force_kill_process_tree(process)
        await asyncio.wait_for(process.wait(), timeout=3)
        child_stopped = False
        for _ in range(100):
            try:
                os.kill(child_pid, 0)
            except OSError:
                child_stopped = True
                break
            await asyncio.sleep(0.01)
        assert child_stopped

    asyncio.run(scenario())


def _screen_for(path: tuple[str, ...]) -> CommandScreen:
    root = get_command(app)
    tool = next(t for t in TOOLS if t.command == path[0])
    command = next(c for c in commands_for(root, tool) if c.path == path)
    return CommandScreen(command)


def test_build_argv_turns_typed_values_into_safe_arguments() -> None:
    """A guided form value becomes '--flag value' / bare positional, never a shell string."""
    screen = _screen_for(("vulcan", "report"))
    assert screen.form is not None
    values: dict[str, object] = {"findings": ["a.json", "b.json"], "min_severity": "high"}
    argv = CommandScreen._build_argv(screen.form, values)
    # Repeatable option is emitted once per entry; the choice is a --flag value pair.
    assert argv.count("--findings") == 2
    assert "a.json" in argv and "b.json" in argv
    assert "--min-severity" in argv and "high" in argv
    # No value is ever concatenated into a single shell token.
    assert all(" " not in token for token in argv)


def test_build_argv_emits_boolean_flag_only_when_true() -> None:
    screen = _screen_for(("argus", "accounts"))
    assert screen.form is not None
    on = CommandScreen._build_argv(screen.form, {"i_am_authorized": True})
    off = CommandScreen._build_argv(screen.form, {"i_am_authorized": False})
    assert "--i-am-authorized" in on
    assert "--i-am-authorized" not in off


def test_guided_form_blocks_run_on_invalid_value() -> None:
    """Local validation (UX-A) stops a run before any subprocess when a field is bad."""

    async def scenario() -> None:
        screen = _screen_for(("argus", "accounts"))
        interface = OlympusTui(get_command(app))
        async with interface.run_test(size=(140, 42)) as pilot:
            interface.push_screen(screen)
            await pilot.pause()
            screen.query_one("#field-concurrency", Input).value = "not-a-number"
            await pilot.pause()
            screen.action_run_command()
            await pilot.pause()
            # The run never started: no process, and the output log stayed empty.
            assert screen.process is None
            assert screen.query_one("#output", RichLog).lines == []

    asyncio.run(scenario())


def test_active_command_requires_confirmation_before_running() -> None:
    """An authorized active operation opens a confirmation modal and starts nothing yet."""

    async def scenario() -> None:
        screen = _screen_for(("argus", "accounts"))
        interface = OlympusTui(get_command(app))
        started: list[list[str]] = []
        screen._start = started.append  # type: ignore[method-assign]
        async with interface.run_test(size=(140, 42)) as pilot:
            interface.push_screen(screen)
            await pilot.pause()
            screen.query_one("#field-username", Input).value = "acme"
            screen.query_one("#field-i_am_authorized", Checkbox).value = True
            await pilot.pause()
            screen.action_run_command()
            await pilot.pause()
            assert isinstance(interface.screen, ConfirmRunScreen)
            assert started == []  # nothing ran before the operator confirmed
            await pilot.press("escape")  # cancel
            await pilot.pause()
            assert not isinstance(interface.screen, ConfirmRunScreen)
            assert started == []  # cancelling the confirmation runs nothing

    asyncio.run(scenario())


def test_confirmation_confirm_starts_the_run() -> None:
    """Confirming the modal starts exactly the authorized invocation, without a shell."""

    async def scenario() -> None:
        screen = _screen_for(("argus", "accounts"))
        interface = OlympusTui(get_command(app))
        started: list[list[str]] = []
        screen._start = started.append  # type: ignore[method-assign]
        async with interface.run_test(size=(140, 42)) as pilot:
            interface.push_screen(screen)
            await pilot.pause()
            screen.query_one("#field-username", Input).value = "acme"
            screen.query_one("#field-i_am_authorized", Checkbox).value = True
            await pilot.pause()
            screen.action_run_command()
            await pilot.pause()
            assert isinstance(interface.screen, ConfirmRunScreen)
            await pilot.press("enter")  # confirm
            await pilot.pause()
            assert len(started) == 1
            assert "--i-am-authorized" in started[0]
            assert "--username" in started[0] and "acme" in started[0]

    asyncio.run(scenario())


def test_preflight_screen_displays_each_blocking_reason(monkeypatch, blocking_preflight):
    monkeypatch.setattr("olympus.engines.cli.preflight", lambda *a, **kw: blocking_preflight)

    async def run_cli(executable, module_flag, module, *arguments, **options):
        assert (executable, module_flag, module) == (sys.executable, "-m", "olympus.cli")
        result = CliRunner().invoke(app, list(arguments))
        stream = asyncio.StreamReader()
        stream.feed_data(result.output.encode())
        stream.feed_eof()
        return Mock(
            stdout=stream,
            returncode=result.exit_code,
            wait=AsyncMock(return_value=result.exit_code),
        )

    monkeypatch.setattr(asyncio, "create_subprocess_exec", run_cli)

    async def scenario():
        interface = OlympusTui(get_command(app))
        screen = _screen_for(("engines", "preflight"))
        async with interface.run_test(size=(140, 42)) as pilot:
            interface.push_screen(screen)
            await pilot.pause()
            screen.action_run_command()
            await interface.workers.wait_for_complete()
            reason = blocking_preflight.blocking[0].state.value
            lines = screen.query_one("#output", RichLog).lines
            assert any(f"REQUIRED: nmap ({reason})" in line.text for line in lines)
            assert "exit 8" in str(screen.query_one("#status-bar").render())

    asyncio.run(scenario())


def test_allow_missing_engines_requires_explicit_degraded_confirmation() -> None:
    """The TUI cannot silently turn the optional-engine waiver into a normal run."""

    async def scenario() -> None:
        screen = _screen_for(("engines", "preflight"))
        interface = OlympusTui(get_command(app))
        started: list[list[str]] = []
        screen._start = started.append  # type: ignore[method-assign]
        async with interface.run_test(size=(140, 42)) as pilot:
            interface.push_screen(screen)
            await pilot.pause()
            screen.query_one("#field-allow_missing", Checkbox).value = True
            screen.action_run_command()
            await pilot.pause()
            assert isinstance(interface.screen, ConfirmDegradedScreen)
            assert "PARTIAL (exit 5)" in str(interface.screen.query_one("#confirm-copy").render())
            assert started == []
            await pilot.press("escape")
            await pilot.pause()
            assert started == []

    asyncio.run(scenario())


def test_confirming_degraded_preflight_runs_the_exact_cli_flag() -> None:
    async def scenario() -> None:
        screen = _screen_for(("engines", "preflight"))
        interface = OlympusTui(get_command(app))
        started: list[list[str]] = []
        screen._start = started.append  # type: ignore[method-assign]
        async with interface.run_test(size=(140, 42)) as pilot:
            interface.push_screen(screen)
            await pilot.pause()
            screen.query_one("#field-allow_missing", Checkbox).value = True
            screen.action_run_command()
            await pilot.pause()
            assert isinstance(interface.screen, ConfirmDegradedScreen)
            await pilot.press("enter")
            await pilot.pause()
            assert len(started) == 1
            assert "--allow-missing-engines" in started[0]
            assert started[0][started[0].index("--format") + 1] == "table"

    asyncio.run(scenario())


def test_passive_command_runs_without_confirmation() -> None:
    """A command with no authorization gate never shows the confirmation modal."""

    async def scenario() -> None:
        screen = _screen_for(("core", "export-schemas"))
        interface = OlympusTui(get_command(app))
        started: list[list[str]] = []
        screen._start = started.append  # type: ignore[method-assign]
        async with interface.run_test(size=(140, 42)) as pilot:
            interface.push_screen(screen)
            await pilot.pause()
            screen.action_run_command()
            await pilot.pause()
            assert not isinstance(interface.screen, ConfirmRunScreen)
            assert started == [[]]  # ran straight away with no extra arguments

    asyncio.run(scenario())


def test_raw_mode_falls_back_to_shlex_arguments() -> None:
    """With raw mode enabled the expert free-text box is split without a shell."""

    async def scenario() -> None:
        screen = _screen_for(("core", "export-schemas"))
        interface = OlympusTui(get_command(app))
        async with interface.run_test(size=(140, 42)) as pilot:
            interface.push_screen(screen)
            await pilot.pause()
            screen.query_one("#raw-toggle", Checkbox).value = True
            screen.query_one("#arguments", Input).value = "--help"
            await pilot.pause()
            screen.action_run_command()
            await pilot.pause()
            log = screen.query_one("#output", RichLog)
            assert any("export-schemas --help" in str(line) for line in log.lines)

    asyncio.run(scenario())


def test_invocation_log_redacts_credentials_but_keeps_execution_arguments() -> None:
    async def scenario() -> None:
        screen = _screen_for(("core", "export-schemas"))
        interface = OlympusTui(get_command(app))
        arguments = [
            "--token",
            "synthetic-token-456",
            "--url=https://example.test/?token=query-secret",
        ]
        executed: list[list[str]] = []
        async with interface.run_test(size=(140, 42)) as pilot:
            interface.push_screen(screen)
            await pilot.pause()
            screen._execute = executed.append  # type: ignore[method-assign]
            screen._start(arguments)
            log = screen.query_one("#output", RichLog)
            rendered = " ".join(str(line) for line in log.lines)
            assert "synthetic-token-456" not in rendered
            assert "query-secret" not in rendered
            assert "[REDACTED]" in rendered
            assert executed == [arguments]

    asyncio.run(scenario())


def test_the_interface_speaks_italian_when_asked() -> None:
    """Every fixed text of the main and execution screens follows the language (I18N-1)."""
    from olympus.core.i18n import use_language

    async def scenario() -> None:
        interface = OlympusTui(get_command(app))
        async with interface.run_test(size=(120, 40)) as pilot:
            shown = " ".join(str(item.render()) for item in interface.screen.query("Static"))
            assert "Strumenti" in shown and "Comandi" in shown and "F1=Aiuto" in shown
            assert "Tools" not in shown and "Commands" not in shown
            await pilot.press("enter", "enter")
            await pilot.pause()
            screen = interface.screen
            assert "Pronto." in str(screen.query_one("#status-bar").render())
            assert str(screen.query_one("#run").label) == "ESEGUI (F5)"
            screen.query_one("#arguments").value = "'"
            await pilot.press("f1")
            await pilot.pause()
            assert "Le frecce" in str(interface.screen.query_one("#help-copy").render())

    with use_language("it"):
        asyncio.run(scenario())
        status, line, _ = describe_completion(False, 5)
    assert "NON esaustiva" in status and "codice 5" in line
    assert "NOT exhaustive" in describe_completion(False, 5)[0]


def test_command_descriptions_follow_the_language_of_the_interface() -> None:
    from typer.main import get_command

    from olympus.cli_language import translate_command
    from olympus.core.i18n import use_language

    vulcan = next(tool for tool in TOOLS if tool.command == "vulcan")
    with use_language("it"):
        root = translate_command(get_command(app))
        described = {spec.path: spec for spec in commands_for(root, vulcan)}
        rank = described[("vulcan", "rank")]
        assert rank.description.startswith("Legge i finding")
        assert rank.usage.startswith("Uso: ")


def test_the_ui_command_refuses_an_unknown_language() -> None:
    from typer.testing import CliRunner

    result = CliRunner().invoke(app, ["ui"], env={"OLYMPUS_LANGUAGE": "xx"})
    assert result.exit_code == 2
    assert "'en' or 'it'" in result.output
