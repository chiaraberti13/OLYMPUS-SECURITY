"""Parser tests for the ghauri adapter (REDK-4).

Unlike the dirsearch/commix fixtures, these are **synthetic, format-faithful**
samples, not real captured output: the grammar is taken verbatim from ghauri
1.4.3 source (``ghauri/core/tests.py`` emits the ``parameter '<name>' appears to
be '<technique>' injectable`` line at NOTICE level, which ghauri's own formatter
renders as ``[HH:MM:SS] [INFO] ...`` and always colourises). The adapter is
therefore ``adapter-ready``: promotion to offline-tested needs recorded real
ghauri output, and live-tested needs an authorized SQL-injection lab target. No
network is touched here.
"""

from __future__ import annotations

import pytest

from olympus.core.enums import Severity
from olympus.themis.adapters.ghauri import GhauriAdapter
from olympus.themis.base import ParseError
from olympus.themis.model import ScanRequest
from olympus.themis.runner import CommandOutput

pytestmark = pytest.mark.unit

# ghauri -u 'http://127.0.0.1:8098/?id=1' --batch --flush-session (stdout).
# Two confirmed techniques on the same parameter; the colour codes are the ones
# ghauri's formatter wraps the parameter and technique in.
GHAURI_STDOUT = (
    "[12:00:01] [INFO] testing if GET parameter 'id' is dynamic\n"
    "[12:00:02] [INFO] GET parameter 'id' appears to be 'boolean-based blind' injectable\n"
    "[12:00:05] [INFO] GET parameter 'id' appears to be 'time-based blind' injectable "
    "(with --code=200)\n"
    "[12:00:06] [INFO] the back-end DBMS is MySQL\n"
)
# The same confirmation line as ghauri actually prints it: ANSI-coloured.
GHAURI_COLOURED = (
    "[12:00:02] [\x1b[32mINFO\x1b[0m] GET parameter '\x1b[31mid\x1b[0m' appears to be "
    "'\x1b[31mboolean-based blind\x1b[0m' injectable\n"
)
# A clean parameter: ghauri states nothing is injectable and gives up. This CRITICAL
# line is a legitimate clean outcome and must not be read as an error.
GHAURI_CLEAN = (
    "[12:00:09] [WARNING] heuristic (basic) test shows that GET parameter 'id' "
    "might not be injectable\n"
    "[12:00:10] [CRITICAL] all tested parameters do not appear to be injectable.\n"
)
# A connection failure against the target, in ghauri's real wording.
GHAURI_CONNECT_ERROR = (
    "[12:00:01] [CRITICAL] connection attempt to the target URL was refused by the peer. "
    "Ghauri is going to retry\n"
)


def _out(stdout: str = "", stderr: str = "", code: int = 0) -> CommandOutput:
    return CommandOutput(exit_code=code, stdout=stdout, stderr=stderr)


def _request() -> ScanRequest:
    return ScanRequest(
        scanner="ghauri",
        target="http://127.0.0.1:8098/?id=1",
        target_kind="url",
        allowed=("127.0.0.1",),
    )


def test_build_argv_is_a_vector_that_never_prompts_and_is_reproducible() -> None:
    argv = GhauriAdapter().build_argv("127.0.0.1", _request())
    assert isinstance(argv, list) and all(isinstance(token, str) for token in argv)
    assert argv[0] == "ghauri"
    assert "--batch" in argv and "--flush-session" in argv
    # The target URL stays one argument, never splittable into a flag.
    assert "http://127.0.0.1:8098/?id=1" in argv


def test_parser_reports_each_injectable_parameter_and_technique() -> None:
    findings = GhauriAdapter().parse(_out(GHAURI_STDOUT), "127.0.0.1", _request())
    assert len(findings) == 2
    for finding in findings:
        assert finding.severity is Severity.CRITICAL
        assert "CWE-89" in finding.cwe
        assert "id" in finding.title
    techniques = {evidence for finding in findings for evidence in finding.evidence}
    assert "technique=boolean-based blind" in techniques
    assert "technique=time-based blind" in techniques


def test_parser_strips_ansi_colour_from_a_real_ghauri_line() -> None:
    findings = GhauriAdapter().parse(_out(GHAURI_COLOURED), "127.0.0.1", _request())
    assert len(findings) == 1
    assert "id" in findings[0].title
    assert "technique=boolean-based blind" in findings[0].evidence


def test_parser_deduplicates_a_repeated_confirmation() -> None:
    doubled = GHAURI_STDOUT + GHAURI_STDOUT
    findings = GhauriAdapter().parse(_out(doubled), "127.0.0.1", _request())
    assert len(findings) == 2  # still one per (parameter, technique)


def test_a_clean_target_yields_no_findings_and_no_error() -> None:
    findings = GhauriAdapter().parse(_out(GHAURI_CLEAN), "127.0.0.1", _request())
    assert findings == []


def test_a_connection_error_without_findings_is_a_parse_error() -> None:
    with pytest.raises(ParseError):
        GhauriAdapter().parse(_out(GHAURI_CONNECT_ERROR), "127.0.0.1", _request())


def test_a_connection_error_alongside_findings_flags_partial_coverage() -> None:
    adapter = GhauriAdapter()
    findings = adapter.parse(_out(GHAURI_STDOUT + GHAURI_CONNECT_ERROR), "127.0.0.1", _request())
    assert findings  # the confirmed injections still stand
    assert adapter.coverage_loss(_out(GHAURI_STDOUT + GHAURI_CONNECT_ERROR), _request())
