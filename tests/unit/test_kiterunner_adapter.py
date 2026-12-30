"""Parser and argv tests for the kiterunner adapter (REDK-4).

Synthetic, format-faithful samples, not real captured output: the grammar is the
``AppendBytes`` result line from kiterunner source at v1.0.2
(``// <METHOD> <STATUSCODE> <URL> ...`` with a ``[bytes,words,lines]`` triple).
The adapter is ``adapter-ready``; offline-tested needs recorded real output and a
live target. No network is touched here.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from olympus.core.enums import Severity
from olympus.themis.adapters.kiterunner import _WORDLIST, KiterunnerAdapter
from olympus.themis.model import ScanRequest
from olympus.themis.runner import CommandOutput

pytestmark = pytest.mark.unit

# Two discovered routes, text output (as AppendBytes renders them).
KITE_HITS = (
    "GET     200 [    1234,   56,    7] http://127.0.0.1/api/v1/users srcid1\n"
    "GET     403 [     120,    9,    2] http://127.0.0.1/admin srcid2\n"
)
# A colourised (pretty) line must parse identically after ANSI stripping.
KITE_COLOURED = "\x1b[32mGET     200 [    1234,   56,    7] http://127.0.0.1/health \x1b[0msrc\n"
# Noise kiterunner also prints to stdout: the scan-options table and a banner.
KITE_NOISE = (
    "| setting   | value              |\n| wordlists | [routes.txt]       |\nno results found\n"
)


def _out(stdout: str = "", stderr: str = "", code: int = 0) -> CommandOutput:
    return CommandOutput(exit_code=code, stdout=stdout, stderr=stderr)


def _request(target: str = "http://127.0.0.1") -> ScanRequest:
    return ScanRequest(
        scanner="kiterunner", target=target, target_kind="url", allowed=("127.0.0.1",)
    )


def test_the_governed_default_wordlist_ships_and_is_non_empty() -> None:
    assert _WORDLIST.is_file()
    routes = [r for r in _WORDLIST.read_text(encoding="utf-8").splitlines() if r.strip()]
    assert len(routes) >= 10
    assert all(r.startswith("/") for r in routes)


def test_build_argv_runs_brute_mode_with_the_bundled_wordlist() -> None:
    argv = KiterunnerAdapter().build_argv("127.0.0.1", _request())
    assert argv[0:2] == ["kiterunner", "brute"]
    assert argv[2] == "http://127.0.0.1"  # single atomic target token
    assert argv[argv.index("-w") + 1] == str(_WORDLIST)
    assert "-o" in argv and argv[argv.index("-o") + 1] == "text"


def test_build_argv_adds_a_scheme_for_a_bare_host() -> None:
    argv = KiterunnerAdapter().build_argv("127.0.0.1", _request(target="127.0.0.1"))
    assert argv[2] == "http://127.0.0.1"


def test_parser_reports_one_low_finding_per_route() -> None:
    findings = KiterunnerAdapter().parse(_out(KITE_HITS), "127.0.0.1", _request())
    assert len(findings) == 2
    assert all(f.severity is Severity.LOW for f in findings)
    first = findings[0]
    assert any("status=200" in e for e in first.evidence)
    assert any("url=http://127.0.0.1/api/v1/users" in e for e in first.evidence)


def test_parser_strips_colour_before_matching() -> None:
    findings = KiterunnerAdapter().parse(_out(KITE_COLOURED), "127.0.0.1", _request())
    assert len(findings) == 1
    assert any("url=http://127.0.0.1/health" in e for e in findings[0].evidence)


def test_parser_ignores_option_tables_and_banners() -> None:
    assert KiterunnerAdapter().parse(_out(KITE_NOISE), "127.0.0.1", _request()) == []


def test_parser_deduplicates_repeated_method_and_url() -> None:
    doubled = (
        KITE_HITS + "GET     200 [    1234,   56,    7] http://127.0.0.1/api/v1/users srcidX\n"
    )
    findings = KiterunnerAdapter().parse(_out(doubled), "127.0.0.1", _request())
    assert len(findings) == 2  # the repeat collapses


def test_a_clean_target_yields_no_findings() -> None:
    assert KiterunnerAdapter().parse(_out(""), "127.0.0.1", _request()) == []
    assert not Path("/nonexistent-should-not-be-touched").exists()
