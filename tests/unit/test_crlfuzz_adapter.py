"""Parser tests for the crlfuzz adapter (REDK-4).

These are **synthetic, format-faithful** samples, not real captured output: the
grammar is taken from crlfuzz v1.4.1 source (``internal/runner/runner.go`` prints
``[VLN] <url>`` with the tag and URL wrapped in ANSI green by aurora). The adapter
is therefore ``adapter-ready``: offline-tested needs recorded real crlfuzz output,
live-tested needs an authorized CRLF-injection lab target. No network is touched.
"""

from __future__ import annotations

import pytest

from olympus.core.enums import Severity
from olympus.themis.adapters.crlfuzz import CrlfuzzAdapter
from olympus.themis.model import ScanRequest
from olympus.themis.runner import CommandOutput

pytestmark = pytest.mark.unit

# crlfuzz -u http://127.0.0.1:8097/?q=1 (stdout). Two vulnerable URLs; the tag and
# URL carry the ANSI green codes aurora wraps them in.
CRLFUZZ_STDOUT = (
    "[\x1b[32mVLN\x1b[0m] \x1b[32mhttp://127.0.0.1:8097/%0d%0aSet-Cookie:x=1?q=1\x1b[0m\n"
    "[\x1b[32mVLN\x1b[0m] \x1b[32mhttp://127.0.0.1:8097/%0d%0aLocation:evil?q=1\x1b[0m\n"
)
# A clean target: crlfuzz prints nothing on stdout.
CRLFUZZ_CLEAN = ""


def _out(stdout: str = "", stderr: str = "", code: int = 0) -> CommandOutput:
    return CommandOutput(exit_code=code, stdout=stdout, stderr=stderr)


def _request() -> ScanRequest:
    return ScanRequest(
        scanner="crlfuzz",
        target="http://127.0.0.1:8097/?q=1",
        target_kind="url",
        allowed=("127.0.0.1",),
    )


def test_build_argv_is_a_vector_with_the_url_as_a_single_token() -> None:
    argv = CrlfuzzAdapter().build_argv("127.0.0.1", _request())
    assert isinstance(argv, list) and all(isinstance(token, str) for token in argv)
    assert argv[0] == "crlfuzz" and "-u" in argv
    assert "http://127.0.0.1:8097/?q=1" in argv


def test_parser_reports_each_vulnerable_url_as_a_high_crlf_finding() -> None:
    findings = CrlfuzzAdapter().parse(_out(CRLFUZZ_STDOUT), "127.0.0.1", _request())
    assert len(findings) == 2
    for finding in findings:
        assert finding.severity is Severity.HIGH
        assert "CWE-93" in finding.cwe
    urls = {evidence for finding in findings for evidence in finding.evidence}
    assert "url=http://127.0.0.1:8097/%0d%0aSet-Cookie:x=1?q=1" in urls


def test_parser_deduplicates_a_repeated_vulnerable_url() -> None:
    findings = CrlfuzzAdapter().parse(
        _out(CRLFUZZ_STDOUT + CRLFUZZ_STDOUT), "127.0.0.1", _request()
    )
    assert len(findings) == 2


def test_a_clean_target_yields_no_findings() -> None:
    assert CrlfuzzAdapter().parse(_out(CRLFUZZ_CLEAN), "127.0.0.1", _request()) == []


def test_untagged_lines_are_ignored() -> None:
    noise = "http://127.0.0.1:8097/?q=1\n[INF] scanning\nbanner line\n"
    assert CrlfuzzAdapter().parse(_out(noise), "127.0.0.1", _request()) == []
