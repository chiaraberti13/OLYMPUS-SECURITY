"""Parser and request-file contract tests for the SSRFmap adapter (REDK-4).

These are **synthetic, format-faithful** samples, not real captured output: the
grammar is taken from SSRFmap source (``modules/*.py`` wrap a successful effect's
label in ANSI green under the ``[LEVEL]:message`` log format). The adapter is
``adapter-ready``: offline-tested needs recorded real SSRFmap output, live-tested
needs an authorized SSRF lab target. No network is touched here.

They also cover the new request-file mechanism on the shared adapter base: a
``uses_request_file`` adapter materializes its request into a readable temp file
that the runner cleans up.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from olympus.core.enums import Severity
from olympus.themis.adapters.ssrfmap import SsrfmapAdapter
from olympus.themis.model import ScanRequest
from olympus.themis.runner import CommandOutput

pytestmark = pytest.mark.unit

# SSRFmap portscan module output: the open-port confirmation wraps "open" in green.
SSRFMAP_PORTSCAN = (
    "[INFO]:Module 'portscan' launched !\n"
    "[INFO]:  127.0.0.1    80  \x1b[32mopen     \x1b[0m\n"
    "[INFO]:  127.0.0.1   443  \x1b[32mopen     \x1b[0m\n"
)
# A file-read effect and a command effect from other modules.
SSRFMAP_READ = "[INFO]:\x1b[32mReading file\x1b[0m : file:///etc/passwd\n"
SSRFMAP_CMD = "[INFO]:\x1b[32mCommand\x1b[0m : id\n"
# The Redis module wraps a *retrieved credential value* in green (dynamic, not a
# known label): it must be reported as SSRF but its value must never be echoed.
SSRFMAP_DYNAMIC_GREEN = "[INFO]:cred is \x1b[32msuper-secret-value\x1b[0m\n"
# A clean target: no green success marker anywhere.
SSRFMAP_CLEAN = "[INFO]:Module 'portscan' launched !\n[INFO]:nothing reachable\n"


def _out(stdout: str = "", stderr: str = "", code: int = 0) -> CommandOutput:
    return CommandOutput(exit_code=code, stdout=stdout, stderr=stderr)


def _request(
    target: str = "http://127.0.0.1/?id=1", request_file: str | None = None
) -> ScanRequest:
    return ScanRequest(
        scanner="ssrfmap",
        target=target,
        target_kind="url",
        allowed=("127.0.0.1",),
        request_file=request_file,
    )


def test_adapter_declares_the_request_file_capability() -> None:
    assert SsrfmapAdapter().uses_request_file is True


def test_build_request_file_is_a_raw_http_request_carrying_the_host() -> None:
    body = SsrfmapAdapter().build_request_file("127.0.0.1", _request())
    assert body.startswith("GET /?id=1 HTTP/1.1\r\n")
    assert "Host: 127.0.0.1" in body
    assert "\r\n\r\n" in body  # headers terminated by a blank line


def test_build_argv_requires_a_materialized_request_file() -> None:
    with pytest.raises(ValueError, match="request_file"):
        SsrfmapAdapter().build_argv("127.0.0.1", _request(request_file=None))


def test_build_argv_derives_the_inject_param_and_references_the_file() -> None:
    argv = SsrfmapAdapter().build_argv(
        "127.0.0.1",
        _request(request_file="/tmp/x/request.txt"),  # noqa: S108
    )
    assert argv[0] == "ssrfmap"
    assert "-r" in argv and "/tmp/x/request.txt" in argv  # noqa: S108
    assert argv[argv.index("-p") + 1] == "id"
    assert "-m" in argv


def test_build_argv_rejects_a_url_without_a_query_parameter() -> None:
    with pytest.raises(ValueError, match="query parameter"):
        SsrfmapAdapter().build_argv(
            "127.0.0.1",
            _request(target="http://127.0.0.1/", request_file="/tmp/x/r.txt"),  # noqa: S108
        )


def test_parser_reports_portscan_reachability_as_one_ssrf_finding() -> None:
    findings = SsrfmapAdapter().parse(_out(SSRFMAP_PORTSCAN), "127.0.0.1", _request())
    assert len(findings) == 1  # two open ports coalesce into one SSRF effect
    assert findings[0].severity is Severity.HIGH
    assert "CWE-918" in findings[0].cwe
    assert any("port scan" in e for e in findings[0].evidence)


def test_parser_marks_command_execution_critical() -> None:
    findings = SsrfmapAdapter().parse(_out(SSRFMAP_CMD), "127.0.0.1", _request())
    assert len(findings) == 1
    assert findings[0].severity is Severity.CRITICAL


def test_parser_reports_distinct_effects_separately() -> None:
    findings = SsrfmapAdapter().parse(
        _out(SSRFMAP_PORTSCAN + SSRFMAP_READ + SSRFMAP_CMD), "127.0.0.1", _request()
    )
    effects = {e for f in findings for e in f.evidence if e.startswith("effect=")}
    assert len(effects) == 3


def test_parser_never_echoes_a_retrieved_secret_value() -> None:
    findings = SsrfmapAdapter().parse(_out(SSRFMAP_DYNAMIC_GREEN), "127.0.0.1", _request())
    assert len(findings) == 1  # still reported as confirmed SSRF
    blob = " ".join(findings[0].evidence) + findings[0].description
    assert "super-secret-value" not in blob


def test_a_clean_target_yields_no_findings() -> None:
    assert SsrfmapAdapter().parse(_out(SSRFMAP_CLEAN), "127.0.0.1", _request()) == []


def test_materialize_request_file_writes_a_readable_file_the_caller_removes() -> None:
    adapter = SsrfmapAdapter()
    workdir, path = adapter._materialize_request_file("127.0.0.1", _request())
    try:
        file_path = Path(path)
        assert file_path.is_file()
        assert "Host: 127.0.0.1" in file_path.read_text(encoding="utf-8")
        # Readable and traversable by the unprivileged sandbox user.
        assert (file_path.stat().st_mode & 0o044) == 0o044
        assert (Path(workdir).stat().st_mode & 0o055) == 0o055
    finally:
        import shutil

        shutil.rmtree(workdir, ignore_errors=True)
    assert not Path(workdir).exists()
