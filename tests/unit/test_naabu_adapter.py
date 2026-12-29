"""Offline tests for the naabu adapter (RED-1).

The inputs below are small, **synthetic but format-faithful** naabu outputs (no
real target or data): the ``-json`` object-per-port shape and the plain
``host:port`` shape. They prove the parser extracts each open port,
de-duplicates, rejects out-of-range ports, defensively drops results whose
hostname is not under the scoped host, and treats empty output as a clean zero
result. This is offline evidence only — the adapter stays ``adapter-ready``
until exercised against recorded real naabu output.
"""

from __future__ import annotations

from olympus.core.enums import Severity
from olympus.themis.adapters.naabu import NaabuAdapter
from olympus.themis.base import ParseError
from olympus.themis.model import ScanRequest
from olympus.themis.runner import CommandOutput

_HOST = "example.com"

_JSON_LINES = "\n".join(
    [
        '{"ip":"192.0.2.10","port":80,"host":"example.com"}',
        '{"ip":"192.0.2.10","port":443,"host":"www.example.com"}',
        '{"ip":"192.0.2.10","port":80,"host":"example.com"}',
        '{"ip":"203.0.113.9","port":22,"host":"example.com.evil.net"}',
        '{"ip":"192.0.2.10","port":70000,"host":"example.com"}',
    ]
)

_PLAIN = "example.com:8080\nwww.example.com:3000\nnot-mine.other.org:9999\n"


def _request() -> ScanRequest:
    return ScanRequest(scanner="naabu", target=_HOST, target_kind="host", allowed=(_HOST,))


def _parse(stdout: str, host: str = _HOST) -> list:
    return NaabuAdapter().parse(
        CommandOutput(exit_code=0, stdout=stdout, stderr=""), host, _request()
    )


def test_json_lines_extract_ports_dedup_and_label_info() -> None:
    findings = _parse(_JSON_LINES)
    ports = [f.evidence[0] for f in findings]
    assert ports == ["example.com:80", "www.example.com:443"]
    assert all(f.severity is Severity.INFO for f in findings)
    assert all(f.title.startswith("Open port:") for f in findings)
    assert all("port" in f.tags for f in findings)


def test_out_of_range_port_is_rejected() -> None:
    ports = [f.evidence[0] for f in _parse(_JSON_LINES)]
    assert not any(p.endswith(":70000") for p in ports)


def test_scope_gating_drops_lookalike_hosts() -> None:
    ports = [f.evidence[0] for f in _parse(_JSON_LINES)]
    assert not any("evil.net" in p for p in ports)


def test_plain_mode_is_parsed_and_scope_gated() -> None:
    ports = [f.evidence[0] for f in _parse(_PLAIN)]
    assert ports == ["example.com:8080", "www.example.com:3000"]
    assert not any("other.org" in p for p in ports)


def test_empty_output_is_a_clean_zero_result_not_a_failure() -> None:
    assert _parse("   \n") == []


def test_malformed_lines_are_skipped_without_crashing() -> None:
    noisy = 'oops not json\n{"ip":"192.0.2.10","port":25,"host":"example.com"}\n{"nope":1}\n'
    ports = [f.evidence[0] for f in _parse(noisy)]
    assert ports == ["example.com:25"]


def test_structurally_deep_line_hits_the_safety_guard() -> None:
    try:
        _parse("{" * 400 + "\n")
    except ParseError:
        return
    raise AssertionError("a structurally deep line must raise ParseError")


def test_build_argv_carries_the_host_atomically() -> None:
    argv = NaabuAdapter().build_argv(_HOST, _request())
    assert argv[0] == "naabu"
    assert "-host" in argv and _HOST in argv
    assert "-json" in argv and "-silent" in argv
    assert all(" " not in token for token in argv)
