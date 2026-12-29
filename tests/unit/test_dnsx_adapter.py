"""Offline tests for the dnsx adapter (RED-1).

The inputs below are small, **synthetic but format-faithful** dnsx outputs (no
real target or data): the ``-json`` object-per-name shape carrying A/AAAA/CNAME
records, and the plain ``host [addr]`` shape. They prove the parser extracts
each resolved name with its addresses, de-duplicates, defensively drops names
that are not genuinely under the scoped host, and treats empty output as a clean
zero result. This is offline evidence only — the adapter stays ``adapter-ready``
until exercised against recorded real dnsx output.
"""

from __future__ import annotations

from olympus.core.enums import Severity
from olympus.themis.adapters.dnsx import DnsxAdapter
from olympus.themis.base import ParseError
from olympus.themis.model import ScanRequest
from olympus.themis.runner import CommandOutput

_DOMAIN = "example.com"

_JSON_LINES = "\n".join(
    [
        '{"host":"www.example.com","a":["192.0.2.10"],"aaaa":["2001:db8::1"]}',
        '{"host":"api.example.com","a":["192.0.2.20"],"cname":["lb.example.com"]}',
        '{"host":"www.example.com","a":["192.0.2.10"]}',
        '{"host":"example.com.evil.net","a":["203.0.113.9"]}',
    ]
)

_PLAIN = "deep.sub.example.com [192.0.2.30]\nmail.example.com\nnot-mine.other.org [203.0.113.1]\n"


def _request() -> ScanRequest:
    return ScanRequest(scanner="dnsx", target=_DOMAIN, target_kind="domain", allowed=(_DOMAIN,))


def _parse(stdout: str, host: str = _DOMAIN) -> list:
    return DnsxAdapter().parse(
        CommandOutput(exit_code=0, stdout=stdout, stderr=""), host, _request()
    )


def test_json_lines_extract_names_with_addresses_dedup_and_label_info() -> None:
    findings = _parse(_JSON_LINES)
    names = [f.evidence[0] for f in findings]
    assert names == ["www.example.com", "api.example.com"]
    # Resolved addresses are carried as evidence after the name.
    assert "192.0.2.10" in findings[0].evidence and "2001:db8::1" in findings[0].evidence
    assert "lb.example.com" in findings[1].evidence
    assert all(f.severity is Severity.INFO for f in findings)
    assert all(f.title.startswith("DNS resolution:") for f in findings)
    assert all("dns" in f.tags for f in findings)


def test_scope_gating_drops_lookalike_names() -> None:
    names = [f.evidence[0] for f in _parse(_JSON_LINES)]
    assert "example.com.evil.net" not in names


def test_plain_mode_is_parsed_and_scope_gated() -> None:
    findings = _parse(_PLAIN)
    names = [f.evidence[0] for f in findings]
    assert names == ["deep.sub.example.com", "mail.example.com"]
    assert "not-mine.other.org" not in names
    assert "192.0.2.30" in findings[0].evidence


def test_empty_output_is_a_clean_zero_result_not_a_failure() -> None:
    assert _parse("   \n") == []


def test_malformed_lines_are_skipped_without_crashing() -> None:
    noisy = 'oops not json\n{"host":"good.example.com","a":["192.0.2.99"]}\n{"nope":1}\n'
    names = [f.evidence[0] for f in _parse(noisy)]
    assert names == ["good.example.com"]


def test_structurally_deep_line_hits_the_safety_guard() -> None:
    try:
        _parse("{" * 400 + "\n")
    except ParseError:
        return
    raise AssertionError("a structurally deep line must raise ParseError")


def test_build_argv_carries_the_host_atomically() -> None:
    argv = DnsxAdapter().build_argv(_DOMAIN, _request())
    assert argv[0] == "dnsx"
    assert "-d" in argv and _DOMAIN in argv
    assert "-json" in argv and "-silent" in argv
    assert all(" " not in token for token in argv)
