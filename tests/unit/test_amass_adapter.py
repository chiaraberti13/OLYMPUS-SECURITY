"""Offline tests for the amass adapter (RED-1).

The inputs below are small, **synthetic but format-faithful** amass outputs (no
real target or data): the ``enum -passive -json`` JSON-line shape and the plain
one-name-per-line shape. They prove the parser extracts each discovered
subdomain, de-duplicates, defensively drops hosts that are not genuinely under
the scoped domain, and treats empty output as a clean zero result. This is
offline evidence only — the adapter stays ``adapter-ready`` until exercised
against recorded real amass output.
"""

from __future__ import annotations

from olympus.core.enums import Severity
from olympus.themis.adapters.amass import AmassAdapter
from olympus.themis.base import ParseError
from olympus.themis.model import ScanRequest
from olympus.themis.runner import CommandOutput

_DOMAIN = "example.com"

_JSON_LINES = "\n".join(
    [
        '{"name":"www.example.com","domain":"example.com"}',
        '{"name":"api.example.com","domain":"example.com"}',
        '{"name":"www.example.com","domain":"example.com"}',
        '{"name":"example.com.evil.net","domain":"evil.net"}',
        '{"name":"EXAMPLE.COM"}',
    ]
)

_BARE = "deep.sub.example.com\nmail.example.com\nnot-mine.other.org\n"


def _request() -> ScanRequest:
    return ScanRequest(scanner="amass", target=_DOMAIN, target_kind="domain", allowed=(_DOMAIN,))


def _parse(stdout: str, host: str = _DOMAIN) -> list:
    return AmassAdapter().parse(
        CommandOutput(exit_code=0, stdout=stdout, stderr=""), host, _request()
    )


def test_json_lines_extract_subdomains_dedup_and_label_info() -> None:
    findings = _parse(_JSON_LINES)
    hosts = [f.evidence[0] for f in findings]
    assert hosts == ["www.example.com", "api.example.com", "example.com"]
    assert hosts.count("www.example.com") == 1
    assert all(f.severity is Severity.INFO for f in findings)
    assert all(f.title.startswith("Subdomain discovered:") for f in findings)
    assert all("subdomain" in f.tags for f in findings)


def test_scope_gating_drops_lookalike_hosts() -> None:
    hosts = [f.evidence[0] for f in _parse(_JSON_LINES)]
    assert "example.com.evil.net" not in hosts


def test_bare_host_mode_is_parsed_and_scope_gated() -> None:
    hosts = [f.evidence[0] for f in _parse(_BARE)]
    assert hosts == ["deep.sub.example.com", "mail.example.com"]
    assert "not-mine.other.org" not in hosts


def test_empty_output_is_a_clean_zero_result_not_a_failure() -> None:
    assert _parse("   \n") == []


def test_malformed_lines_are_skipped_without_crashing() -> None:
    noisy = 'oops not json\n{"name":"good.example.com"}\n{"nope":1}\n'
    hosts = [f.evidence[0] for f in _parse(noisy)]
    assert hosts == ["good.example.com"]


def test_structurally_deep_line_hits_the_safety_guard() -> None:
    try:
        _parse("{" * 400 + "\n")
    except ParseError:
        return
    raise AssertionError("a structurally deep line must raise ParseError")


def test_build_argv_is_passive_and_carries_the_domain_atomically() -> None:
    argv = AmassAdapter().build_argv(_DOMAIN, _request())
    assert argv[0] == "amass"
    assert argv[1] == "enum" and "-passive" in argv
    assert "-d" in argv and _DOMAIN in argv
    assert all(" " not in token for token in argv)
