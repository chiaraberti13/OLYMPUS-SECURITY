"""Offline tests for the subfinder adapter (RED-1).

The inputs below are small, **synthetic but format-faithful** subfinder outputs
(no real target or data): the ``-oJ`` JSON-line shape and the legacy bare-host
shape. They prove the parser extracts each discovered subdomain, de-duplicates,
defensively drops hosts that are not genuinely under the scoped domain, and
rejects empty output. This is offline evidence only — the adapter stays
``adapter-ready`` until exercised against recorded real subfinder output.
"""

from __future__ import annotations

from olympus.core.enums import Severity
from olympus.themis.adapters.subfinder import SubfinderAdapter
from olympus.themis.base import ParseError
from olympus.themis.model import ScanRequest
from olympus.themis.runner import CommandOutput

_DOMAIN = "example.com"

# `-silent -oJ`: one JSON object per discovered host. The last line repeats an
# earlier host (de-dup) and carries a scope look-alike that must be dropped.
_JSON_LINES = "\n".join(
    [
        '{"host":"www.example.com","source":"crtsh"}',
        '{"host":"api.example.com","input":"example.com","source":"alienvault"}',
        '{"host":"www.example.com","source":"dnsdumpster"}',
        '{"host":"example.com.evil.net","source":"hostile"}',
        '{"host":"EXAMPLE.COM","source":"self"}',
    ]
)

# Legacy `-silent` without `-oJ`: a bare hostname per line.
_BARE = "deep.sub.example.com\nmail.example.com\nnot-mine.other.org\n"


def _request() -> ScanRequest:
    return ScanRequest(
        scanner="subfinder", target=_DOMAIN, target_kind="domain", allowed=(_DOMAIN,)
    )


def _parse(stdout: str, host: str = _DOMAIN) -> list:
    return SubfinderAdapter().parse(
        CommandOutput(exit_code=0, stdout=stdout, stderr=""), host, _request()
    )


def test_json_lines_extract_subdomains_dedup_and_label_info() -> None:
    findings = _parse(_JSON_LINES)
    hosts = [f.evidence[0] for f in findings]
    assert hosts == ["www.example.com", "api.example.com", "example.com"]
    # The repeated host appears once; every finding is an INFO disclosure.
    assert hosts.count("www.example.com") == 1
    assert all(f.severity is Severity.INFO for f in findings)
    assert all(f.title.startswith("Subdomain discovered:") for f in findings)
    assert all("subdomain" in f.tags for f in findings)


def test_scope_gating_drops_lookalike_hosts() -> None:
    # "example.com.evil.net" is NOT under example.com and must never be reported,
    # even though a public source returned it for the query.
    hosts = [f.evidence[0] for f in _parse(_JSON_LINES)]
    assert "example.com.evil.net" not in hosts


def test_bare_host_mode_is_parsed_and_scope_gated() -> None:
    hosts = [f.evidence[0] for f in _parse(_BARE)]
    assert hosts == ["deep.sub.example.com", "mail.example.com"]
    assert "not-mine.other.org" not in hosts


def test_empty_output_is_a_clean_zero_result_not_a_failure() -> None:
    # subfinder prints nothing for a domain with no passive footprint; on a
    # successful run that is zero findings, never a parse failure.
    assert _parse("   \n") == []


def test_malformed_lines_are_skipped_without_crashing() -> None:
    noisy = 'oops not json\n{"host":"good.example.com"}\n{"nope":1}\n'
    hosts = [f.evidence[0] for f in _parse(noisy)]
    assert hosts == ["good.example.com"]


def test_structurally_deep_line_hits_the_safety_guard() -> None:
    # A depth-bomb line trips the shared JSON-depth guard (hostile input is
    # rejected loudly, never silently parsed).
    try:
        _parse("{" * 400 + "\n")
    except ParseError:
        return
    raise AssertionError("a structurally deep line must raise ParseError")


def test_build_argv_is_passive_and_carries_the_domain_atomically() -> None:
    argv = SubfinderAdapter().build_argv(_DOMAIN, _request())
    assert argv[0] == "subfinder"
    assert "-d" in argv and _DOMAIN in argv
    # Passive discovery flags; the domain is one whole token, never a shell string.
    assert "-silent" in argv and "-oJ" in argv
    assert all(" " not in token for token in argv)
