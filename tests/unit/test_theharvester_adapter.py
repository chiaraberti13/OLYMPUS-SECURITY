"""Offline tests for the theHarvester adapter (RED-1).

The report below is a small, **synthetic but format-faithful** theHarvester
stdout report (no real target or data): an e-mail section and a host section,
including a scope look-alike and an out-of-scope e-mail that must be dropped.
This is offline evidence only — the adapter stays ``adapter-ready`` until
exercised against recorded real theHarvester output.
"""

from __future__ import annotations

from olympus.core.enums import Severity
from olympus.themis.adapters.theharvester import TheharvesterAdapter
from olympus.themis.base import ParseError
from olympus.themis.model import ScanRequest
from olympus.themis.runner import CommandOutput

_DOMAIN = "example.com"

_REPORT = """[*] Target: example.com

[*] Searching ...

[*] Emails found: 3
----------------------
admin@example.com
info@sub.example.com
attacker@evil.net

[*] Hosts found: 4
---------------------
www.example.com:93.184.216.34
mail.example.com
www.example.com
lookalike.example.com.evil.net
"""


def _request() -> ScanRequest:
    return ScanRequest(
        scanner="theharvester", target=_DOMAIN, target_kind="domain", allowed=(_DOMAIN,)
    )


def _parse(stdout: str, host: str = _DOMAIN) -> list:
    return TheharvesterAdapter().parse(
        CommandOutput(exit_code=0, stdout=stdout, stderr=""), host, _request()
    )


def test_hosts_and_emails_are_extracted_scope_gated_and_labelled_info() -> None:
    findings = _parse(_REPORT)
    evidence = [f.evidence[0] for f in findings]
    # In-scope hosts (de-duplicated, ip suffix stripped) and in-scope e-mails only.
    assert "www.example.com" in evidence
    assert "mail.example.com" in evidence
    assert "admin@example.com" in evidence
    assert "info@sub.example.com" in evidence
    assert evidence.count("www.example.com") == 1
    assert all(f.severity is Severity.INFO for f in findings)


def test_out_of_scope_results_are_dropped() -> None:
    evidence = [f.evidence[0] for f in _parse(_REPORT)]
    # A host that merely contains the domain as a prefix is not under it.
    assert "lookalike.example.com.evil.net" not in evidence
    # An e-mail whose domain is not in scope must never be reported.
    assert "attacker@evil.net" not in evidence


def test_email_and_host_findings_carry_distinct_tags() -> None:
    by_evidence = {f.evidence[0]: f for f in _parse(_REPORT)}
    assert "email" in by_evidence["admin@example.com"].tags
    assert "subdomain" in by_evidence["www.example.com"].tags


def test_empty_output_is_an_error_not_a_clean_read() -> None:
    try:
        _parse("   \n")
    except ParseError:
        return
    raise AssertionError("empty theHarvester output must raise ParseError")


def test_text_outside_sections_is_ignored() -> None:
    noise = "[*] Target: example.com\nrandom banner line\n[*] ASNS found: 0\n--------\n"
    assert _parse(noise) == []


def test_build_argv_is_passive_and_carries_the_domain_atomically() -> None:
    argv = TheharvesterAdapter().build_argv(_DOMAIN, _request())
    assert argv[0] == "theHarvester"
    assert "-d" in argv and _DOMAIN in argv
    assert "-b" in argv  # passive sources are pinned
    assert all(" " not in token for token in argv)
