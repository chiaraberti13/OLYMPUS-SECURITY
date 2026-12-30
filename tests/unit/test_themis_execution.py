"""Tests for the THEMIS native scanner execution layer.

Adapter parsers are tested against REAL captured native output (fixtures below
were produced by running the tools against a local lab target). Orchestration,
scope/SSRF, the runner, config, and the registry are tested directly. No mock
is used as evidence of end-to-end functionality — that lives in
``docs/themis-execution-evidence.md``.
"""

from __future__ import annotations

import json
import re
import stat
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from xml.sax.saxutils import quoteattr

import pytest
from hypothesis import given
from hypothesis import strategies as st
from typer.testing import CliRunner

from olympus.cli import app
from olympus.core.enums import Severity
from olympus.core.execution import (
    AuthorizationRequiredError,
    CancellationRequested,
    CancellationToken,
)
from olympus.core.models import EngagementScope
from olympus.core.signing import generate_keypair
from olympus.engagements.manifest import EngagementManifest, SignedEngagementManifest
from olympus.themis.adapters.nikto import NiktoAdapter
from olympus.themis.adapters.nmap import (
    MAX_NMAP_XML_BYTES,
    MAX_NMAP_XML_ELEMENTS,
    NmapAdapter,
)
from olympus.themis.adapters.sqlmap import SqlmapAdapter
from olympus.themis.adapters.testssl import TestsslAdapter
from olympus.themis.adapters.wafw00f import Wafw00fAdapter
from olympus.themis.adapters.whatweb import WhatwebAdapter
from olympus.themis.application import (
    ThemisApplicationService,
    ThemisRunRequest,
    ThemisScopeError,
    load_scope,
)
from olympus.themis.base import NotAuthorizedError, ParseError, ScannerAdapter, _evidence
from olympus.themis.model import ScanRequest, ScanResult
from olympus.themis.runner import (
    CommandError,
    CommandOutput,
    CommandOutputLimit,
    CommandTimeout,
    run_command,
)
from olympus.themis.sandbox import SandboxError
from olympus.themis.scope import (
    OutOfScopeError,
    SsrfBlockedError,
    TargetValidationError,
    ensure_allowed,
    host_of,
    resolve_and_validate,
)
from olympus.themis.states import ExecutionState

runner = CliRunner()

# --- real captured fixtures (trimmed) ------------------------------------- #
NMAP_XML = (
    '<?xml version="1.0"?><nmaprun><host><status state="up"/>'
    '<address addr="127.0.0.1" addrtype="ipv4"/>'
    '<ports><port protocol="tcp" portid="8000"><state state="open"/>'
    '<service name="http" product="Apache httpd" version="2.4.29"/></port>'
    '<port protocol="tcp" portid="23"><state state="open"/>'
    '<service name="telnet"/></port></ports></host></nmaprun>'
)
NIKTO_TXT = (
    "+ Target IP:          127.0.0.1\n"
    "+ Server: Apache/2.4.29 (Ubuntu)\n"
    "+ The anti-clickjacking X-Frame-Options header is not present.\n"
    "+ OSVDB-1201: /cgi/cgiproc?: It may be possible to crash ...\n"
    "+ 6544 items checked: 0 error(s) and 2 item(s) reported on remote host\n"
)
WAFW00F_JSON = '[{"detected": true, "firewall": "Cloudflare", "url": "http://x"}]'
WAFW00F_NONE = '[{"detected": false, "firewall": "None", "url": "http://x"}]'
SQLMAP_VULN = "[INFO] GET parameter 'id' is vulnerable. Do you want to keep testing?"
SQLMAP_SAFE = "[WARNING] GET parameter 'id' does not seem to be injectable"
TESTSSL_JSON = '[{"id":"BEAST","severity":"LOW","finding":"VULNERABLE (CVE-2011-3389)"}]'
# whatweb --color=never: one fingerprint line per target.
WHATWEB_LINE = (
    "http://127.0.0.1:8000 [200 OK] Apache[2.4.29], Country[RESERVED][ZZ], "
    "HTTPServer[Ubuntu Linux][Apache/2.4.29 (Ubuntu)], IP[127.0.0.1], "
    "Title[Directory listing for /]\n"
)
WHATWEB_NO_DETAIL = "http://127.0.0.1:8000 [200 OK] Country[RESERVED][ZZ], IP[127.0.0.1]\n"


def _out(stdout: str = "", stderr: str = "", code: int = 0) -> CommandOutput:
    return CommandOutput(exit_code=code, stdout=stdout, stderr=stderr)


def _req(**kw: object) -> ScanRequest:
    base: dict[str, object] = {"scanner": "x", "target": "127.0.0.1", "allowed": ("127.0.0.1",)}
    base.update(kw)
    return ScanRequest(**base)  # type: ignore[arg-type]


def _service(adapter: ScannerAdapter) -> ThemisApplicationService:
    """Unit-test seam: kernel isolation is covered by its own contract tests."""
    return ThemisApplicationService(lambda name: adapter, isolation_verifier=lambda: None)


# --- scope / SSRF ---------------------------------------------------------- #
def test_host_of_variants() -> None:
    assert host_of("url", "https://example.com/a") == "example.com"
    assert host_of("host", "Example.COM") == "example.com"
    with pytest.raises(TargetValidationError):
        host_of("host", "bad/host")


def test_scope_in_and_out() -> None:
    assert ensure_allowed("domain", "api.example.com", ("example.com",)) == "api.example.com"
    with pytest.raises(OutOfScopeError):
        ensure_allowed("domain", "evil.test", ("example.com",))


def test_scope_ssrf_guard_and_authorized_lab() -> None:
    with pytest.raises(SsrfBlockedError):
        ensure_allowed("host", "127.0.0.1", ("example.com",))
    # Explicitly authorized loopback lab target is intentional and allowed.
    assert ensure_allowed("host", "127.0.0.1", ("127.0.0.1",)) == "127.0.0.1"


def test_scope_checks_current_dns_addresses_and_strict_host_entries() -> None:
    with pytest.raises(OutOfScopeError):
        ensure_allowed(
            "domain",
            "api.example.com",
            ("example.com",),
            legacy_suffixes=False,
        )
    host = ensure_allowed(
        "domain",
        "api.example.com",
        (),
        ("example.com",),
        legacy_suffixes=False,
    )
    with pytest.raises(SsrfBlockedError, match="resolves to non-global"):
        resolve_and_validate(
            host,
            allowed=(),
            resolver=lambda value: ("127.0.0.1",),
        )
    assert resolve_and_validate(
        host,
        allowed=(),
        allowed_cidrs=("127.0.0.0/8",),
        resolver=lambda value: ("127.0.0.1",),
    ) == ("127.0.0.1",)
    assert resolve_and_validate(
        "lab.example",
        allowed=(),
        allowed_cidrs=("10.20.0.0/16",),
        required_cidrs=("10.20.1.0/24",),
        resolver=lambda value: ("10.20.1.7",),
    ) == ("10.20.1.7",)
    with pytest.raises(SsrfBlockedError, match="outside the declared lab profile"):
        resolve_and_validate(
            "lab.example",
            allowed=(),
            allowed_cidrs=("10.20.0.0/16",),
            required_cidrs=("10.20.1.0/24",),
            resolver=lambda value: ("10.20.2.7",),
        )


def test_url_target_rejects_credentials_and_unsafe_scheme() -> None:
    with pytest.raises(TargetValidationError, match="userinfo"):
        host_of("url", "https://user:pass@example.com/")
    with pytest.raises(TargetValidationError, match="http or https"):
        host_of("url", "file:///etc/passwd")


# --- runner ---------------------------------------------------------------- #
@pytest.mark.posix_only
def test_runner_executes_real_process() -> None:
    out = run_command(["printf", "hello"], timeout=10)
    assert out.exit_code == 0
    assert "hello" in out.stdout


@pytest.mark.posix_only
def test_runner_timeout() -> None:
    with pytest.raises(CommandTimeout):
        run_command(["sleep", "5"], timeout=1)


def test_runner_missing_binary() -> None:
    with pytest.raises(CommandError):
        run_command(["definitely-not-a-real-binary-xyz"], timeout=5)


@pytest.mark.posix_only
def test_runner_caps_output_sanitizes_environment_and_cancels(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(CommandOutputLimit, match="byte limit"):
        run_command(
            [sys.executable, "-c", "print('x' * 10000)"],
            timeout=5,
            max_output_bytes=100,
        )
    monkeypatch.setenv("OLYMPUS_AEGIS_SECRET", "must-not-reach-child")
    environment = run_command(["env"], timeout=5)
    assert "OLYMPUS_AEGIS_SECRET" not in environment.stdout

    token = CancellationToken()
    token.cancel()
    with pytest.raises(CancellationRequested):
        run_command(["true"], timeout=5, cancellation=token)


# --- adapter parsers against real fixtures --------------------------------- #
def test_nmap_parser() -> None:
    findings = NmapAdapter().parse(_out(NMAP_XML), "127.0.0.1", _req())
    titles = [f.title for f in findings]
    assert any("8000" in t for t in titles)
    # Telnet (high-risk port) is elevated above INFO.
    telnet = next(f for f in findings if "23/tcp" in f.title)
    assert telnet.severity == Severity.MEDIUM


def test_nmap_parser_rejects_garbage() -> None:
    with pytest.raises(ParseError):
        NmapAdapter().parse(_out("not xml"), "127.0.0.1", _req())


@pytest.mark.parametrize("portid", [None, "not-a-port", "+80", "8_0", "80 ", "0", "65536"])
def test_nmap_parser_rejects_invalid_port_ids(portid: str | None) -> None:
    attribute = "" if portid is None else f' portid="{portid}"'
    xml = (
        "<nmaprun><host><ports><port"
        f'{attribute} protocol="tcp"><state state="open"/>'
        '<service name="http"/></port></ports></host></nmaprun>'
    )
    with pytest.raises(ParseError, match="port id"):
        NmapAdapter().parse(_out(xml), "127.0.0.1", _req())


@given(portid=st.text(max_size=128))
def test_nmap_parser_classifies_arbitrary_port_id_text(portid: str) -> None:
    xml = (
        "<nmaprun><host><ports><port"
        f' portid={quoteattr(portid)} protocol="tcp"><state state="open"/>'
        '<service name="http"/></port></ports></host></nmaprun>'
    )
    valid_port = portid.isascii() and portid.isdecimal() and 1 <= int(portid) <= 65_535
    if valid_port:
        findings = NmapAdapter().parse(_out(xml), "127.0.0.1", _req())
        assert len(findings) == 1
    else:
        with pytest.raises(ParseError):
            NmapAdapter().parse(_out(xml), "127.0.0.1", _req())


@pytest.mark.parametrize(
    "entity_declaration",
    ['<!ENTITY x "expanded">', '<!ENTITY x SYSTEM "file:///does-not-exist.xml">'],
)
def test_nmap_parser_rejects_entity_expansion(entity_declaration: str) -> None:
    payload = (
        f"<!DOCTYPE nmaprun [{entity_declaration}]>"
        '<nmaprun><host><ports><port portid="80" protocol="tcp">'
        '<state state="open"/><service name="&x;"/>'
        "</port></ports></host></nmaprun>"
    )
    with pytest.raises(ParseError, match="nmap XML unparseable"):
        NmapAdapter().parse(_out(payload), "127.0.0.1", _req())


def test_nmap_parser_rejects_oversized_xml_before_parsing() -> None:
    with pytest.raises(ParseError, match="byte limit"):
        NmapAdapter().parse(_out(" " * (MAX_NMAP_XML_BYTES + 1)), "127.0.0.1", _req())


def test_nmap_parser_rejects_excessive_xml_depth() -> None:
    nested = "<a>" * 65 + "</a>" * 65
    with pytest.raises(ParseError, match="depth limit"):
        NmapAdapter().parse(_out(nested), "127.0.0.1", _req())


def test_nmap_parser_rejects_excessive_xml_element_count() -> None:
    siblings = "<a/>" * MAX_NMAP_XML_ELEMENTS
    with pytest.raises(ParseError, match="element limit"):
        NmapAdapter().parse(_out(f"<root>{siblings}</root>"), "127.0.0.1", _req())


def test_nikto_parser_skips_metadata() -> None:
    findings = NiktoAdapter().parse(_out(NIKTO_TXT), "127.0.0.1", _req())
    titles = " ".join(f.title for f in findings)
    assert "X-Frame-Options" in titles
    assert "OSVDB-1201" in titles
    assert "Target IP" not in titles and "items checked" not in titles


def test_wafw00f_parser_detected_and_none() -> None:
    assert Wafw00fAdapter().parse(_out(WAFW00F_JSON), "x", _req())
    assert Wafw00fAdapter().parse(_out(WAFW00F_NONE), "x", _req()) == []


def test_sqlmap_parser_vuln_vs_safe() -> None:
    vuln = SqlmapAdapter().parse(_out(SQLMAP_VULN), "x", _req())
    assert vuln and vuln[0].severity == Severity.CRITICAL
    assert SqlmapAdapter().parse(_out(SQLMAP_SAFE), "x", _req()) == []


def test_sqlmap_connection_error_with_no_finding_is_failed_not_clean() -> None:
    # A CRITICAL connection error means sqlmap never tested the target, so zero
    # findings must not read as "no SQL injection" (TOOLS-4.4).
    out = "[12:00:00] [CRITICAL] unable to connect to the target URL\n"
    with pytest.raises(ParseError, match=r"not conclusively tested|not a clean result"):
        SqlmapAdapter().parse(_out(out), "x", _req())


def test_sqlmap_not_injectable_critical_stays_a_clean_result() -> None:
    # sqlmap logs the clean "not injectable" outcome at CRITICAL too; it must NOT
    # be mistaken for a scan error (no false failure).
    out = "[12:00:00] [CRITICAL] all tested parameters do not appear to be injectable\n"
    adapter = SqlmapAdapter()
    assert adapter.parse(_out(out), "x", _req()) == []
    assert adapter.coverage_loss(_out(out), _req()) is None


def test_sqlmap_connection_error_with_a_finding_is_partial() -> None:
    out = (
        "[INFO] GET parameter 'id' is vulnerable.\n"
        "[12:00:05] [CRITICAL] connection timed out to the target URL\n"
    )
    adapter = SqlmapAdapter()
    findings = adapter.parse(_out(out), "x", _req())
    assert len(findings) == 1
    assert adapter.coverage_loss(_out(out), _req()) is not None


def test_nikto_clean_scan_is_not_partial() -> None:
    # NIKTO_TXT ends with "0 error(s)" and no early termination: trustworthy.
    adapter = NiktoAdapter()
    adapter.parse(_out(NIKTO_TXT), "127.0.0.1", _req())
    assert adapter.coverage_loss(_out(NIKTO_TXT), _req()) is None


def test_nikto_request_errors_make_the_run_partial() -> None:
    out = (
        "+ The anti-clickjacking X-Frame-Options header is not present.\n"
        "+ 6544 items checked: 3 error(s) and 1 item(s) reported on remote host\n"
    )
    adapter = NiktoAdapter()
    adapter.parse(_out(out), "127.0.0.1", _req())
    reason = adapter.coverage_loss(_out(out), _req())
    assert reason is not None
    assert "3 request error(s)" in reason


def test_nikto_early_termination_makes_the_run_partial() -> None:
    out = (
        "+ /admin/: Admin login page found.\n"
        "+ Scan terminated:  20 error(s) and 1 item(s) reported on remote host\n"
    )
    adapter = NiktoAdapter()
    adapter.parse(_out(out), "127.0.0.1", _req())
    assert adapter.coverage_loss(_out(out), _req()) is not None


def test_testssl_parser() -> None:
    findings = TestsslAdapter().parse(_out(TESTSSL_JSON), "x", _req())
    assert findings and findings[0].severity == Severity.LOW


def test_testssl_parser_reads_the_report_from_stderr() -> None:
    # A live run writes the JSON report to stderr (stdout carries progress); the
    # parser must read it there, not only from stdout.
    findings = TestsslAdapter().parse(
        _out(stdout="Start 2026...\n", stderr=TESTSSL_JSON), "x", _req()
    )
    assert findings and findings[0].severity == Severity.LOW


def test_testssl_parser_tolerates_text_after_the_json_array() -> None:
    # testssl can print a human line after the array; decoding must ignore it.
    noisy = TESTSSL_JSON + "\nDone 2026-01-01 00:00:00\n"
    assert TestsslAdapter().parse(_out(stderr=noisy), "x", _req())


def test_nikto_uses_the_url_port_and_adds_ssl_for_https() -> None:
    http = NiktoAdapter().build_argv("h", _req(target="http://h:8080/", target_kind="url"))
    assert "8080" in http and "-ssl" not in http
    https = NiktoAdapter().build_argv("h", _req(target="https://h:8443/", target_kind="url"))
    assert "8443" in https and "-ssl" in https


def test_nikto_parser_skips_request_count_and_host_summary_lines() -> None:
    out = (
        "+ The X-Content-Type-Options header is not set.\n"
        "+ 8231 requests: 0 error(s) and 13 item(s) reported on the remote host\n"
        "+ 1 host(s) tested\n"
    )
    titles = " ".join(f.title for f in NiktoAdapter().parse(_out(out), "h", _req()))
    assert "X-Content-Type-Options" in titles
    assert "requests:" not in titles and "host(s) tested" not in titles


def test_whatweb_argv_does_not_silence_the_fingerprint_line() -> None:
    # --quiet suppresses whatweb's own fingerprint line, so a live run would parse
    # to nothing; the command must never pass it.
    argv = WhatwebAdapter().build_argv("h", _req(target="http://h/", target_kind="url"))
    assert "--quiet" not in argv and "--color=never" in argv


def test_whatweb_parser_keeps_only_interesting_plugins() -> None:
    findings = WhatwebAdapter().parse(_out(WHATWEB_LINE), "127.0.0.1", _req())
    titles = " ".join(f.title for f in findings)
    assert "Apache (2.4.29)" in titles
    assert "HTTPServer (Ubuntu Linux)" in titles
    # Noise plugins carry no security signal and must not become findings.
    assert "Country" not in titles and "Title" not in titles and "IP (" not in titles
    assert all(f.severity == Severity.INFO for f in findings)


def test_whatweb_parser_ignores_plugins_without_a_detail() -> None:
    assert WhatwebAdapter().parse(_out(WHATWEB_NO_DETAIL), "127.0.0.1", _req()) == []


def test_whatweb_parser_rejects_output_without_a_fingerprint_line() -> None:
    """A silent engine must fail loudly, never report a clean target."""
    with pytest.raises(ParseError):
        WhatwebAdapter().parse(_out("whatweb: command not found\n"), "127.0.0.1", _req())


def test_whatweb_parser_reads_every_fingerprint_line_after_a_redirect() -> None:
    # whatweb prints one line per target; a redirect yields several. The final
    # page's fingerprint (here nginx) must not be lost by reading only the first
    # line, or a disclosing target could read as "no technology" (TOOLS-4.4).
    redirected = (
        "http://127.0.0.1:8000 [301 Moved Permanently] Country[RESERVED][ZZ], "
        "IP[127.0.0.1], RedirectLocation[https://127.0.0.1:8443/]\n"
        "https://127.0.0.1:8443 [200 OK] HTTPServer[nginx/1.25.3], nginx[1.25.3], "
        "Title[Home]\n"
    )
    titles = " ".join(
        f.title for f in WhatwebAdapter().parse(_out(redirected), "127.0.0.1", _req())
    )
    assert "HTTPServer (nginx/1.25.3)" in titles
    assert "nginx (1.25.3)" in titles


def test_whatweb_parser_deduplicates_a_plugin_repeated_across_lines() -> None:
    # The same server banner appears on both the redirect and the final page; it
    # must be reported once, not duplicated per line.
    repeated = (
        "http://127.0.0.1:8000 [301 Moved] Apache[2.4.29], IP[127.0.0.1]\n"
        "http://127.0.0.1:8000/home [200 OK] Apache[2.4.29], Title[Home]\n"
    )
    findings = WhatwebAdapter().parse(_out(repeated), "127.0.0.1", _req())
    apache = [f for f in findings if "Apache (2.4.29)" in f.title]
    assert len(apache) == 1


# --- base orchestration (explicit states) ---------------------------------- #
class _FakeAdapter(ScannerAdapter):
    name = "fake"
    binary = "true"  # exists on PATH, exits 0
    install = "n/a"

    def build_argv(self, host: str, request: ScanRequest) -> list[str]:
        return ["true"]

    def parse(self, output: CommandOutput, host: str, request: ScanRequest) -> list:  # type: ignore[type-arg]
        from olympus.core.enums import Source
        from olympus.core.models import Finding

        return [Finding(asset_id=self.asset_id(host), source=Source.THEMIS, title="live finding")]


def test_state_simulation_is_opt_in_only() -> None:
    result = _FakeAdapter().run(_req(scanner="fake", simulate=True))
    assert result.state is ExecutionState.SIMULATION
    assert "[SIMULATION]" in result.findings[0].title


def test_state_disabled_when_live_off() -> None:
    result = _FakeAdapter().run(_req(scanner="fake", authorized=True, live_enabled=False))
    assert result.state is ExecutionState.DISABLED
    assert result.findings == []


def test_state_unavailable_when_binary_missing() -> None:
    class _Missing(_FakeAdapter):
        binary = "definitely-not-a-real-binary-xyz"

    result = _Missing().run(_req(scanner="fake", authorized=True, live_enabled=True))
    assert result.state is ExecutionState.UNAVAILABLE
    assert result.dependency is not None
    assert result.findings == []


@pytest.mark.posix_only
def test_state_live_runs_real_process() -> None:
    result = _FakeAdapter().run(_req(scanner="fake", authorized=True, live_enabled=True))
    assert result.state is ExecutionState.LIVE
    assert result.findings and result.findings[0].title == "live finding"
    document = result.to_dict()
    assert document["schema_name"] == "olympus.themis-result"
    assert document["schema_version"] == "1.2.0"
    assert document["real_execution"] is True
    assert document["resolved_addresses"] == ["127.0.0.1"]
    termination = document["termination"]
    assert isinstance(termination, dict) and termination["cause"] == "completed"


def test_result_document_carries_authorization_provenance() -> None:
    result = ScanResult(
        scanner="fake",
        state=ExecutionState.DISABLED,
        target="https://example.test/?api_key=must-not-leak",
        job_id="THEMIS-" + "A" * 32,
        manifest_sha256="b" * 64,
    )

    document = result.to_dict()

    assert document["job_id"] == "THEMIS-" + "A" * 32
    assert document["manifest_sha256"] == "b" * 64
    assert "must-not-leak" not in str(document)


@pytest.mark.parametrize(
    ("job_id", "manifest_sha256", "message"),
    [
        ("not-a-job", None, "job_id"),
        (None, "b" * 64, "requires a job_id"),
        ("THEMIS-" + "A" * 32, "B" * 64, "lowercase SHA-256"),
    ],
)
def test_result_rejects_malformed_authorization_provenance(
    job_id: str | None, manifest_sha256: str | None, message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        ScanResult(
            scanner="fake",
            state=ExecutionState.DISABLED,
            target="example.test",
            job_id=job_id,
            manifest_sha256=manifest_sha256,
        )


@given(
    job_id=st.one_of(st.none(), st.text(max_size=80)),
    manifest_sha256=st.one_of(st.none(), st.text(max_size=80)),
)
def test_result_authorization_provenance_boundary(
    job_id: str | None, manifest_sha256: str | None
) -> None:
    valid_job = job_id is None or re.fullmatch(r"THEMIS-[A-F0-9]{32}", job_id) is not None
    valid_digest = manifest_sha256 is None or (
        job_id is not None and re.fullmatch(r"[a-f0-9]{64}", manifest_sha256) is not None
    )

    if valid_job and valid_digest:
        result = ScanResult(
            scanner="fake",
            state=ExecutionState.DISABLED,
            target="example.test",
            job_id=job_id,
            manifest_sha256=manifest_sha256,
        )
        assert result.to_document().job_id == job_id
    else:
        with pytest.raises(ValueError):
            ScanResult(
                scanner="fake",
                state=ExecutionState.DISABLED,
                target="example.test",
                job_id=job_id,
                manifest_sha256=manifest_sha256,
            )


@pytest.mark.posix_only
def test_nonzero_process_is_failed_before_parser() -> None:
    class _Nonzero(_FakeAdapter):
        binary = "false"

        def build_argv(self, host: str, request: ScanRequest) -> list[str]:
            return ["false"]

    result = _Nonzero().run(_req(scanner="fake", authorized=True, live_enabled=True))
    assert result.state is ExecutionState.FAILED
    assert result.exit_code == 1
    assert result.findings == []


@pytest.mark.posix_only
def test_raw_evidence_is_bounded_and_redacted() -> None:
    class _Evidence(_FakeAdapter):
        binary = "printf"

        def build_argv(self, host: str, request: ScanRequest) -> list[str]:
            return ["printf", "token=secret https://example.test/?api_key=value"]

        def parse(self, output: CommandOutput, host: str, request: ScanRequest) -> list:  # type: ignore[type-arg]
            return []

    result = _Evidence().run(_req(scanner="fake", authorized=True, live_enabled=True))
    assert result.state is ExecutionState.LIVE
    assert "secret" not in result.raw_evidence and "value" not in result.raw_evidence
    assert "[REDACTED]" in result.raw_evidence


def test_evidence_redacts_the_token_after_an_authorization_scheme() -> None:
    # An HTTP scanner (verbose curl, ZAP, nuclei) commonly echoes a request's
    # ``Authorization: Bearer <token>`` header. Redacting only the scheme word
    # would leak the token itself, so the credential after the scheme must go.
    output = _out(
        stdout="GET / HTTP/1.1\nAuthorization: Bearer eyJhbGciSECRETtoken.payload.sig\n",
        stderr="Proxy-Authorization: Basic dXNlcjpTRUNSRVRwYXNz\n",
    )
    evidence = _evidence(output)
    assert "SECRETtoken" not in evidence
    assert "dXNlcjpTRUNSRVRwYXNz" not in evidence
    assert "[REDACTED]" in evidence
    # a following non-secret token on another line stays intact (no over-redaction)
    assert "GET / HTTP/1.1" in evidence


def test_evidence_redacts_json_quoted_secret_values() -> None:
    # Scanners (nuclei -jsonl, httpx -json) dump findings as JSON. A secret in a
    # ``"name": "value"`` pair must not survive just because quotes and a colon
    # sit between the name and the value.
    output = _out(
        stdout=(
            '{"access_token":"ya29.SECRETgoogle","api_key": "sk-SECRETopenai",'
            '"client_secret":"SECRETclient","expires_in":3600}'
        )
    )
    evidence = _evidence(output)
    for secret in ("ya29.SECRETgoogle", "sk-SECRETopenai", "SECRETclient"):
        assert secret not in evidence
    assert "[REDACTED]" in evidence
    # a non-secret numeric field is preserved (no over-redaction of the record)
    assert "3600" in evidence


def test_evidence_redacts_compound_secret_names_like_the_audit_path() -> None:
    # The free-text evidence redactor and the structured audit redactor must
    # agree on what counts as a secret-bearing name. A compound name whose
    # secret word is not at the start (``aws_secret_access_key``,
    # ``refresh_token``) is sensitive to ``is_sensitive_key`` and so must be
    # redacted here too — the earlier word-boundary regex leaked these.
    output = _out(
        stdout="aws_secret_access_key=wJalrXUtnFEMISECRET\nrefresh_token=rtSECRETvalue\n",
        stderr="X-API-Key: AKIASECRETKEY123\n",
    )
    evidence = _evidence(output)
    for secret in ("wJalrXUtnFEMISECRET", "rtSECRETvalue", "AKIASECRETKEY123"):
        assert secret not in evidence
    assert "[REDACTED]" in evidence


def test_evidence_redacts_each_secret_named_cookie_crumb() -> None:
    # A ``Cookie`` header carries several ``name=value`` crumbs. Redacting only
    # the first leaves later secret-named crumbs in the clear.
    output = _out(stdout="Cookie: SESSIONID=secretOne; csrf_token=secretTwo; theme=dark\n")
    evidence = _evidence(output)
    assert "secretOne" not in evidence
    assert "secretTwo" not in evidence
    # a non-secret crumb survives
    assert "theme=dark" in evidence


def test_evidence_redaction_is_linear_on_large_adversarial_output() -> None:
    # The redactor scans the whole untrusted stdout/stderr before truncation, so
    # the name pattern must stay linear: a pathological run of secret substrings
    # with no assignment must not trigger catastrophic backtracking (ReDoS).
    import time

    adversarial = "a_secret_" * 200_000  # ~1.8 MB, ~200k 'secret' substrings
    output = _out(stdout=adversarial)
    start = time.perf_counter()
    evidence = _evidence(output)
    elapsed = time.perf_counter() - start
    assert elapsed < 10.0, f"redaction took {elapsed:.1f}s (possible ReDoS)"
    assert len(evidence) <= 200_000


@pytest.mark.posix_only
def test_state_failed_on_parse_error() -> None:
    class _Bad(_FakeAdapter):
        def parse(self, output: CommandOutput, host: str, request: ScanRequest) -> list:  # type: ignore[type-arg]
            raise ParseError("boom")

    result = _Bad().run(_req(scanner="fake", authorized=True, live_enabled=True))
    assert result.state is ExecutionState.FAILED
    assert "boom" in (result.error or "")


def test_not_authorized_raises() -> None:
    with pytest.raises(NotAuthorizedError):
        _FakeAdapter().run(_req(scanner="fake", authorized=False, live_enabled=True))


def test_out_of_scope_raises() -> None:
    with pytest.raises(OutOfScopeError):
        _FakeAdapter().run(
            _req(
                scanner="fake",
                target="evil.test",
                allowed=("example.com",),
                authorized=True,
                live_enabled=True,
            )
        )


# --- registry / config ----------------------------------------------------- #
def test_registry() -> None:
    from olympus.themis.registry import UnknownScannerError, get_adapter, implemented

    assert set(implemented()) == {
        "nmap",
        "nikto",
        "wafw00f",
        "sqlmap",
        "ghauri",
        "crlfuzz",
        "ssrfmap",
        "kiterunner",
        "whatweb",
        "testssl",
        "httpx",
        "nuclei",
        "katana",
        "dalfox",
        "dirsearch",
        "commix",
        "arjun",
        "xsstrike",
        "wapiti",
        "wpscan",
        "subfinder",
        "theharvester",
        "dnsx",
        "naabu",
        "amass",
    }
    assert get_adapter("nmap").name == "nmap"
    with pytest.raises(UnknownScannerError):
        get_adapter("nosqlmap")


def test_config_themis_and_vap_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    from olympus.themis import config

    monkeypatch.delenv("AEGIS_ENABLE_LIVE_SCANS", raising=False)
    monkeypatch.setenv("VAP_ENABLE_LIVE_SCANS", "true")
    assert config.live_enabled() is True  # legacy fallback honored
    monkeypatch.setenv("AEGIS_ENABLE_LIVE_SCANS", "false")
    with pytest.raises(config.ThemisConfigError, match="ambiguous"):
        config.live_enabled()
    monkeypatch.delenv("VAP_ENABLE_LIVE_SCANS")
    assert config.live_enabled() is False
    monkeypatch.setenv("AEGIS_ENABLE_LIVE_SCANS", "perhaps")
    with pytest.raises(config.ThemisConfigError, match="must be one of"):
        config.live_enabled()


def _scope(path: Path) -> Path:
    path.write_text(
        json.dumps(
            {
                "schema_name": "olympus.themis-scope",
                "schema_version": "1.0.0",
                "allowed_hosts": ["127.0.0.1"],
                "allowed_domains": [],
                "allowed_cidrs": ["127.0.0.0/8"],
            }
        ),
        encoding="utf-8",
    )
    return path


def test_application_result_carries_job_authorization_provenance(tmp_path: Path) -> None:
    scope = _scope(tmp_path / "scope.json")
    result = _service(_FakeAdapter()).run(
        ThemisRunRequest(
            scanner="fake",
            target="127.0.0.1",
            target_kind="host",
            scope_path=scope,
            authorized=True,
            live_enabled=False,
            simulate=True,
            job_id="THEMIS-" + "C" * 32,
            manifest_sha256="d" * 64,
        )
    )

    document = result.to_dict()
    assert document["job_id"] == "THEMIS-" + "C" * 32
    assert document["manifest_sha256"] == "d" * 64


def test_application_carries_lab_scope_and_audits_signed_policy_provenance(tmp_path: Path) -> None:
    scope = _scope(tmp_path / "scope.json")
    audit = tmp_path / "audit.ndjson"
    captured: list[ScanRequest] = []

    class _LabAdapter(_FakeAdapter):
        def run(self, request: ScanRequest) -> ScanResult:
            captured.append(request)
            return ScanResult(scanner=self.name, state=ExecutionState.LIVE, target=request.target)

    service = _service(_LabAdapter())
    result = service.run(
        ThemisRunRequest(
            scanner="fake",
            target="127.0.0.1",
            target_kind="host",
            scope_path=scope,
            authorized=True,
            live_enabled=True,
            lab_policy_sha256="a" * 64,
            lab_activation_signature="b" * 64,
            lab_allowed_cidrs=("10.20.1.0/24",),
            audit_path=audit,
        )
    )
    assert result.state is ExecutionState.LIVE
    assert captured[0].required_cidrs == ("10.20.1.0/24",)
    record = json.loads(audit.read_text(encoding="utf-8"))
    assert record["metadata"]["lab_policy_sha256"] == "a" * 64
    assert record["metadata"]["lab_activation_signature"] == "b" * 64


@pytest.mark.posix_only
def test_scope_loader_and_application_output_audit(tmp_path: Path) -> None:
    scope = _scope(tmp_path / "scope.json")
    assert load_scope(scope).allowed_hosts == ("127.0.0.1",)
    output = tmp_path / "result.json"
    audit = tmp_path / "audit.ndjson"
    service = _service(_FakeAdapter())
    result = service.run(
        ThemisRunRequest(
            scanner="fake",
            target="http://127.0.0.1/?api_key=secret",
            target_kind="url",
            scope_path=scope,
            authorized=True,
            live_enabled=True,
            job_id="THEMIS-" + "A" * 32,
            manifest_sha256="b" * 64,
            output_path=output,
            audit_path=audit,
        )
    )
    assert result.state is ExecutionState.LIVE
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["schema_version"] == "1.2.0"
    assert payload["job_id"] == "THEMIS-" + "A" * 32
    assert payload["manifest_sha256"] == "b" * 64
    assert payload["target"].endswith("api_key=[REDACTED]")
    assert payload["findings"][0]["schema_name"] == "olympus.finding"
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    audit_text = audit.read_text(encoding="utf-8")
    assert "secret" not in audit_text and "[REDACTED]" in audit_text
    audit_record = json.loads(audit_text)
    assert audit_record["metadata"]["job_id"] == "THEMIS-" + "A" * 32
    assert audit_record["metadata"]["manifest_sha256"] == "b" * 64
    assert stat.S_IMODE(audit.stat().st_mode) == 0o600


def test_application_authorizes_before_scope_and_protects_paths(tmp_path: Path) -> None:
    missing = tmp_path / "missing.json"
    service = _service(_FakeAdapter())
    with pytest.raises(AuthorizationRequiredError):
        service.run(ThemisRunRequest("fake", "127.0.0.1", "host", missing, False, True))

    scope = _scope(tmp_path / "scope.json")
    with pytest.raises(ValueError, match="must not overwrite"):
        service.run(
            ThemisRunRequest(
                "fake",
                "127.0.0.1",
                "host",
                scope,
                True,
                True,
                output_path=scope,
            )
        )
    link = tmp_path / "scope-link.json"
    link.symlink_to(scope)
    with pytest.raises(ThemisScopeError, match="symlink"):
        load_scope(link)
    with pytest.raises(ValueError, match="byte limit"):
        load_scope(scope, max_bytes=5)


def test_application_refuses_live_execution_without_container_isolation(tmp_path: Path) -> None:
    scope = _scope(tmp_path / "scope.json")
    adapter_requested = False

    def adapter_factory(name: str) -> ScannerAdapter:
        nonlocal adapter_requested
        adapter_requested = True
        return _FakeAdapter()

    def refuse() -> None:
        raise SandboxError("missing hardened runtime")

    service = ThemisApplicationService(adapter_factory, isolation_verifier=refuse)
    with pytest.raises(SandboxError, match="hardened runtime"):
        service.run(ThemisRunRequest("fake", "127.0.0.1", "host", scope, True, True))
    assert not adapter_requested

    simulated = service.run(
        ThemisRunRequest("fake", "127.0.0.1", "host", scope, False, True, simulate=True)
    )
    assert simulated.state is ExecutionState.SIMULATION


@pytest.mark.parametrize(
    ("job_id", "manifest_sha256", "message"),
    [
        ("not-a-job", None, "canonical Themis job id"),
        (None, "a" * 64, "requires a job_id"),
        ("THEMIS-" + "A" * 32, "A" * 64, "lowercase SHA-256"),
    ],
)
def test_run_request_rejects_malformed_authorization_provenance(
    tmp_path: Path,
    job_id: str | None,
    manifest_sha256: str | None,
    message: str,
) -> None:
    with pytest.raises(ValueError, match=message):
        ThemisRunRequest(
            scanner="fake",
            target="127.0.0.1",
            target_kind="host",
            scope_path=tmp_path / "scope.json",
            authorized=True,
            live_enabled=False,
            job_id=job_id,
            manifest_sha256=manifest_sha256,
        )


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"lab_policy_sha256": "A" * 64}, "lowercase"),
        ({"lab_policy_sha256": "a" * 64}, "declared lab CIDRs"),
        ({"lab_allowed_cidrs": ("10.0.0.0/8",)}, "lab_policy_sha256"),
        (
            {
                "lab_policy_sha256": "a" * 64,
                "lab_allowed_cidrs": ("10.0.0.0/8",),
            },
            "activation signature",
        ),
        (
            {
                "job_id": "THEMIS-" + "A" * 32,
                "manifest_sha256": "b" * 64,
                "lab_policy_sha256": "c" * 64,
                "lab_activation_signature": "d" * 64,
                "lab_allowed_cidrs": ("10.0.0.0/8",),
            },
            "mutually exclusive",
        ),
    ],
)
def test_run_request_rejects_invalid_lab_provenance(
    tmp_path: Path, kwargs: dict[str, object], message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        ThemisRunRequest(
            scanner="fake",
            target="10.0.0.1",
            target_kind="host",
            scope_path=tmp_path / "scope.json",
            authorized=True,
            live_enabled=True,
            **kwargs,  # type: ignore[arg-type]
        )


def test_global_simulation_environment_does_not_enable_native_simulation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scope = _scope(tmp_path / "scope.json")
    monkeypatch.setenv("AEGIS_SIMULATION_MODE", "true")
    monkeypatch.delenv("VAP_SIMULATION_MODE", raising=False)
    monkeypatch.setenv("AEGIS_ENABLE_LIVE_SCANS", "false")
    monkeypatch.delenv("VAP_ENABLE_LIVE_SCANS", raising=False)
    result = runner.invoke(
        app,
        [
            "themis",
            "run",
            "nmap",
            "--target",
            "127.0.0.1",
            "--scope",
            str(scope),
            "--i-am-authorized",
            "--audit",
            "",
        ],
    )
    assert result.exit_code == 4
    payload = json.loads(result.stdout)
    assert payload["state"] == "disabled"
    assert payload["findings"] == []


def _direct_run_manifest(tmp_path: Path) -> tuple[Path, Path, SignedEngagementManifest]:
    private_key, public_key = generate_keypair()
    now = datetime.now(UTC)
    signed = SignedEngagementManifest.sign_manifest(
        EngagementManifest(
            engagement_id="ENG-2026-00001",
            client="Synthetic Client",
            owner="Security Owner",
            approver="Authorized Approver",
            contract_id="CONTRACT-DIRECT-01",
            scope=EngagementScope(included=("127.0.0.1",)),
            valid_from=now - timedelta(minutes=1),
            expires_at=now + timedelta(hours=1),
            allowed_techniques=("fake",),
        ),
        private_key_pem=private_key,
    )
    manifest_path = tmp_path / "manifest.json"
    key_path = tmp_path / "approver.pub.pem"
    manifest_path.write_text(signed.model_dump_json(), encoding="utf-8")
    key_path.write_text(public_key, encoding="utf-8")
    return manifest_path, key_path, signed


def _direct_run_evidence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, list[str]]:
    private_key, _ = generate_keypair()
    key_path = tmp_path / "evidence-private.pem"
    evidence_path = tmp_path / "engine-run-evidence.json"
    key_path.write_text(private_key, encoding="utf-8")
    monkeypatch.setenv("OLYMPUS_EVIDENCE_SIGNING_KEY_FILE", str(key_path))
    return evidence_path, ["--evidence", str(evidence_path)]


def test_direct_live_run_requires_signed_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scope = _scope(tmp_path / "scope.json")
    monkeypatch.setenv("THEMIS_ENABLE_LIVE_SCANS", "true")
    monkeypatch.delenv("AEGIS_ENABLE_LIVE_SCANS", raising=False)
    monkeypatch.delenv("VAP_ENABLE_LIVE_SCANS", raising=False)

    result = runner.invoke(
        app,
        [
            "themis",
            "run",
            "fake",
            "--target",
            "127.0.0.1",
            "--scope",
            str(scope),
            "--i-am-authorized",
            "--audit",
            "",
        ],
    )

    assert result.exit_code == 4
    assert "requires --signed-manifest" in result.output


def test_direct_live_run_refuses_manifest_for_another_scanner_and_audits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scope = _scope(tmp_path / "scope.json")
    manifest_path, key_path, signed = _direct_run_manifest(tmp_path)
    audit = tmp_path / "audit.ndjson"
    monkeypatch.setenv("THEMIS_ENABLE_LIVE_SCANS", "true")
    monkeypatch.delenv("AEGIS_ENABLE_LIVE_SCANS", raising=False)
    monkeypatch.delenv("VAP_ENABLE_LIVE_SCANS", raising=False)

    result = runner.invoke(
        app,
        [
            "themis",
            "run",
            "nmap",
            "--target",
            "127.0.0.1",
            "--scope",
            str(scope),
            "--i-am-authorized",
            "--signed-manifest",
            str(manifest_path),
            "--manifest-public-key",
            str(key_path),
            "--engagement-storage",
            str(tmp_path / "engagements"),
            "--audit",
            str(audit),
        ],
    )

    assert result.exit_code == 4
    assert "signed authorization refused" in result.output
    record = json.loads(audit.read_text(encoding="utf-8"))
    assert record["action"] == "themis.manifest-authorization"
    assert record["outcome"] == "refused"
    assert record["metadata"]["manifest_sha256"] == signed.manifest_sha256


def test_direct_simulation_does_not_require_or_store_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scope = _scope(tmp_path / "scope.json")
    storage = tmp_path / "engagements"
    monkeypatch.setenv("THEMIS_ENABLE_LIVE_SCANS", "true")
    monkeypatch.delenv("AEGIS_ENABLE_LIVE_SCANS", raising=False)
    monkeypatch.delenv("VAP_ENABLE_LIVE_SCANS", raising=False)

    result = runner.invoke(
        app,
        [
            "themis",
            "run",
            "nmap",
            "--target",
            "127.0.0.1",
            "--scope",
            str(scope),
            "--simulate",
            "--audit",
            "",
        ],
    )

    assert result.exit_code == 0
    assert json.loads(result.stdout)["state"] == "simulation"
    assert not storage.exists()


def test_direct_live_run_verifies_manifest_and_binds_provenance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scope = _scope(tmp_path / "scope.json")
    manifest_path, key_path, signed = _direct_run_manifest(tmp_path)
    evidence_path, evidence_args = _direct_run_evidence(tmp_path, monkeypatch)
    audit = tmp_path / "audit.ndjson"
    monkeypatch.setenv("THEMIS_ENABLE_LIVE_SCANS", "true")
    monkeypatch.delenv("AEGIS_ENABLE_LIVE_SCANS", raising=False)
    monkeypatch.delenv("VAP_ENABLE_LIVE_SCANS", raising=False)
    captured: list[ThemisRunRequest] = []

    class _CaptureApplication:
        def run(self, request: ThemisRunRequest) -> ScanResult:
            captured.append(request)
            return ScanResult(
                scanner=request.scanner,
                state=ExecutionState.LIVE,
                target=request.target,
                job_id=request.job_id,
                manifest_sha256=request.manifest_sha256,
            )

    monkeypatch.setattr(
        "olympus.themis.application.ThemisApplicationService",
        _CaptureApplication,
    )
    # This test exercises manifest provenance, not the engine preflight; the shared
    # preflight (TOOLS-4.1) is covered by its own tests, so neutralize it here.
    monkeypatch.setattr(
        "olympus.integrations.themis_cli.run._enforce_engine_preflight", lambda *a, **k: None
    )

    result = runner.invoke(
        app,
        [
            "themis",
            "run",
            "fake",
            "--target",
            "127.0.0.1",
            "--scope",
            str(scope),
            "--i-am-authorized",
            "--signed-manifest",
            str(manifest_path),
            "--manifest-public-key",
            str(key_path),
            "--engagement-storage",
            str(tmp_path / "engagements"),
            *evidence_args,
            "--audit",
            str(audit),
        ],
    )

    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["manifest_sha256"] == signed.manifest_sha256
    assert re.fullmatch(r"THEMIS-[A-F0-9]{32}", payload["job_id"])
    assert captured[0].manifest_sha256 == signed.manifest_sha256
    assert captured[0].job_id == payload["job_id"]
    assert captured[0].evidence_path == evidence_path
    assert captured[0].evidence_signer is not None
    records = [json.loads(line) for line in audit.read_text(encoding="utf-8").splitlines()]
    assert [record["action"] for record in records] == ["themis.manifest-authorization"]
    assert all(
        record["metadata"]["manifest_sha256"] == signed.manifest_sha256 for record in records
    )


def test_direct_live_run_refuses_without_signed_evidence_before_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scope = _scope(tmp_path / "scope.json")
    manifest_path, key_path, _ = _direct_run_manifest(tmp_path)
    reached = False
    monkeypatch.setenv("THEMIS_ENABLE_LIVE_SCANS", "true")
    monkeypatch.delenv("AEGIS_ENABLE_LIVE_SCANS", raising=False)
    monkeypatch.delenv("VAP_ENABLE_LIVE_SCANS", raising=False)
    monkeypatch.delenv("OLYMPUS_EVIDENCE_SIGNING_KEY_FILE", raising=False)
    monkeypatch.setattr(
        "olympus.integrations.themis_cli.run._enforce_engine_preflight", lambda *a, **k: None
    )

    class _NeverRun:
        def run(self, request: ThemisRunRequest) -> ScanResult:
            nonlocal reached
            reached = True
            raise AssertionError("scan must not start without signed evidence")

    monkeypatch.setattr("olympus.themis.application.ThemisApplicationService", _NeverRun)
    result = runner.invoke(
        app,
        [
            "themis",
            "run",
            "fake",
            "--target",
            "127.0.0.1",
            "--scope",
            str(scope),
            "--i-am-authorized",
            "--signed-manifest",
            str(manifest_path),
            "--manifest-public-key",
            str(key_path),
            "--engagement-storage",
            str(tmp_path / "engagements"),
            "--audit",
            "",
        ],
    )

    assert result.exit_code == 2
    assert "requires --evidence" in result.output
    assert reached is False


def _lab_policy(tmp_path: Path) -> Path:
    policy = tmp_path / "lab.policy.toml"
    policy.write_text(
        """schema_version = "1.0.0"
engagement = "LAB-SYNTHETIC-01"
[lab]
enabled = true
allowed_networks = ["10.20.1.0/24"]
activated_by = "synthetic-operator"
activated_at = 2026-10-25T12:00:00Z
""",
        encoding="utf-8",
    )
    return policy


def test_direct_live_lab_profile_is_explicit_signed_bounded_and_manifest_free(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scope = tmp_path / "scope.json"
    scope.write_text(
        json.dumps(
            {
                "schema_name": "olympus.themis-scope",
                "schema_version": "1.0.0",
                "allowed_hosts": [],
                "allowed_domains": [],
                "allowed_cidrs": ["10.20.0.0/16"],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("THEMIS_ENABLE_LIVE_SCANS", "true")
    monkeypatch.setenv("OLYMPUS_POLICY_LAB_KEY", "synthetic-test-key-at-least-32-bytes")
    monkeypatch.delenv("AEGIS_ENABLE_LIVE_SCANS", raising=False)
    monkeypatch.delenv("VAP_ENABLE_LIVE_SCANS", raising=False)
    captured: list[ThemisRunRequest] = []
    evidence_path, evidence_args = _direct_run_evidence(tmp_path, monkeypatch)

    class _CaptureApplication:
        def run(self, request: ThemisRunRequest) -> ScanResult:
            captured.append(request)
            return ScanResult(
                scanner=request.scanner,
                state=ExecutionState.LIVE,
                target=request.target,
            )

    monkeypatch.setattr("olympus.themis.application.ThemisApplicationService", _CaptureApplication)
    # Lab-profile provenance is under test, not the engine preflight (TOOLS-4.1); neutralize it.
    monkeypatch.setattr(
        "olympus.integrations.themis_cli.run._enforce_engine_preflight", lambda *a, **k: None
    )
    result = runner.invoke(
        app,
        [
            "themis",
            "run",
            "fake",
            "--target",
            "10.20.1.7",
            "--scope",
            str(scope),
            "--i-am-authorized",
            "--lab-policy",
            str(_lab_policy(tmp_path)),
            *evidence_args,
            "--audit",
            "",
        ],
    )
    assert result.exit_code == 0
    assert captured[0].manifest_sha256 is None and captured[0].job_id is None
    assert captured[0].lab_allowed_cidrs == ("10.20.1.0/24",)
    assert re.fullmatch(r"[a-f0-9]{64}", captured[0].lab_policy_sha256 or "")
    assert re.fullmatch(r"[a-f0-9]{64}", captured[0].lab_activation_signature or "")
    assert captured[0].evidence_path == evidence_path
    assert captured[0].evidence_signer is not None


def _live_lab_scope(path: Path) -> Path:
    path.write_text(
        json.dumps(
            {
                "schema_name": "olympus.themis-scope",
                "schema_version": "1.0.0",
                "allowed_hosts": [],
                "allowed_domains": [],
                "allowed_cidrs": ["10.20.0.0/16"],
            }
        ),
        encoding="utf-8",
    )
    return path


def test_direct_live_run_preflight_blocks_for_each_required_engine_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, blocking_preflight
) -> None:
    # nmap (a mandatory engine and the named scanner) is not installed in the test
    # sandbox, so the fail-closed preflight (TOOLS-4.1) must refuse the live scan with
    # ENGINE_MISSING (8) *before* the application service is ever reached — proving no
    # target resolution or network I/O happens when a required engine is absent.
    scope = _live_lab_scope(tmp_path / "scope.json")
    audit = tmp_path / "audit.ndjson"
    monkeypatch.setenv("THEMIS_ENABLE_LIVE_SCANS", "true")
    monkeypatch.setenv("OLYMPUS_POLICY_LAB_KEY", "synthetic-test-key-at-least-32-bytes")
    monkeypatch.delenv("AEGIS_ENABLE_LIVE_SCANS", raising=False)
    monkeypatch.delenv("VAP_ENABLE_LIVE_SCANS", raising=False)

    class _NeverRuns:
        def run(self, request: ThemisRunRequest) -> ScanResult:
            raise AssertionError("the scan must not launch when preflight fails")

    monkeypatch.setattr("olympus.themis.application.ThemisApplicationService", _NeverRuns)
    result = runner.invoke(
        app,
        [
            "themis",
            "run",
            "nmap",
            "--target",
            "10.20.1.7",
            "--scope",
            str(scope),
            "--i-am-authorized",
            "--lab-policy",
            str(_lab_policy(tmp_path)),
            "--audit",
            str(audit),
        ],
    )
    assert result.exit_code == 8  # ExitCode.ENGINE_MISSING
    assert "engine preflight failed" in result.output
    # The pinned install command is surfaced (git clone of the manifest pin), never @latest/apt.
    assert f"nmap ({blocking_preflight.blocking[0].state.value})" in result.output
    records = [json.loads(line) for line in audit.read_text(encoding="utf-8").splitlines()]
    refusal = [r for r in records if r["action"] == "themis.engine-preflight"]
    assert refusal and refusal[0]["outcome"] == "refused"
    assert (
        refusal[0]["metadata"]["blocking_engines"][0]["state"]
        == blocking_preflight.blocking[0].state.value
    )
    assert "nmap" in refusal[0]["metadata"]["required_engines"]


def test_direct_simulation_skips_the_engine_preflight(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # --simulate never launches an engine, so an absent binary must not block it: the
    # preflight only guards the live path.
    scope = _live_lab_scope(tmp_path / "scope.json")
    monkeypatch.setenv("THEMIS_ENABLE_LIVE_SCANS", "true")
    monkeypatch.delenv("AEGIS_ENABLE_LIVE_SCANS", raising=False)
    monkeypatch.delenv("VAP_ENABLE_LIVE_SCANS", raising=False)
    result = runner.invoke(
        app,
        [
            "themis",
            "run",
            "nmap",
            "--target",
            "10.20.1.7",
            "--scope",
            str(scope),
            "--simulate",
            "--audit",
            "",
        ],
    )
    assert result.exit_code != 8  # never ENGINE_MISSING on the simulation path


def test_enforce_engine_preflight_returns_when_every_required_engine_is_ready(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # When the shared verdict is OK the gate returns quietly (the ready path the sandbox,
    # lacking the engines, cannot otherwise exercise). The seam imports the verdict function
    # from its source module, so the double is installed there.
    from olympus.core.exit_codes import ExitCode
    from olympus.engines.preflight import PreflightVerdict
    from olympus.integrations.themis_cli import run as themis_cli

    monkeypatch.setattr(
        "olympus.engines.preflight.preflight_for_scanner",
        lambda env, scanner: PreflightVerdict(
            exit_code=ExitCode.OK, required=(scanner,), blocking=()
        ),
    )
    # Returns None without raising; no audit file is touched when the run may proceed.
    assert themis_cli._enforce_engine_preflight("nmap", target="10.0.0.1", audit_path=None) is None


def test_enforce_engine_preflight_blocks_without_an_audit_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A blocking verdict still exits ENGINE_MISSING even when no audit log is configured.
    from types import SimpleNamespace

    import typer

    from olympus.core.exit_codes import ExitCode
    from olympus.engines.preflight import PreflightVerdict
    from olympus.integrations.themis_cli import run as themis_cli

    status = SimpleNamespace(
        name="nmap",
        state=SimpleNamespace(value="missing"),
        install_command="git clone … (pinned)",
    )
    monkeypatch.setattr(
        "olympus.engines.preflight.preflight_for_scanner",
        lambda env, scanner: PreflightVerdict(
            exit_code=ExitCode.ENGINE_MISSING, required=("nmap",), blocking=(status,)
        ),
    )
    with pytest.raises(typer.Exit) as excinfo:
        themis_cli._enforce_engine_preflight("nmap", target="10.0.0.1", audit_path=None)
    assert excinfo.value.exit_code == int(ExitCode.ENGINE_MISSING)


def test_direct_live_lab_profile_requires_signature_and_cannot_mix_manifest_options(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scope = _scope(tmp_path / "scope.json")
    policy = _lab_policy(tmp_path)
    monkeypatch.setenv("THEMIS_ENABLE_LIVE_SCANS", "true")
    monkeypatch.delenv("OLYMPUS_POLICY_LAB_KEY", raising=False)
    base = [
        "themis",
        "run",
        "fake",
        "--target",
        "10.20.1.7",
        "--scope",
        str(scope),
        "--i-am-authorized",
        "--lab-policy",
        str(policy),
        "--audit",
        "",
    ]
    unsigned = runner.invoke(app, base)
    assert unsigned.exit_code == 4
    assert "OLYMPUS_POLICY_LAB_KEY" in unsigned.output

    monkeypatch.setenv("OLYMPUS_POLICY_LAB_KEY", "synthetic-test-key-at-least-32-bytes")
    mixed = runner.invoke(app, [*base, "--signed-manifest", str(tmp_path / "manifest.json")])
    assert mixed.exit_code == 4
    assert "mutually exclusive" in mixed.output
