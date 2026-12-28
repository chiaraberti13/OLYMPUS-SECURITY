"""Defensive honeytokens / canaries (DEF-1).

Generation is offline and deterministic under an injected slug source; the
registry round-trips; correlation flags only a planted artifact that actually
appears in collected text; and a trigger promotes to a HIGH-severity Finding
with the matching line as evidence. The CLI exits FINDINGS on a hit and OK when
the logs are clean.
"""

from __future__ import annotations

import json
import stat
from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from olympus.apollo.honeytoken import (
    LIMITATIONS,
    Honeytoken,
    HoneytokenError,
    HoneytokenRegistry,
    generate_honeytoken,
    load_registry,
    save_registry,
    scan_observations,
    triggers_to_dict,
)
from olympus.cli import app
from olympus.core.enums import Severity, Source
from olympus.core.exit_codes import ExitCode

runner = CliRunner()


def _fixed_slug(value: str = "aabbccdd11223344"):
    return lambda: value


def _fixed_now():
    return lambda: datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)


def test_generate_web_beacon_is_deterministic_under_injected_sources() -> None:
    token = generate_honeytoken(
        "web_beacon",
        "wiki admin page",
        base_domain="Canary.Example.COM",
        slug_source=_fixed_slug(),
        now=_fixed_now(),
    )
    assert token.trap == "https://canary.example.com/b/aabbccdd11223344.png"
    assert token.token_type == "web_beacon"  # noqa: S105 - field name, not a secret
    assert token.slug == "aabbccdd11223344"
    assert token.created_at == datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)


def test_generate_dns_and_document_traps() -> None:
    dns = generate_honeytoken(
        "dns_canary", "SPF record", base_domain="canary.example.com", slug_source=_fixed_slug()
    )
    assert dns.trap == "aabbccdd11223344.canary.example.com"
    doc = generate_honeytoken(
        "document", "Q3 strategy.docx", base_domain="canary.example.com", slug_source=_fixed_slug()
    )
    assert doc.trap == "OLYMPUS-CANARY-aabbccdd11223344"


@pytest.mark.parametrize(
    "domain",
    ["https://canary.example.com", "canary.example.com/path", "localhost", "10.0.0.1", "nodot"],
)
def test_generate_rejects_a_bad_canary_domain(domain: str) -> None:
    with pytest.raises(HoneytokenError, match="base domain"):
        generate_honeytoken("web_beacon", "x", base_domain=domain)


def test_generate_rejects_a_non_hex_slug_source() -> None:
    with pytest.raises(HoneytokenError, match="slug"):
        generate_honeytoken(
            "web_beacon", "x", base_domain="canary.example.com", slug_source=lambda: "NOTHEX!!"
        )


def test_registry_rejects_duplicate_trap() -> None:
    book = HoneytokenRegistry()
    token = generate_honeytoken(
        "web_beacon", "a", base_domain="canary.example.com", slug_source=_fixed_slug()
    )
    book.add(token)
    with pytest.raises(HoneytokenError, match="same trap"):
        book.add(token.model_copy())


def test_registry_round_trips_through_disk(tmp_path: Path) -> None:
    book = HoneytokenRegistry()
    book.add(
        generate_honeytoken(
            "dns_canary", "a", base_domain="canary.example.com", slug_source=_fixed_slug("0f0f0f0f")
        )
    )
    path = tmp_path / "reg.json"
    save_registry(book, path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    loaded = load_registry(path)
    assert [t.trap for t in loaded.tokens] == [t.trap for t in book.tokens]


def test_scan_flags_only_a_planted_artifact() -> None:
    book = HoneytokenRegistry()
    beacon = generate_honeytoken(
        "web_beacon", "wiki", base_domain="canary.example.com", slug_source=_fixed_slug("1234abcd")
    )
    dns = generate_honeytoken(
        "dns_canary", "spf", base_domain="canary.example.com", slug_source=_fixed_slug("beefbeef")
    )
    book.add(beacon)
    book.add(dns)
    logs = "\n".join(
        [
            f"192.0.2.9 - - GET {beacon.trap} 200",
            "192.0.2.9 - - GET /index.html 200",
            "unrelated noise with no token",
        ]
    )
    triggers = scan_observations(book, logs)
    assert [t.token_id for t in triggers] == [beacon.token_id]
    assert triggers[0].observations == (f"192.0.2.9 - - GET {beacon.trap} 200",)


def test_scan_is_case_insensitive_for_hostnames_and_markers() -> None:
    book = HoneytokenRegistry()
    dns = generate_honeytoken(
        "dns_canary", "spf", base_domain="canary.example.com", slug_source=_fixed_slug("deadbeef")
    )
    book.add(dns)
    # A resolver log that upper-cases the queried name must still correlate.
    triggers = scan_observations(book, f"query {dns.trap.upper()} type=A")
    assert len(triggers) == 1


def test_trigger_promotes_to_high_severity_finding() -> None:
    book = HoneytokenRegistry()
    token = generate_honeytoken(
        "document", "merger.docx", base_domain="canary.example.com", slug_source=_fixed_slug()
    )
    book.add(token)
    triggers = scan_observations(book, f"leaked text containing {token.trap} inside")
    finding = triggers[0].to_finding()
    assert finding.severity == Severity.HIGH
    assert finding.source == Source.APOLLO
    assert "honeytoken" in finding.tags
    assert finding.evidence  # the matching line is attached as evidence


def test_triggers_to_dict_carries_the_disclaimer() -> None:
    report = triggers_to_dict([])
    assert report["triggered"] == 0
    assert report["limitations"] == list(LIMITATIONS)


def test_load_registry_rejects_a_non_registry_document(tmp_path: Path) -> None:
    path = tmp_path / "bad.json"
    path.write_text('{"not": "a registry"}', encoding="utf-8")
    with pytest.raises(HoneytokenError, match="failed validation"):
        load_registry(path)


def test_honeytoken_slug_validator_rejects_bad_value() -> None:
    with pytest.raises(ValueError, match="hex"):
        Honeytoken(token_type="web_beacon", label="x", trap="t", slug="NOPE")  # noqa: S106


def test_cli_honeytoken_gen_and_scan_flow(tmp_path: Path) -> None:
    registry = tmp_path / "reg.json"
    gen = runner.invoke(
        app,
        [
            "apollo",
            "honeytoken-gen",
            "wiki admin page",
            "--type",
            "web_beacon",
            "--base-domain",
            "canary.example.com",
            "--registry",
            str(registry),
        ],
    )
    assert gen.exit_code == ExitCode.OK, gen.output
    token = json.loads(gen.stdout)
    assert token["token_type"] == "web_beacon"  # noqa: S105 - field name, not a secret
    assert stat.S_IMODE(registry.stat().st_mode) == 0o600

    logs = tmp_path / "logs.txt"
    logs.write_text(f"1.2.3.4 GET {token['trap']} 200\nquiet line\n", encoding="utf-8")
    hit = runner.invoke(
        app, ["apollo", "honeytoken-scan", "--registry", str(registry), "--input", str(logs)]
    )
    assert hit.exit_code == ExitCode.FINDINGS, hit.output
    report = json.loads(hit.stdout)
    assert report["triggered"] == 1
    assert len(report["limitations"]) == len(LIMITATIONS)

    clean = tmp_path / "clean.txt"
    clean.write_text("nothing to see here\n", encoding="utf-8")
    ok = runner.invoke(
        app, ["apollo", "honeytoken-scan", "--registry", str(registry), "--input", str(clean)]
    )
    assert ok.exit_code == ExitCode.OK, ok.output
    assert json.loads(ok.stdout)["triggered"] == 0


def test_cli_honeytoken_gen_rejects_unknown_type(tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        ["apollo", "honeytoken-gen", "x", "--type", "bogus", "--base-domain", "canary.example.com"],
    )
    assert result.exit_code == ExitCode.USAGE
