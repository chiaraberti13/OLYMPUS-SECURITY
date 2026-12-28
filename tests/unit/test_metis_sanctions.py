"""Metis sanctions / watchlist screening (INTEL-2).

Offline parsing and deterministic exact matching are the core; a live
OpenSanctions source is exercised over an injected HTTP client; the CLI command
exits 1 on a potential match and 0 when clear, and the report never over-reads a
hit as a determination.
"""

from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest
from typer.testing import CliRunner

from olympus.cli import app
from olympus.core.exit_codes import ExitCode
from olympus.core.http import HttpRequestError, HttpResponse
from olympus.metis.sanctions import (
    LIMITATIONS,
    OpenSanctionsSearchSource,
    ScreeningError,
    export_screening_report,
    parse_opensanctions,
    screen_subject,
)

runner = CliRunner()

# An OpenSanctions-shaped synthetic dataset (no real sanctioned entities).
_DATASET = json.dumps(
    [
        {
            "id": "ofac-0001",
            "schema": "Organization",
            "datasets": ["us_ofac_sdn"],
            "properties": {
                "name": ["Acme Front Company"],
                "alias": ["ACME Front Co.", "Acme Holdings LLC"],
                "topics": ["sanction"],
            },
        },
        {
            "id": "eu-0002",
            "schema": "Person",
            "datasets": ["eu_fsf"],
            "properties": {"name": ["John Q. Testsubject"], "topics": ["sanction.linked"]},
        },
        {"id": "broken", "schema": "Thing", "properties": {"note": ["no name here"]}},
    ]
)


class _FakeHttp:
    def __init__(self, status: int = 200, body: str = "", raise_error: bool = False) -> None:
        self._status = status
        self._body = body
        self._raise = raise_error
        self.calls = 0
        self.last_url = ""

    def get(self, url: str, *, headers: dict[str, str] | None = None) -> HttpResponse:
        self.calls += 1
        self.last_url = url
        if self._raise:
            raise HttpRequestError("unreachable")
        return HttpResponse(status_code=self._status, body=self._body)


def test_parse_opensanctions_reads_array_envelope_and_ndjson() -> None:
    entries = parse_opensanctions(_DATASET)
    # The nameless record is dropped, not guessed.
    assert [e.entity_id for e in entries] == ["ofac-0001", "eu-0002"]
    acme = entries[0]
    assert acme.name == "Acme Front Company"
    assert "Acme Holdings LLC" in acme.aliases
    assert acme.datasets == ("us_ofac_sdn",)

    envelope = json.dumps({"results": json.loads(_DATASET)})
    assert len(parse_opensanctions(envelope)) == 2

    ndjson = "\n".join(json.dumps(r) for r in json.loads(_DATASET))
    assert len(parse_opensanctions(ndjson)) == 2


def test_parse_opensanctions_rejects_malformed() -> None:
    with pytest.raises(ScreeningError, match="empty"):
        parse_opensanctions("   ")
    with pytest.raises(ScreeningError, match="results"):
        parse_opensanctions(json.dumps({"nope": []}))
    with pytest.raises(ScreeningError, match="NDJSON"):
        parse_opensanctions('{"id": "a", "properties": {"name": ["x"]}}\n{bad')


def test_screen_matches_name_and_alias_case_and_punctuation_insensitively() -> None:
    entries = parse_opensanctions(_DATASET)
    report = screen_subject("  acme   front company ", entries)
    assert not report.is_clear
    assert len(report.matches) == 1
    match = report.matches[0]
    assert match.entity_id == "ofac-0001"
    assert match.match_type == "name"

    alias_report = screen_subject("acme holdings llc", entries)
    assert len(alias_report.matches) == 1
    assert alias_report.matches[0].match_type == "alias"


def test_screen_is_clear_for_unlisted_subject_but_states_limitations() -> None:
    entries = parse_opensanctions(_DATASET)
    report = screen_subject("Totally Unlisted Ltd", entries)
    assert report.is_clear
    assert report.matches == ()
    assert report.limitations == LIMITATIONS
    payload = report.to_dict()
    assert payload["cleared"] is True
    assert payload["dataset_count"] == 2


def test_screen_rejects_empty_subject() -> None:
    entries = parse_opensanctions(_DATASET)
    with pytest.raises(ScreeningError, match="non-empty"):
        screen_subject("   ", entries)
    with pytest.raises(ScreeningError, match="alphanumeric"):
        screen_subject("!!!", entries)


def test_live_source_parses_results_and_handles_absence() -> None:
    body = json.dumps({"results": json.loads(_DATASET)})
    http = _FakeHttp(status=200, body=body)
    source = OpenSanctionsSearchSource(http)  # type: ignore[arg-type]
    entries = source.fetch("Acme Front Company")
    assert http.calls == 1
    assert (
        "q=Acme" in http.last_url.replace("+", " ").replace("%20", " ") or "q=Acme" in http.last_url
    )
    assert len(entries) == 2

    assert OpenSanctionsSearchSource(_FakeHttp(status=404)).fetch("x") == ()  # type: ignore[arg-type]
    with pytest.raises(ScreeningError, match="HTTP 500"):
        OpenSanctionsSearchSource(_FakeHttp(status=500)).fetch("x")  # type: ignore[arg-type]
    with pytest.raises(ScreeningError, match="request failed"):
        OpenSanctionsSearchSource(_FakeHttp(raise_error=True)).fetch("x")  # type: ignore[arg-type]


def test_export_screening_report_is_owner_only(tmp_path: Path) -> None:
    entries = parse_opensanctions(_DATASET)
    report = screen_subject("Acme Front Company", entries)
    out = tmp_path / "report.json"
    export_screening_report(report, out)
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    loaded = json.loads(out.read_text(encoding="utf-8"))
    assert loaded["match_count"] == 1
    assert loaded["matches"][0]["entity_id"] == "ofac-0001"


def test_cli_screen_offline_exits_findings_on_match(tmp_path: Path) -> None:
    dataset = tmp_path / "sanctions.json"
    dataset.write_text(_DATASET, encoding="utf-8")
    out = tmp_path / "report.json"
    result = runner.invoke(
        app,
        ["metis", "screen", "Acme Front Company", "--input", str(dataset), "--output", str(out)],
    )
    assert result.exit_code == ExitCode.FINDINGS, result.output
    payload = json.loads(result.stdout)
    assert payload["match_count"] == 1
    assert payload["cleared"] is False
    assert stat.S_IMODE(out.stat().st_mode) == 0o600


def test_cli_screen_offline_exits_ok_when_clear(tmp_path: Path) -> None:
    dataset = tmp_path / "sanctions.json"
    dataset.write_text(_DATASET, encoding="utf-8")
    result = runner.invoke(app, ["metis", "screen", "Nobody Inc", "--input", str(dataset)])
    assert result.exit_code == ExitCode.OK, result.output
    assert json.loads(result.stdout)["cleared"] is True


def test_cli_screen_rejects_both_or_neither_mode(tmp_path: Path) -> None:
    dataset = tmp_path / "sanctions.json"
    dataset.write_text(_DATASET, encoding="utf-8")
    both = runner.invoke(app, ["metis", "screen", "x", "--input", str(dataset), "--fetch"])
    assert both.exit_code == ExitCode.USAGE
    neither = runner.invoke(app, ["metis", "screen", "x"])
    assert neither.exit_code == ExitCode.USAGE
