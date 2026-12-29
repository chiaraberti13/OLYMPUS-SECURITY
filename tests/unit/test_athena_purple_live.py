"""Unit tests for the live purple generation core (PURPLE-1 / VAL-2 / VAL-3).

These exercise the pure projection and the signed-evidence sealing with a real
``ScanResult`` value object and the real lab detection rule — no mocks of the
Apollo engine or the signing primitives. The *live* demonstration (a real nmap
scan driving this path) lives in ``tests/live_lab/test_ai_themis_live.py``.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from olympus.apollo.rules import load_rules
from olympus.athena.purple import DetectionResult
from olympus.athena.purple_live import (
    SCAN_EVENT_TYPE,
    SCHEMA_NAME,
    SCHEMA_VERSION,
    run_live_detection_exercise,
    scan_to_telemetry,
    verify_signed_evidence,
)
from olympus.core.enums import Severity, Source
from olympus.core.models import Finding
from olympus.core.references import evidence_reference
from olympus.core.signing import SigningError, generate_keypair
from olympus.themis.model import ScanResult
from olympus.themis.states import ExecutionState

pytestmark = pytest.mark.unit

RULES = Path("examples/input/apollo-purple-live")
_FIXED = datetime(2026, 12, 29, 12, 0, 0, tzinfo=UTC)


def _finding(title: str) -> Finding:
    return Finding(
        asset_id="asset-127-0-0-1",
        source=Source.THEMIS,
        title=title,
        severity=Severity.MEDIUM,
    )


def _result(*titles: str, state: ExecutionState = ExecutionState.LIVE) -> ScanResult:
    return ScanResult(
        scanner="nmap",
        state=state,
        target="127.0.0.1",
        findings=[_finding(t) for t in titles],
    )


def test_projection_is_one_event_per_observed_service() -> None:
    events = scan_to_telemetry(_result("Open port 8080/tcp (http) — svc", "Open port 22/tcp (ssh)"))
    assert len(events) == 2
    assert {e.event_type for e in events} == {SCAN_EVENT_TYPE}
    assert {e.attributes["action"] for e in events} == {"service-scan"}
    ports = sorted(e.attributes.get("port", "") for e in events)
    assert ports == ["22", "8080"]


def test_projection_records_the_scan_even_with_no_open_service() -> None:
    # The discovery action itself is real telemetry: a scan that opened nothing
    # still proves a network-service-discovery action occurred.
    events = scan_to_telemetry(_result())
    assert len(events) == 1
    assert events[0].attributes["action"] == "service-scan"


def test_a_real_scan_detects_the_planned_technique() -> None:
    rules = load_rules(RULES)
    result = run_live_detection_exercise(_result("Open port 8080/tcp (http)"), rules, ["T1046"])
    by_tech = {o.technique: o.result for o in result.report.outcomes}
    assert by_tech["T1046"] is DetectionResult.DETECTED
    assert result.report.has_gaps is False


def test_an_uncovered_planned_technique_is_an_honest_gap() -> None:
    # A technique the lab rule set does not cover is never scored as detected just
    # because a scan ran: it is a real detection gap (VAL-3's honesty invariant).
    rules = load_rules(RULES)
    result = run_live_detection_exercise(
        _result("Open port 8080/tcp (http)"), rules, ["T1046", "T1486"]
    )
    by_tech = {o.technique: o.result for o in result.report.outcomes}
    assert by_tech["T1046"] is DetectionResult.DETECTED
    assert by_tech["T1486"] is DetectionResult.MISSED
    assert result.report.has_gaps is True


def test_unsigned_exercise_writes_no_evidence_and_has_no_reference() -> None:
    rules = load_rules(RULES)
    result = run_live_detection_exercise(_result("Open port 8080/tcp (http)"), rules, ["T1046"])
    assert result.evidence_path is None
    assert result.evidence_reference is None


def test_signed_evidence_is_written_verifiable_and_a_valid_reference(tmp_path: Path) -> None:
    private_pem, public_pem = generate_keypair()
    rules = load_rules(RULES)
    path = tmp_path / "exercise.evidence.json"
    result = run_live_detection_exercise(
        _result("Open port 8080/tcp (http)"),
        rules,
        ["T1046"],
        private_pem=private_pem,
        evidence_path=str(path),
        now=_FIXED,
    )
    assert result.evidence_path == str(path)
    assert path.exists() and Path(f"{path}.sig").exists()
    # The digest is a real VAL-2 evidence reference (64-hex SHA-256).
    assert result.evidence_reference is not None
    assert evidence_reference(result.evidence_reference) == result.evidence_reference
    # The signature verifies with the trusted key...
    assert verify_signed_evidence(str(path), public_pem=public_pem) is True
    # ...and fails with a different trusted key (tamper-evidence).
    _, other_public = generate_keypair()
    with pytest.raises(SigningError):
        verify_signed_evidence(str(path), public_pem=other_public)


def test_evidence_records_the_real_execution_state_and_is_versioned(tmp_path: Path) -> None:
    private_pem, _ = generate_keypair()
    rules = load_rules(RULES)
    path = tmp_path / "exercise.evidence.json"
    result = run_live_detection_exercise(
        _result("Open port 8080/tcp (http)"),
        rules,
        ["T1046"],
        private_pem=private_pem,
        evidence_path=str(path),
        now=_FIXED,
    )
    doc = result.evidence.to_dict()
    assert doc["schema_name"] == SCHEMA_NAME
    assert doc["schema_version"] == SCHEMA_VERSION
    assert doc["execution_state"] == ExecutionState.LIVE.value
    assert doc["engine"] == "nmap"
    assert doc["target"] == "127.0.0.1"


def test_evidence_digest_is_deterministic_for_the_same_exercise(tmp_path: Path) -> None:
    private_pem, _ = generate_keypair()
    rules = load_rules(RULES)
    first = run_live_detection_exercise(
        _result("Open port 8080/tcp (http)"),
        rules,
        ["T1046"],
        private_pem=private_pem,
        evidence_path=str(tmp_path / "a.json"),
        now=_FIXED,
    )
    second = run_live_detection_exercise(
        _result("Open port 8080/tcp (http)"),
        rules,
        ["T1046"],
        private_pem=private_pem,
        evidence_path=str(tmp_path / "b.json"),
        now=_FIXED,
    )
    assert first.evidence_reference == second.evidence_reference
