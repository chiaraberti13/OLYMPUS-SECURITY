"""AI-1 end to end through the real Themis authority, against a loopback target.

This is the live counterpart to ``tests/unit/test_ai_pipeline.py``: the pipeline
runs with the production :class:`~olympus.ai.themis_authority.ThemisExecutionAuthority`
instead of a double, so a real engine (nmap) executes under the real Themis
sandbox against a throw-away service this test starts on 127.0.0.1. The scope
allows exactly that address, so nothing outside the machine is contacted.

Opt-in only (``make test-live-lab`` / OLYMPUS_RUN_LIVE_LAB_TESTS=1): needs a
world-readable ``nmap`` on PATH (the Themis sandbox runs it as an unprivileged
user). What it proves that the offline tests cannot: plan -> gate -> authorize
-> real execution -> checkpoint -> independent verification holds for a real
run, and that an out-of-scope or unauthorized action is refused end to end.
"""

from __future__ import annotations

import json
import shutil
import socket
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from olympus.ai.agents import run_purple_cycle
from olympus.ai.orchestrator import ActionClass, AgentAction, GateDecision, gate_for
from olympus.ai.pipeline import run_goal
from olympus.ai.planner import PlanRequest
from olympus.ai.recovery import resume_run
from olympus.ai.themis_authority import ThemisExecutionAuthority
from olympus.apollo.rules import load_rules
from olympus.athena.purple_live import run_live_detection_exercise, verify_signed_evidence
from olympus.core.references import evidence_reference
from olympus.core.signing import generate_keypair, sign
from olympus.engines.evidence import verify_signed
from olympus.themis.application import ThemisApplicationService

_PURPLE_LIVE_RULES = Path("examples/input/apollo-purple-live")

pytestmark = pytest.mark.live_lab

_AI_ENV = {"OLYMPUS_AI_ENABLED": "1"}


class _ApproveAll:
    """Approval gate double: a lab operator who approves every step."""

    def is_approved(self, action: AgentAction) -> bool:
        return True


class _Quiet(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = b"<html><title>Olympus synthetic lab</title></html>"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return None


#: Ports inside nmap's fast top-100 set (``-F``) so a scan reliably observes the
#: lab service. A port outside this set would be silently missed by ``-F``.
_SCANNED_PORTS = (8080, 8000, 8443, 8888, 5000)


def _common_free_port() -> int:
    """A port nmap ``-F`` scans and that the lab server can bind right now.

    The probe mirrors the server's ``allow_reuse_address`` (SO_REUSEADDR): without
    it a port left in TIME_WAIT by a previous test would be rejected here even
    though the server could bind it, pushing selection onto a port ``-F`` does not
    scan — the real cause of this suite's earlier flakiness.
    """
    for candidate in _SCANNED_PORTS:
        probe = socket.socket()
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind(("127.0.0.1", candidate))
            probe.close()
            return candidate
        except OSError:
            probe.close()
    pytest.skip("no nmap -F scanned port is free for the lab service")


@pytest.fixture
def lab_port() -> Iterator[int]:
    if shutil.which("nmap") is None:
        pytest.skip("nmap is not on PATH")
    port = _common_free_port()
    server = ThreadingHTTPServer(("127.0.0.1", port), _Quiet)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        server.shutdown()
        server.server_close()


def _scope(tmp_path: Path, host: str = "127.0.0.1") -> Path:
    scope = tmp_path / "scope.json"
    scope.write_text(
        json.dumps(
            {
                "schema_name": "olympus.themis-scope",
                "schema_version": "1.0.0",
                "allowed_hosts": [host],
            }
        ),
        encoding="utf-8",
    )
    return scope


def _service() -> ThemisApplicationService:
    # Kernel isolation has its own contract tests; the process is still really
    # sandboxed (unprivileged user, resource caps) by the runner.
    return ThemisApplicationService(isolation_verifier=lambda: None)


def _authority(scope: Path, **changes: object) -> ThemisExecutionAuthority:
    values: dict[str, object] = {
        "scope_path": scope,
        "target": "127.0.0.1",
        "target_kind": "host",
        "authorized": True,
        "live_enabled": True,
        "timeout_seconds": 120.0,
        "service": _service(),
    }
    values.update(changes)
    return ThemisExecutionAuthority(**values)  # type: ignore[arg-type]


def test_pipeline_runs_a_real_nmap_scan_end_to_end(tmp_path: Path, lab_port: int) -> None:
    scope = _scope(tmp_path)
    authority = _authority(scope)
    result = run_goal(
        PlanRequest(target="127.0.0.1", scanners=("nmap",)),
        authority,
        _ApproveAll(),
        env=_AI_ENV,
    )
    # The whole trail is sound: plan -> gate -> authorize -> execute -> verify.
    assert result.ok, result.verification.to_dict()
    assert result.verification.ok
    # The scan really ran through Themis (not skipped, not refused).
    assert authority.executed == ["scan:nmap"]
    scan = next(o for o in result.outcomes if o.action == "scan:nmap")
    assert scan.status == "ran"
    assert "live" in scan.detail
    # nmap is an ACTIVE action, so it needed authorization — the gate agrees.
    scan_action = next(a for a in result.plan.actions if a.name == "scan:nmap")
    assert scan_action.action_class is ActionClass.ACTIVE
    assert gate_for(ActionClass.ACTIVE) is GateDecision.REQUIRES_AUTHORIZATION


def test_out_of_scope_target_is_refused_without_running_nmap(tmp_path: Path, lab_port: int) -> None:
    # Scope authorizes a different host, so the loopback target is out of scope.
    scope = _scope(tmp_path, host="203.0.113.10")
    authority = _authority(scope)
    result = run_goal(
        PlanRequest(target="127.0.0.1", scanners=("nmap",)),
        authority,
        _ApproveAll(),
        env=_AI_ENV,
    )
    assert authority.executed == []  # nmap never started
    scan = next(o for o in result.outcomes if o.action == "scan:nmap")
    assert scan.status == "refused"


def test_unauthorized_engagement_is_refused_without_running_nmap(
    tmp_path: Path, lab_port: int
) -> None:
    scope = _scope(tmp_path)
    authority = _authority(scope, authorized=False)
    result = run_goal(
        PlanRequest(target="127.0.0.1", scanners=("nmap",)),
        authority,
        _ApproveAll(),
        env=_AI_ENV,
    )
    assert authority.executed == []
    scan = next(o for o in result.outcomes if o.action == "scan:nmap")
    assert scan.status == "refused"


def test_real_run_leaves_signed_verifiable_evidence(tmp_path: Path, lab_port: int) -> None:
    private_pem, public_pem = generate_keypair()
    scope = _scope(tmp_path)
    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir()
    authority = _authority(
        scope,
        evidence_dir=evidence_dir,
        evidence_signer=lambda data: sign(data, private_pem),
    )
    result = run_goal(
        PlanRequest(target="127.0.0.1", scanners=("nmap",)),
        authority,
        _ApproveAll(),
        env=_AI_ENV,
    )
    assert result.ok
    # A signed evidence manifest was written for the real run and verifies.
    assert len(authority.evidence_written) == 1
    manifest = authority.evidence_written[0]
    assert manifest.exists() and manifest.with_suffix(".json.sig").exists()
    evidence = verify_signed(manifest, public_pem=public_pem)
    assert evidence.scope.allowed_hosts == ["127.0.0.1"]
    scan = next(o for o in result.outcomes if o.action == "scan:nmap")
    assert "signed evidence" in scan.detail


def test_purple_cycle_over_a_real_scan(tmp_path: Path, lab_port: int) -> None:
    scope = _scope(tmp_path)
    authority = _authority(scope)
    report = run_purple_cycle(
        PlanRequest(target="127.0.0.1", scanners=("nmap",)),
        authority,
        _ApproveAll(),
        env=_AI_ENV,
    )
    # The cycle ran over a real nmap scan and is sound.
    assert report.ok
    assert "scan:nmap" in report.red.executed
    # The open lab port is a real observed finding that flows into remediation,
    # and every remediation proposal requires a retest before it can close.
    assert report.red.observed_findings
    assert report.remediation
    assert all(not proposal.resolved for proposal in report.remediation)
    assert all(proposal.retest_action for proposal in report.remediation)


def test_resume_does_not_rerun_a_completed_real_scan(tmp_path: Path, lab_port: int) -> None:
    scope = _scope(tmp_path)
    first = _authority(scope)
    result = run_goal(
        PlanRequest(target="127.0.0.1", scanners=("nmap",)),
        first,
        _ApproveAll(),
        env=_AI_ENV,
    )
    assert first.executed == ["scan:nmap"]  # the real scan ran once
    # Resume from the checkpoint with a fresh authority: the completed scan is
    # trusted and nmap is NOT executed a second time (no repeated active effect).
    resumed = _authority(scope)
    report = resume_run(
        result.plan.actions,
        result.checkpoint,
        resumed,
        _ApproveAll(),
        env=_AI_ENV,
    )
    assert "scan:nmap" in report.trusted
    assert resumed.executed == []  # nmap never ran again on resume
    assert report.ok


def test_live_purple_generation_detects_scan_and_signs_evidence(
    tmp_path: Path, lab_port: int
) -> None:
    # PURPLE-1 / VAL-3 residue, live: a *real* nmap scan generates the telemetry
    # (not a replay), the same Apollo engine scores detection of the planned
    # ATT&CK technique, and VAL-2's signed retest evidence is emitted and verified.
    private_pem, public_pem = generate_keypair()
    scope = _scope(tmp_path)
    authority = _authority(scope)
    run_goal(
        PlanRequest(target="127.0.0.1", scanners=("nmap",)),
        authority,
        _ApproveAll(),
        env=_AI_ENV,
    )
    # The real scan result Themis produced (live), not a hand-built fixture. The
    # network-service-discovery action (ATT&CK T1046) really ran whether or not a
    # port parsed into a finding, so detection of the scan does not hinge on count.
    scan_result = authority.results["scan:nmap"]
    assert scan_result.state.value == "live"

    rules = load_rules(_PURPLE_LIVE_RULES)
    evidence_path = tmp_path / "purple-exercise.evidence.json"
    exercise = run_live_detection_exercise(
        scan_result,
        rules,
        ["T1046"],
        private_pem=private_pem,
        evidence_path=str(evidence_path),
    )
    # ATT&CK T1046 (network service discovery) is detected from the real scan's
    # own telemetry: the fourth ring ATT&CK <-> rule <-> telemetry <-> outcome.
    by_tech = {o.technique: o.result.value for o in exercise.report.outcomes}
    assert by_tech["T1046"] == "detected"
    assert exercise.report.has_gaps is False
    # The signed evidence is on disk, verifies, and its digest is a real VAL-2
    # evidence reference a lifecycle closure can cite.
    assert evidence_path.exists() and Path(f"{evidence_path}.sig").exists()
    assert verify_signed_evidence(str(evidence_path), public_pem=public_pem) is True
    assert exercise.evidence_reference is not None
    assert evidence_reference(exercise.evidence_reference) == exercise.evidence_reference


def test_live_purple_reports_an_uncovered_technique_as_a_gap(tmp_path: Path, lab_port: int) -> None:
    # Honesty invariant (VAL-3): a technique the lab detections do not cover is a
    # real gap on a real scan, never scored as detected because a scan ran.
    scope = _scope(tmp_path)
    authority = _authority(scope)
    run_goal(
        PlanRequest(target="127.0.0.1", scanners=("nmap",)),
        authority,
        _ApproveAll(),
        env=_AI_ENV,
    )
    rules = load_rules(_PURPLE_LIVE_RULES)
    exercise = run_live_detection_exercise(
        authority.results["scan:nmap"], rules, ["T1046", "T1486"]
    )
    by_tech = {o.technique: o.result.value for o in exercise.report.outcomes}
    assert by_tech["T1046"] == "detected"
    assert by_tech["T1486"] == "missed"
    assert exercise.report.has_gaps is True
