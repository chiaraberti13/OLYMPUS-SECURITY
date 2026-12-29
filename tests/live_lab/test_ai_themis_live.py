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
from olympus.core.signing import generate_keypair, sign
from olympus.engines.evidence import verify_signed
from olympus.themis.application import ThemisApplicationService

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


def _common_free_port() -> int:
    """A port nmap scans by default and that is free right now."""
    for candidate in (8080, 8000, 3000, 5000, 9090, 8888, 8443):
        probe = socket.socket()
        try:
            probe.bind(("127.0.0.1", candidate))
            probe.close()
            return candidate
        except OSError:
            probe.close()
    pytest.skip("no common nmap-scanned port is free for the lab service")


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
