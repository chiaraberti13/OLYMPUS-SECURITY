"""Self-healing resume (AI-5): the two recovery invariants, offline.

The authority is an injected double that counts how many times each action is
executed, so the tests prove directly that a completed active step is never
replayed on resume and that a step whose authorization was withdrawn is refused
(re-gated), not re-run. The live counterpart is in
tests/live_lab/test_ai_themis_live.py.
"""

from __future__ import annotations

import pytest

from olympus.ai.orchestrator import (
    AgentAction,
    OrchestratorCheckpoint,
    OrchestratorDisabledError,
)
from olympus.ai.planner import PlanRequest, build_plan
from olympus.ai.recovery import RecoveryError, resume_run
from olympus.ai.themis_authority import scanner_of

pytestmark = pytest.mark.unit

ON = {"OLYMPUS_AI_ENABLED": "1"}
OFF: dict[str, str] = {}


class _CountingAuthority:
    """Counts executions per action; authorizes scans only when ``authorized``."""

    def __init__(self, *, authorized: bool = True) -> None:
        self.authorized = authorized
        self.exec_count: dict[str, int] = {}

    def authorize(self, action: AgentAction) -> bool:
        if scanner_of(action.name) is None:
            return True
        return self.authorized

    def execute(self, action: AgentAction) -> str:
        self.exec_count[action.name] = self.exec_count.get(action.name, 0) + 1
        return f"ran {action.name}"


class _ApproveAll:
    def is_approved(self, action: AgentAction) -> bool:
        return True


def _actions() -> list[AgentAction]:
    return list(build_plan(PlanRequest(target="h", scanners=("nmap",))).actions)


def _checkpoint(completed: tuple[str, ...]) -> OrchestratorCheckpoint:
    return OrchestratorCheckpoint(completed=completed)


def test_completed_active_step_is_trusted_and_never_replayed() -> None:
    authority = _CountingAuthority()
    # The active scan already completed before the interruption.
    report = resume_run(
        _actions(),
        _checkpoint(("ingest-findings", "scan:nmap")),
        authority,
        _ApproveAll(),
        env=ON,
    )
    # The scan is trusted (restored), not executed again — no repeated active effect.
    assert "scan:nmap" in report.trusted
    assert authority.exec_count.get("scan:nmap", 0) == 0
    # The remaining analysis step runs now.
    assert "correlate" in report.reauthorized
    assert report.ok


def test_resume_refuses_an_active_step_whose_authorization_was_withdrawn() -> None:
    authority = _CountingAuthority(authorized=False)
    report = resume_run(
        _actions(),
        _checkpoint(("ingest-findings",)),  # scan not yet done
        authority,
        _ApproveAll(),
        env=ON,
    )
    # Re-gated and refused on resume — never run.
    assert "scan:nmap" in report.refused_on_resume
    assert authority.exec_count.get("scan:nmap", 0) == 0
    assert not report.ok


def test_tampered_checkpoint_cannot_vouch_for_a_step_with_unmet_dependencies() -> None:
    authority = _CountingAuthority(authorized=False)
    # The checkpoint falsely claims the final analysis completed, but the scan it
    # depends on is refused now, so the analysis cannot be trusted.
    report = resume_run(
        _actions(),
        _checkpoint(("correlate",)),
        authority,
        _ApproveAll(),
        env=ON,
    )
    assert "correlate" not in report.trusted
    assert any(o.action == "correlate" and o.status == "skipped" for o in report.outcomes)


def test_malformed_checkpoint_fails_closed() -> None:
    authority = _CountingAuthority()
    with pytest.raises(RecoveryError):
        resume_run(
            _actions(),
            {"schema_name": "wrong", "completed": "not-a-list"},
            authority,
            _ApproveAll(),
            env=ON,
        )


def test_resume_fails_closed_when_ai_layer_disabled() -> None:
    authority = _CountingAuthority()
    with pytest.raises(OrchestratorDisabledError):
        resume_run(
            _actions(),
            _checkpoint(("ingest-findings",)),
            authority,
            _ApproveAll(),
            env=OFF,
        )


def test_report_to_dict_is_versioned_and_consistent() -> None:
    authority = _CountingAuthority()
    report = resume_run(
        _actions(),
        _checkpoint(("ingest-findings", "scan:nmap")),
        authority,
        _ApproveAll(),
        env=ON,
    )
    payload = report.to_dict()
    assert payload["schema_name"] == "olympus.ai-recovery"
    assert payload["schema_version"] == "1.0.0"
    assert payload["ok"] is True
    assert "scan:nmap" in payload["trusted"]
