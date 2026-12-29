"""Deterministic run-verifier contract (AI-1 / ADR-012 DEC-14).

Verified offline: a sound run (built by the real planner and run by the real
orchestrator) verifies clean; a drifted, mis-gated, truncated, padded or
over-budget trail is caught; and the report is deterministic and fail-closed.
"""

from __future__ import annotations

import pytest

from olympus.ai.orchestrator import (
    ActionClass,
    AgentAction,
    Budget,
    GateDecision,
    Orchestrator,
    OrchestratorCheckpoint,
    OrchestratorError,
    StepOutcome,
)
from olympus.ai.planner import PlanRequest, build_plan
from olympus.ai.verifier import verify_checkpoint_dict, verify_run

pytestmark = pytest.mark.unit

ON = {"OLYMPUS_AI_ENABLED": "true"}


class _Authority:
    def __init__(self, *, allow: bool = True) -> None:
        self.allow = allow

    def authorize(self, action: AgentAction) -> bool:
        return self.allow

    def execute(self, action: AgentAction) -> str:
        return f"ran {action.name}"


class _Approvals:
    def __init__(self, approved: set[str] | None = None) -> None:
        self.approved = approved or set()

    def is_approved(self, action: AgentAction) -> bool:
        return action.name in self.approved


def _ran(name: str, cls: ActionClass, decision: GateDecision) -> StepOutcome:
    return StepOutcome(name, cls, decision, "ran", "")


def test_a_sound_run_verifies_clean_end_to_end() -> None:
    plan = build_plan(PlanRequest("example.com", ("subfinder", "nmap")))
    orch = Orchestrator(authority=_Authority(), approvals=_Approvals(), env=ON)
    outcomes = orch.run(plan.actions)
    report = verify_run(plan.actions, outcomes, checkpoint=orch.checkpoint())
    assert report.ok
    assert report.to_dict()["ok"] is True
    assert report.to_dict()["violations"] == []


def test_gate_mismatch_is_caught() -> None:
    actions = [AgentAction("a", ActionClass.ACTIVE)]
    # ACTIVE must be REQUIRES_AUTHORIZATION; claim AUTONOMOUS instead.
    outcomes = [_ran("a", ActionClass.ACTIVE, GateDecision.AUTONOMOUS)]
    report = verify_run(actions, outcomes)
    assert not report.ok
    assert [v.code for v in report.violations] == ["gate-mismatch"]


def test_missing_and_unknown_outcomes_are_caught() -> None:
    actions = [AgentAction("a", ActionClass.OBSERVE)]
    outcomes = [_ran("b", ActionClass.OBSERVE, GateDecision.AUTONOMOUS)]
    codes = {v.code for v in verify_run(actions, outcomes).violations}
    assert codes == {"missing-outcome", "unknown-outcome"}


def test_invalid_status_is_caught() -> None:
    actions = [AgentAction("a", ActionClass.OBSERVE)]
    outcomes = [StepOutcome("a", ActionClass.OBSERVE, GateDecision.AUTONOMOUS, "sprinted", "")]
    assert [v.code for v in verify_run(actions, outcomes).violations] == ["invalid-status"]


def test_duplicate_outcome_is_caught() -> None:
    actions = [AgentAction("a", ActionClass.OBSERVE)]
    good = _ran("a", ActionClass.OBSERVE, GateDecision.AUTONOMOUS)
    report = verify_run(actions, [good, good])
    assert "duplicate-outcome" in {v.code for v in report.violations}


def test_ran_with_unmet_dependency_is_caught() -> None:
    actions = [
        AgentAction("dep", ActionClass.ACTIVE),
        AgentAction("child", ActionClass.OBSERVE, depends_on=("dep",)),
    ]
    outcomes = [
        StepOutcome("dep", ActionClass.ACTIVE, GateDecision.REQUIRES_AUTHORIZATION, "refused", ""),
        _ran("child", ActionClass.OBSERVE, GateDecision.AUTONOMOUS),
    ]
    assert "ran-with-unmet-dependency" in {v.code for v in verify_run(actions, outcomes).violations}


def test_unjustified_skip_is_caught() -> None:
    actions = [
        AgentAction("dep", ActionClass.OBSERVE),
        AgentAction("child", ActionClass.OBSERVE, depends_on=("dep",)),
    ]
    outcomes = [
        _ran("dep", ActionClass.OBSERVE, GateDecision.AUTONOMOUS),
        StepOutcome("child", ActionClass.OBSERVE, GateDecision.AUTONOMOUS, "skipped", ""),
    ]
    assert "unjustified-skip" in {v.code for v in verify_run(actions, outcomes).violations}


def test_legitimate_skip_is_not_flagged() -> None:
    actions = [
        AgentAction("dep", ActionClass.DESTRUCTIVE),
        AgentAction("child", ActionClass.OBSERVE, depends_on=("dep",)),
    ]
    outcomes = [
        StepOutcome(
            "dep", ActionClass.DESTRUCTIVE, GateDecision.REQUIRES_HUMAN_APPROVAL, "refused", ""
        ),
        StepOutcome("child", ActionClass.OBSERVE, GateDecision.AUTONOMOUS, "skipped", ""),
    ]
    assert verify_run(actions, outcomes).ok


def test_budget_exceeded_is_caught() -> None:
    actions = [AgentAction("a", ActionClass.OBSERVE)]
    outcomes = [_ran("a", ActionClass.OBSERVE, GateDecision.AUTONOMOUS)]
    checkpoint = OrchestratorCheckpoint(completed=("a",), calls_spent=5, tokens_spent=900)
    report = verify_run(
        actions, outcomes, budget=Budget(max_calls=3, max_tokens=1000), checkpoint=checkpoint
    )
    assert "budget-exceeded" in {v.code for v in report.violations}


def test_checkpoint_drift_is_caught() -> None:
    actions = [AgentAction("a", ActionClass.OBSERVE)]
    outcomes = [_ran("a", ActionClass.OBSERVE, GateDecision.AUTONOMOUS)]
    # The checkpoint claims a ran step that the outcomes do not show.
    checkpoint = OrchestratorCheckpoint(completed=("a", "ghost"))
    assert "checkpoint-drift" in {
        v.code for v in verify_run(actions, outcomes, checkpoint=checkpoint).violations
    }


def test_verify_checkpoint_dict_parses_then_verifies() -> None:
    plan = build_plan(PlanRequest("t", ("httpx",), correlate=False))
    orch = Orchestrator(authority=_Authority(), approvals=_Approvals(), env=ON)
    outcomes = orch.run(plan.actions)
    data = orch.checkpoint().to_dict()
    assert verify_checkpoint_dict(plan.actions, outcomes, data).ok


def test_verify_checkpoint_dict_rejects_malformed_checkpoint() -> None:
    actions = [AgentAction("a", ActionClass.OBSERVE)]
    outcomes = [_ran("a", ActionClass.OBSERVE, GateDecision.AUTONOMOUS)]
    with pytest.raises(OrchestratorError):
        verify_checkpoint_dict(actions, outcomes, {"calls_spent": -1})


def test_report_is_deterministic_and_sorted() -> None:
    actions = [AgentAction("a", ActionClass.ACTIVE), AgentAction("b", ActionClass.ACTIVE)]
    outcomes = [
        _ran("b", ActionClass.ACTIVE, GateDecision.AUTONOMOUS),
        _ran("a", ActionClass.ACTIVE, GateDecision.AUTONOMOUS),
    ]
    first = verify_run(actions, outcomes).violations
    second = verify_run(actions, outcomes).violations
    assert first == second
    assert [v.action for v in first] == ["a", "b"]  # sorted by action
