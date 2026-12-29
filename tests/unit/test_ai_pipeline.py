"""AI orchestration pipeline contract (AI-1 / ADR-012 DEC-14).

Verified offline with injected ports: a goal is planned, run through the gated
orchestrator and verified in one call; the result always carries the verdict;
and the pipeline stays fail-closed (flag off, malformed goal, gating applied).
"""

from __future__ import annotations

import pytest

from olympus.ai.orchestrator import AgentAction, Budget, OrchestratorDisabledError
from olympus.ai.pipeline import PipelineResult, run_goal
from olympus.ai.planner import CORRELATE_STEP, INGEST_STEP, PlanError, PlanRequest

pytestmark = pytest.mark.unit

ON = {"OLYMPUS_AI_ENABLED": "true"}
OFF: dict[str, str] = {}


class _Authority:
    def __init__(self, *, allow: bool = True) -> None:
        self.allow = allow
        self.executed: list[str] = []

    def authorize(self, action: AgentAction) -> bool:
        return self.allow

    def execute(self, action: AgentAction) -> str:
        self.executed.append(action.name)
        return f"ran {action.name}"


class _Approvals:
    def __init__(self, approved: set[str] | None = None) -> None:
        self.approved = approved or set()

    def is_approved(self, action: AgentAction) -> bool:
        return action.name in self.approved


def test_run_goal_plans_runs_and_verifies_clean() -> None:
    result = run_goal(
        PlanRequest("example.com", ("subfinder", "nmap")),
        _Authority(),
        _Approvals(),
        env=ON,
    )
    assert isinstance(result, PipelineResult)
    assert result.ok
    statuses = {o.action: o.status for o in result.outcomes}
    assert statuses[INGEST_STEP] == "ran"
    assert statuses["scan:subfinder"] == "ran"
    assert statuses[CORRELATE_STEP] == "ran"
    # The verifier agrees with the orchestrator's own checkpoint.
    assert set(result.checkpoint.completed) == {o.action for o in result.outcomes}


def test_run_goal_is_fail_closed_when_the_flag_is_off() -> None:
    with pytest.raises(OrchestratorDisabledError):
        run_goal(PlanRequest("h", ("nmap",)), _Authority(), _Approvals(), env=OFF)


def test_run_goal_refuses_a_malformed_goal_before_running() -> None:
    authority = _Authority()
    with pytest.raises(PlanError):
        run_goal(PlanRequest("h", ("nope-not-a-scanner",)), authority, _Approvals(), env=ON)
    # Nothing executed: the planner refused before the orchestrator ran.
    assert authority.executed == []


def test_gating_is_applied_and_the_run_stays_sound() -> None:
    # sqlmap is DESTRUCTIVE: without approval it is refused and correlate is
    # skipped, yet the run is still internally sound, so the verifier passes.
    result = run_goal(
        PlanRequest("example.com", ("subfinder", "sqlmap")),
        _Authority(),
        _Approvals(),
        env=ON,
    )
    statuses = {o.action: o.status for o in result.outcomes}
    assert statuses["scan:sqlmap"] == "refused"
    assert statuses[CORRELATE_STEP] == "skipped"
    assert result.ok  # a correctly-gated refusal is sound, not a violation


def test_budget_is_enforced_and_surfaced() -> None:
    # A one-call budget lets only the ingest step run; the scans are refused for
    # budget and correlate is skipped — still a sound, verified run.
    result = run_goal(
        PlanRequest("example.com", ("subfinder", "nmap")),
        _Authority(),
        _Approvals(),
        budget=Budget(max_calls=1),
        env=ON,
    )
    statuses = {o.action: o.status for o in result.outcomes}
    assert statuses[INGEST_STEP] == "ran"
    assert statuses["scan:subfinder"] == "refused"
    assert result.ok
    assert result.checkpoint.calls_spent == 1


def test_to_dict_is_serialisable_and_carries_the_verdict() -> None:
    result = run_goal(
        PlanRequest("t", ("httpx",), correlate=False), _Authority(), _Approvals(), env=ON
    )
    data = result.to_dict()
    assert data["schema_name"] == "olympus.ai-pipeline-result"
    assert data["target"] == "t"
    assert data["verification"]["ok"] is True
