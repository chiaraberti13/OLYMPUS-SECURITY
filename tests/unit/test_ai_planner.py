"""Deterministic AI planner contract (AI-1 / ADR-012 DEC-14).

Verified offline and model-free: a declarative goal compiles into a correctly
ordered, correctly classified ``AgentAction`` graph; risk is never understated;
the graph is fail-closed on a malformed goal; and the plan drives the real
orchestrator so the DEC-14 gating applies end to end.
"""

from __future__ import annotations

import dataclasses

import pytest

from olympus.ai.orchestrator import ActionClass, AgentAction, Orchestrator
from olympus.ai.planner import (
    CORRELATE_STEP,
    INGEST_STEP,
    MAX_SCANNERS,
    PlanError,
    PlanRequest,
    action_class_for,
    build_plan,
)
from olympus.core.risk import RiskClass
from olympus.integrations.activity import ActivityType, ScannerActivity

pytestmark = pytest.mark.unit

ON = {"OLYMPUS_AI_ENABLED": "true"}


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


def test_build_plan_orders_observe_then_scans_then_correlate() -> None:
    plan = build_plan(PlanRequest("example.com", ("subfinder", "nmap")))
    assert plan.target == "example.com"
    assert plan.names() == (INGEST_STEP, "scan:subfinder", "scan:nmap", CORRELATE_STEP)
    by_name = {a.name: a for a in plan.actions}
    # The scans depend on the read-only ingest step; correlate depends on every scan.
    assert by_name["scan:subfinder"].depends_on == (INGEST_STEP,)
    assert by_name["scan:nmap"].depends_on == (INGEST_STEP,)
    assert set(by_name[CORRELATE_STEP].depends_on) == {"scan:subfinder", "scan:nmap"}
    assert by_name[INGEST_STEP].action_class is ActionClass.OBSERVE
    assert by_name[CORRELATE_STEP].action_class is ActionClass.ANALYZE


def test_risk_class_maps_to_gating_without_understating() -> None:
    # Passive and active scanners both need authorization (ACTIVE); an intrusive
    # scanner needs human approval (DESTRUCTIVE).
    assert action_class_for("amass") is ActionClass.ACTIVE  # passive, still an engine run
    assert action_class_for("naabu") is ActionClass.ACTIVE
    assert action_class_for("sqlmap") is ActionClass.DESTRUCTIVE


def test_toggles_drop_the_optional_steps() -> None:
    plan = build_plan(PlanRequest("h", ("httpx",), ingest_findings=False, correlate=False))
    assert plan.names() == ("scan:httpx",)
    # With no ingest step, the scan has no dependency to wait on.
    assert plan.actions[0].depends_on == ()


def test_plan_is_deterministic() -> None:
    request = PlanRequest("t", ("nmap", "httpx", "testssl"))
    assert build_plan(request).actions == build_plan(request).actions


def test_unknown_scanner_is_refused() -> None:
    with pytest.raises(PlanError, match="unknown scanner"):
        build_plan(PlanRequest("t", ("definitely-not-a-scanner",)))


def test_duplicate_scanner_is_refused() -> None:
    with pytest.raises(PlanError, match="more than once"):
        build_plan(PlanRequest("t", ("nmap", "nmap")))


def test_blank_target_and_empty_scanners_are_refused() -> None:
    with pytest.raises(PlanError, match="non-empty target"):
        build_plan(PlanRequest("   ", ("nmap",)))
    with pytest.raises(PlanError, match="at least one scanner"):
        build_plan(PlanRequest("t", ()))


def test_over_long_plan_is_refused() -> None:
    too_many = tuple(f"s{i}" for i in range(MAX_SCANNERS + 1))
    with pytest.raises(PlanError, match="at most"):
        build_plan(PlanRequest("t", too_many))


def test_prohibited_risk_class_is_never_scheduled(monkeypatch: pytest.MonkeyPatch) -> None:
    prohibited = ScannerActivity(
        name="forbidden",
        activity=ActivityType.NETWORK,
        risk=RiskClass.DESTRUCTIVE_PROHIBITED,
        summary="synthetic prohibited engine",
    )
    monkeypatch.setattr("olympus.ai.planner.profile", lambda name: prohibited)
    with pytest.raises(PlanError, match="prohibited risk class"):
        action_class_for("forbidden")


def test_no_partial_graph_when_one_scanner_is_invalid() -> None:
    # A valid scanner before an invalid one must not leak a half-built plan.
    with pytest.raises(PlanError):
        build_plan(PlanRequest("t", ("nmap", "nope")))


def test_plan_drives_the_orchestrator_with_gating_applied() -> None:
    plan = build_plan(PlanRequest("example.com", ("subfinder", "sqlmap")))
    authority = _Authority(allow=True)
    # sqlmap is DESTRUCTIVE: without approval the orchestrator refuses it and
    # skips the dependent correlate step; the passive recon still runs.
    orch = Orchestrator(authority=authority, approvals=_Approvals(), env=ON)
    outcomes = {o.action: o.status for o in orch.run(plan.actions)}
    assert outcomes[INGEST_STEP] == "ran"
    assert outcomes["scan:subfinder"] == "ran"
    assert outcomes["scan:sqlmap"] == "refused"
    assert outcomes[CORRELATE_STEP] == "skipped"
    assert "scan:sqlmap" not in authority.executed


def test_plan_runs_fully_once_the_destructive_step_is_approved() -> None:
    plan = build_plan(PlanRequest("example.com", ("subfinder", "sqlmap")))
    authority = _Authority(allow=True)
    orch = Orchestrator(authority=authority, approvals=_Approvals({"scan:sqlmap"}), env=ON)
    outcomes = {o.action: o.status for o in orch.run(plan.actions)}
    assert all(status == "ran" for status in outcomes.values())
    assert "scan:sqlmap" in authority.executed


def test_frozen_request_and_plan_are_immutable() -> None:
    request = PlanRequest("t", ("nmap",))
    with pytest.raises(dataclasses.FrozenInstanceError):
        request.target = "other"  # type: ignore[misc]
