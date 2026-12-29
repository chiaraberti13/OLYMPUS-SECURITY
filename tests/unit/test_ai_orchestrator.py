"""Multi-agent orchestration contract (AI-1 / ADR-012 DEC-14).

Verified offline (authority + approvals are injectable ports): off by default, every
gated action goes through the execution authority (never bypassed), destructive needs
human approval, a refused step blocks its dependents, and the graph is validated.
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
    OrchestratorDisabledError,
    OrchestratorError,
    TaskGraphError,
    gate_for,
)

pytestmark = pytest.mark.unit

ON = {"OLYMPUS_AI_ENABLED": "true"}


class _Authority:
    def __init__(self, *, allow: bool = True) -> None:
        self.allow = allow
        self.authorized: list[str] = []
        self.executed: list[str] = []

    def authorize(self, action: AgentAction) -> bool:
        self.authorized.append(action.name)
        return self.allow

    def execute(self, action: AgentAction) -> str:
        self.executed.append(action.name)
        return f"ran {action.name}"


class _Approvals:
    def __init__(self, approved: set[str] | None = None) -> None:
        self.approved = approved or set()

    def is_approved(self, action: AgentAction) -> bool:
        return action.name in self.approved


def _orch(authority: _Authority, approvals: _Approvals | None = None) -> Orchestrator:
    return Orchestrator(authority=authority, approvals=approvals or _Approvals(), env=ON)


def test_gate_matrix() -> None:
    assert gate_for(ActionClass.OBSERVE) is GateDecision.AUTONOMOUS
    assert gate_for(ActionClass.ANALYZE) is GateDecision.AUTONOMOUS
    assert gate_for(ActionClass.ACTIVE) is GateDecision.REQUIRES_AUTHORIZATION
    assert gate_for(ActionClass.DESTRUCTIVE) is GateDecision.REQUIRES_HUMAN_APPROVAL


def test_disabled_by_default() -> None:
    orch = Orchestrator(authority=_Authority(), approvals=_Approvals(), env={})
    with pytest.raises(OrchestratorDisabledError):
        orch.run([AgentAction("look", ActionClass.OBSERVE)])


def test_autonomous_actions_run_without_authorization() -> None:
    auth = _Authority(allow=False)  # would deny if asked
    out = _orch(auth).run(
        [AgentAction("read", ActionClass.OBSERVE), AgentAction("corr", ActionClass.ANALYZE)]
    )
    assert [o.status for o in out] == ["ran", "ran"]
    assert auth.authorized == []  # autonomous never consults authorization
    assert auth.executed == ["read", "corr"]


def test_active_requires_authority() -> None:
    denied = _orch(_Authority(allow=False)).run([AgentAction("scan", ActionClass.ACTIVE)])
    assert denied[0].status == "refused"
    allowed_auth = _Authority(allow=True)
    allowed = _orch(allowed_auth).run([AgentAction("scan", ActionClass.ACTIVE)])
    assert allowed[0].status == "ran" and allowed_auth.executed == ["scan"]


def test_destructive_requires_human_approval_and_authority() -> None:
    # No approval -> refused even if the authority would allow.
    auth = _Authority(allow=True)
    out = _orch(auth).run([AgentAction("exploit", ActionClass.DESTRUCTIVE)])
    assert out[0].status == "refused" and auth.executed == []
    # Approval + authority -> runs.
    auth2 = _Authority(allow=True)
    orch = Orchestrator(authority=auth2, approvals=_Approvals({"exploit"}), env=ON)
    out2 = orch.run([AgentAction("exploit", ActionClass.DESTRUCTIVE)])
    assert out2[0].status == "ran" and auth2.executed == ["exploit"]


def test_refused_step_blocks_dependents() -> None:
    auth = _Authority(allow=False)
    out = _orch(auth).run(
        [
            AgentAction("scan", ActionClass.ACTIVE),
            AgentAction("report", ActionClass.ANALYZE, depends_on=("scan",)),
        ]
    )
    status = {o.action: o.status for o in out}
    assert status["scan"] == "refused" and status["report"] == "skipped"
    assert "report" not in auth.executed


def test_graph_validation() -> None:
    auth = _Authority()
    with pytest.raises(TaskGraphError):
        _orch(auth).run([AgentAction("a", ActionClass.OBSERVE, depends_on=("missing",))])
    with pytest.raises(TaskGraphError):
        _orch(auth).run(
            [
                AgentAction("a", ActionClass.OBSERVE, depends_on=("b",)),
                AgentAction("b", ActionClass.OBSERVE, depends_on=("a",)),
            ]
        )


def test_provenance_trail_records_every_step() -> None:
    orch = _orch(_Authority())
    orch.run([AgentAction("read", ActionClass.OBSERVE)])
    assert len(orch.trail) == 1 and orch.trail[0].action == "read"


# --- Budget control (AI-1) ---


def test_budget_refuses_over_budget_steps_and_skips_dependents() -> None:
    auth = _Authority()
    orch = Orchestrator(authority=auth, approvals=_Approvals(), env=ON, budget=Budget(max_calls=1))
    out = orch.run(
        [
            AgentAction("a", ActionClass.OBSERVE),
            AgentAction("b", ActionClass.OBSERVE),
            AgentAction("c", ActionClass.OBSERVE, depends_on=("b",)),
        ]
    )
    status = {o.action: o.status for o in out}
    assert status == {"a": "ran", "b": "refused", "c": "skipped"}
    assert auth.executed == ["a"]  # the over-budget step never reached the authority
    assert orch.calls_spent == 1


def test_budget_counts_tokens() -> None:
    auth = _Authority()
    orch = Orchestrator(
        authority=auth, approvals=_Approvals(), env=ON, budget=Budget(max_tokens=10)
    )
    out = orch.run(
        [
            AgentAction("a", ActionClass.OBSERVE, cost_tokens=10),
            AgentAction("b", ActionClass.OBSERVE, cost_tokens=1),
        ]
    )
    status = {o.action: o.status for o in out}
    assert status == {"a": "ran", "b": "refused"}
    assert orch.tokens_spent == 10


# --- Checkpoint recovery (AI-1) ---


def _recovery_graph() -> list[AgentAction]:
    return [
        AgentAction("read", ActionClass.OBSERVE),
        AgentAction("scan", ActionClass.ACTIVE, depends_on=("read",)),
        AgentAction("report", ActionClass.ANALYZE, depends_on=("scan",)),
    ]


def test_checkpoint_round_trips() -> None:
    orch = _orch(_Authority(allow=False))
    orch.run(_recovery_graph())
    checkpoint = orch.checkpoint()
    assert checkpoint.completed == ("read",)
    assert checkpoint.refused == ("scan",)
    assert checkpoint.skipped == ("report",)
    restored = OrchestratorCheckpoint.from_dict(checkpoint.to_dict())
    assert restored == checkpoint


def test_resume_does_not_reexecute_completed_but_finishes_the_rest() -> None:
    first = _orch(_Authority(allow=False))  # scan refused, report skipped
    first.run(_recovery_graph())
    checkpoint = first.checkpoint()

    healed = _Authority(allow=True)
    second = _orch(healed)
    out = second.resume(_recovery_graph(), checkpoint)
    status = {o.action: o.status for o in out}
    assert status == {"read": "ran", "scan": "ran", "report": "ran"}
    # The already-completed observation is restored, never executed again.
    assert "read" not in healed.executed
    assert healed.executed == ["scan", "report"]


def test_resume_regates_and_never_bypasses_authorization() -> None:
    first = _orch(_Authority(allow=False))
    first.run(_recovery_graph())
    still_denied = _Authority(allow=False)
    out = _orch(still_denied).resume(_recovery_graph(), first.checkpoint())
    status = {o.action: o.status for o in out}
    # Resuming re-checks the authority: the active step is refused again, not replayed.
    assert status == {"read": "ran", "scan": "refused", "report": "skipped"}
    assert still_denied.authorized == ["scan"]  # authorization was re-evaluated on resume


def test_execution_error_is_recorded_as_failed_and_recovers_on_resume() -> None:
    class _Flaky:
        def __init__(self) -> None:
            self.scan_attempts = 0
            self.authorized: list[str] = []
            self.executed: list[str] = []

        def authorize(self, action: AgentAction) -> bool:
            self.authorized.append(action.name)
            return True

        def execute(self, action: AgentAction) -> str:
            if action.name == "scan":
                self.scan_attempts += 1
                if self.scan_attempts == 1:
                    raise RuntimeError("transient")
            self.executed.append(action.name)
            return f"ran {action.name}"

    flaky = _Flaky()
    orch = _orch(flaky)
    out = orch.run(_recovery_graph())
    status = {o.action: o.status for o in out}
    assert status["scan"] == "failed" and status["report"] == "skipped"

    out2 = orch.resume(_recovery_graph(), orch.checkpoint())
    status2 = {o.action: o.status for o in out2}
    assert status2 == {"read": "ran", "scan": "ran", "report": "ran"}


def test_checkpoint_from_dict_rejects_malformed() -> None:
    with pytest.raises(OrchestratorError):
        OrchestratorCheckpoint.from_dict({"completed": "read"})  # not a list
    with pytest.raises(OrchestratorError):
        OrchestratorCheckpoint.from_dict({"trail": [{"action": "x"}]})  # missing fields


# --- Checkpoint robustness against tampered / malformed input (review hardening) ---


def test_checkpoint_from_dict_rejects_negative_or_non_int_spend() -> None:
    base = OrchestratorCheckpoint(completed=("a",)).to_dict()
    for bad in ({**base, "calls_spent": -1}, {**base, "tokens_spent": -5}):
        with pytest.raises(OrchestratorError):
            OrchestratorCheckpoint.from_dict(bad)
    for bad in (
        {**base, "calls_spent": "abc"},
        {**base, "tokens_spent": 1.5},
        {**base, "calls_spent": True},
    ):
        with pytest.raises(OrchestratorError):
            OrchestratorCheckpoint.from_dict(bad)


def test_resume_cannot_relax_budget_via_restored_negative_spend() -> None:
    # A tampered checkpoint claiming negative spend must never widen the budget:
    # from_dict refuses it outright, so the fail-closed budget stays intact.
    with pytest.raises(OrchestratorError):
        OrchestratorCheckpoint.from_dict({"completed": [], "calls_spent": -1000})


def test_restored_step_is_not_trusted_when_its_dependency_did_not_complete() -> None:
    # Tampered checkpoint: it claims 'report' completed, but 'report' depends on
    # 'scan', which the authority denies on resume. 'report' must NOT be trusted.
    tampered = OrchestratorCheckpoint(completed=("read", "report"))
    denied = _Authority(allow=False)
    out = _orch(denied).resume(_recovery_graph(), tampered)
    status = {o.action: o.status for o in out}
    assert status == {"read": "ran", "scan": "refused", "report": "skipped"}
    assert "report" not in denied.executed  # never vouched for, never run


def test_checkpoint_trail_reflects_only_the_last_run_on_instance_reuse() -> None:
    orch = _orch(_Authority())
    orch.run([AgentAction("p", ActionClass.OBSERVE)])
    orch.run([AgentAction("q", ActionClass.OBSERVE)])
    checkpoint = orch.checkpoint()
    assert checkpoint.completed == ("q",)
    assert [s.action for s in checkpoint.trail] == ["q"]  # per-run, consistent with sets
    assert [s.action for s in orch.trail] == ["p", "q"]  # cumulative audit log
