"""The AI orchestration pipeline: plan → coordinate → verify (AI-1, DEC-14).

This is the one entry point that runs the three deterministic halves of the AI
layer in order and returns their combined result:

#. the **planner** compiles a declarative goal into an ``AgentAction`` graph;
#. the **orchestrator** schedules it, gating every step and delegating execution
   to the injected :class:`~olympus.ai.orchestrator.ExecutionAuthority` (Themis
   in production) — it never executes directly;
#. the **verifier** independently re-derives whether the recorded run is sound.

It owns no execution and no authority of its own: the authority and the approval
gate are injected ports, exactly as the orchestrator requires, so the whole
pipeline is unit-tested offline with doubles and is the seam where the live
Themis authority is wired in (``API-3``) without changing the gating or the
verification. It stays **fail-closed**: with the AI feature flag off the
orchestrator refuses (:class:`~olympus.ai.orchestrator.OrchestratorDisabledError`)
and nothing runs, a malformed goal is refused by the planner
(:class:`~olympus.ai.planner.PlanError`) before anything executes, and the
verifier's report travels with the outcomes so a caller never has to trust the
run's own bookkeeping.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from olympus.ai.orchestrator import (
    ApprovalGate,
    Budget,
    ExecutionAuthority,
    Orchestrator,
    OrchestratorCheckpoint,
    StepOutcome,
)
from olympus.ai.planner import Plan, PlanRequest, build_plan
from olympus.ai.verifier import VerificationReport, verify_run


@dataclass(frozen=True)
class PipelineResult:
    """Everything one goal produced: the plan, the run, and the verdict on it."""

    plan: Plan
    outcomes: tuple[StepOutcome, ...]
    checkpoint: OrchestratorCheckpoint
    verification: VerificationReport

    @property
    def ok(self) -> bool:
        """Whether the run was internally sound (the verifier found no violation)."""
        return self.verification.ok

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_name": "olympus.ai-pipeline-result",
            "schema_version": "1.0.0",
            "target": self.plan.target,
            "plan": list(self.plan.names()),
            "outcomes": [outcome.to_dict() for outcome in self.outcomes],
            "checkpoint": self.checkpoint.to_dict(),
            "verification": self.verification.to_dict(),
        }


def run_goal(
    request: PlanRequest,
    authority: ExecutionAuthority,
    approvals: ApprovalGate,
    *,
    budget: Budget | None = None,
    env: Mapping[str, str] | None = None,
) -> PipelineResult:
    """Plan a goal, run it through the gated orchestrator, and verify the run.

    Deterministic and fail-closed: the planner refuses a malformed goal before
    anything executes, the orchestrator refuses when the AI feature flag is off
    and gates every step against the injected authority and approval gate, and
    the returned :class:`PipelineResult` always carries the verifier's verdict so
    a caller can reject an unsound run without trusting its own trail.
    """
    plan = build_plan(request)
    orchestrator = Orchestrator(authority=authority, approvals=approvals, env=env, budget=budget)
    outcomes = orchestrator.run(plan.actions)
    checkpoint = orchestrator.checkpoint()
    verification = verify_run(plan.actions, outcomes, budget=budget, checkpoint=checkpoint)
    return PipelineResult(
        plan=plan,
        outcomes=tuple(outcomes),
        checkpoint=checkpoint,
        verification=verification,
    )
