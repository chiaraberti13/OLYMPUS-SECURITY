"""Deterministic run verifier for the AI layer (AI-1, ADR-012 / DEC-14).

The verifier is the independent check that the coordinator did what it claims. It
takes a plan (the ``AgentAction`` graph) and the run's recorded outcomes and
re-derives, from first principles, whether the trail is internally sound — so a
drifted, truncated or tampered trail is caught instead of trusted. It never runs
anything and reaches no authority: it audits a record, it does not re-execute.

Everything here is **pure, offline and deterministic**: the same inputs always
yield the same report, and the report is a list of concrete violations, never an
opaque score (DEC-16). It reuses the orchestrator's own contracts and gating
matrix (:func:`~olympus.ai.orchestrator.gate_for`) rather than re-encoding them,
so the two cannot disagree.

It is **fail-closed**: anything it cannot reconcile is a violation, and a report
with any violation is not ``ok``. The invariants it enforces:

* **Coverage** — every planned action has exactly one outcome, and no outcome
  names an action absent from the plan (a truncated or padded trail is caught).
* **Valid status** — every outcome's status is one the orchestrator produces.
* **Gating** — each outcome's recorded gate decision matches the DEC-14 matrix
  for its action class, so a mis-gated step cannot pass silently.
* **Dependency integrity** — a step recorded as ``ran`` has *every* dependency
  recorded as ``ran`` (nothing ran on an unmet prerequisite), and a ``skipped``
  step has at least one dependency that did **not** run (no unjustified skip).
* **Budget** — when a budget and a checkpoint are supplied, the spend recorded
  in the checkpoint stays within the budget.
* **Checkpoint consistency** — when a checkpoint is supplied, its
  completed/refused/skipped/failed sets match the outcomes exactly.

Verifying a run executes nothing, so (like the planner, the fact graph and the
eval harness) it is a pure substrate and not gated by the AI feature flag.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from olympus.ai.orchestrator import (
    AgentAction,
    Budget,
    OrchestratorCheckpoint,
    StepOutcome,
    gate_for,
)

#: The statuses the orchestrator records. Anything else in a trail is corruption.
_VALID_STATUS = frozenset({"ran", "refused", "skipped", "failed"})


@dataclass(frozen=True)
class Violation:
    """One reconciliation failure, named by a stable kebab-case code."""

    action: str
    code: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return {"action": self.action, "code": self.code, "detail": self.detail}


@dataclass(frozen=True)
class VerificationReport:
    """The verifier's verdict: a deterministic, sorted list of violations."""

    violations: tuple[Violation, ...] = ()

    @property
    def ok(self) -> bool:
        return not self.violations

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_name": "olympus.ai-run-verification",
            "schema_version": "1.0.0",
            "ok": self.ok,
            "violations": [violation.to_dict() for violation in self.violations],
        }


def verify_run(
    actions: Sequence[AgentAction],
    outcomes: Sequence[StepOutcome],
    *,
    budget: Budget | None = None,
    checkpoint: OrchestratorCheckpoint | None = None,
) -> VerificationReport:
    """Audit a recorded run against its plan; return every reconciliation failure.

    Pure and deterministic: violations are collected, de-duplicated and sorted,
    so the report is reproducible. An empty ``violations`` tuple (``ok``) means
    the trail is internally sound for the plan given.
    """
    violations: list[Violation] = []
    planned = {action.name: action for action in actions}
    status_by_action: dict[str, str] = {}

    # --- Coverage and per-outcome checks ------------------------------------- #
    seen: set[str] = set()
    for outcome in outcomes:
        name = outcome.action
        if name in seen:
            violations.append(
                Violation(name, "duplicate-outcome", "action recorded more than once")
            )
            continue
        seen.add(name)
        status_by_action[name] = outcome.status
        if name not in planned:
            violations.append(Violation(name, "unknown-outcome", "outcome for an unplanned action"))
            continue
        if outcome.status not in _VALID_STATUS:
            violations.append(
                Violation(name, "invalid-status", f"status {outcome.status!r} is not recognised")
            )
        expected = gate_for(planned[name].action_class)
        if outcome.decision is not expected:
            violations.append(
                Violation(
                    name,
                    "gate-mismatch",
                    f"recorded {outcome.decision.value!r}, DEC-14 requires {expected.value!r}",
                )
            )

    for name in planned:
        if name not in seen:
            violations.append(Violation(name, "missing-outcome", "planned action has no outcome"))

    # --- Dependency integrity ------------------------------------------------ #
    # Only reconcilable for actions that are both planned and have an outcome.
    for name, action in planned.items():
        status = status_by_action.get(name)
        if status is None:
            continue  # already flagged as missing-outcome
        dep_status = {dep: status_by_action.get(dep) for dep in action.depends_on}
        if status == "ran":
            unmet = sorted(dep for dep, state in dep_status.items() if state != "ran")
            if unmet:
                violations.append(
                    Violation(
                        name,
                        "ran-with-unmet-dependency",
                        f"ran although {', '.join(unmet)} did not run",
                    )
                )
        elif (
            status == "skipped"
            and action.depends_on
            and all(state == "ran" for state in dep_status.values())
        ):
            violations.append(
                Violation(name, "unjustified-skip", "skipped although every dependency ran")
            )

    # --- Budget -------------------------------------------------------------- #
    if budget is not None and checkpoint is not None:
        if budget.max_calls is not None and checkpoint.calls_spent > budget.max_calls:
            violations.append(
                Violation(
                    "",
                    "budget-exceeded",
                    f"calls spent {checkpoint.calls_spent} over limit {budget.max_calls}",
                )
            )
        if budget.max_tokens is not None and checkpoint.tokens_spent > budget.max_tokens:
            violations.append(
                Violation(
                    "",
                    "budget-exceeded",
                    f"tokens spent {checkpoint.tokens_spent} over limit {budget.max_tokens}",
                )
            )

    # --- Checkpoint consistency ---------------------------------------------- #
    if checkpoint is not None:
        for status, recorded in (
            ("ran", checkpoint.completed),
            ("refused", checkpoint.refused),
            ("skipped", checkpoint.skipped),
            ("failed", checkpoint.failed),
        ):
            from_outcomes = {name for name, state in status_by_action.items() if state == status}
            if set(recorded) != from_outcomes:
                violations.append(
                    Violation(
                        "",
                        "checkpoint-drift",
                        f"checkpoint {status!r} set does not match the outcomes",
                    )
                )

    return VerificationReport(violations=_sorted(violations))


def _sorted(violations: Sequence[Violation]) -> tuple[Violation, ...]:
    """De-duplicate and order violations so the report is deterministic."""
    unique: dict[tuple[str, str, str], Violation] = {}
    for violation in violations:
        unique[(violation.action, violation.code, violation.detail)] = violation
    return tuple(sorted(unique.values(), key=lambda item: (item.action, item.code, item.detail)))


def verify_checkpoint_dict(
    actions: Sequence[AgentAction],
    outcomes: Sequence[StepOutcome],
    checkpoint_data: Mapping[str, Any],
    *,
    budget: Budget | None = None,
) -> VerificationReport:
    """Verify a run whose checkpoint arrives as an untrusted mapping.

    The checkpoint is parsed with the orchestrator's fail-closed
    :meth:`OrchestratorCheckpoint.from_dict`; a malformed checkpoint raises
    there rather than passing verification on corrupt bookkeeping.
    """
    checkpoint = OrchestratorCheckpoint.from_dict(checkpoint_data)
    return verify_run(actions, outcomes, budget=budget, checkpoint=checkpoint)
