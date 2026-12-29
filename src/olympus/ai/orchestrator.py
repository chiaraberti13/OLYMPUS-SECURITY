"""Multi-agent orchestration core (AI-1, gated by ADR-012 / DEC-14).

The orchestrator schedules a task graph of agent actions; it is **not** an execution
engine. Every action that would touch a target or run an engine is delegated to an
injected **execution authority** port (Themis in production) — the orchestrator
never executes directly, so Themis stays the single authority for scope, isolation
and authorization (ADR-011).

Each action carries an :class:`ActionClass`; the DEC-14 gating matrix decides whether
it may run autonomously, needs the signed-manifest authorization, or needs explicit
human approval. The orchestrator is fail-closed: an action the authority denies, or a
destructive action without approval, is refused and its dependents are skipped, and
every step is recorded with provenance. With the AI feature flag off the orchestrator
is inert (:class:`OrchestratorDisabledError`).

No network or process I/O here: the authority and approvals are injectable ports, so
the whole module is unit-tested offline.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Protocol, runtime_checkable

from olympus.ai import ai_enabled


class ActionClass(StrEnum):
    """How much authority an agent action needs (DEC-14)."""

    OBSERVE = "observe"  # read-only: read findings, inspect graph
    ANALYZE = "analyze"  # simulate/correlate/replay, no live target
    ACTIVE = "active"  # a live scan / engine run against a target
    DESTRUCTIVE = "destructive"  # exploitation, external writes, remediation apply


class GateDecision(StrEnum):
    AUTONOMOUS = "autonomous"
    REQUIRES_AUTHORIZATION = "requires-authorization"
    REQUIRES_HUMAN_APPROVAL = "requires-human-approval"


#: The DEC-14 gating matrix. Read/analyze run autonomously; a live action needs the
#: authority's in-scope authorization; a destructive action always needs human
#: approval (in addition to the authority).
GATE_MATRIX: dict[ActionClass, GateDecision] = {
    ActionClass.OBSERVE: GateDecision.AUTONOMOUS,
    ActionClass.ANALYZE: GateDecision.AUTONOMOUS,
    ActionClass.ACTIVE: GateDecision.REQUIRES_AUTHORIZATION,
    ActionClass.DESTRUCTIVE: GateDecision.REQUIRES_HUMAN_APPROVAL,
}


def gate_for(action_class: ActionClass) -> GateDecision:
    return GATE_MATRIX[action_class]


class OrchestratorError(RuntimeError):
    """Base class for orchestration refusals."""


class OrchestratorDisabledError(OrchestratorError):
    """The AI layer is disabled."""


class TaskGraphError(OrchestratorError):
    """The task graph is malformed (unknown dependency or a cycle)."""


@dataclass(frozen=True)
class AgentAction:
    """One unit of agent work, classified for gating."""

    name: str
    action_class: ActionClass
    #: Names of actions that must complete successfully before this one.
    depends_on: tuple[str, ...] = ()
    #: Estimated token cost of this step, charged against the run budget when it runs.
    cost_tokens: int = 0


@dataclass(frozen=True)
class Budget:
    """A fail-closed cap on a run: once a limit would be crossed, the step is refused.

    A ``None`` limit is unbounded. The budget is consulted *before* a step is
    delegated to the authority, so an over-budget step never executes; its
    dependents are then skipped like any other refusal.
    """

    max_calls: int | None = None
    max_tokens: int | None = None

    def permits(self, calls_after: int, tokens_after: int) -> bool:
        within_calls = self.max_calls is None or calls_after <= self.max_calls
        within_tokens = self.max_tokens is None or tokens_after <= self.max_tokens
        return within_calls and within_tokens


@dataclass(frozen=True)
class StepOutcome:
    action: str
    action_class: ActionClass
    decision: GateDecision
    status: str  # "ran" | "refused" | "skipped" | "failed"
    detail: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "action": self.action,
            "action_class": self.action_class.value,
            "decision": self.decision.value,
            "status": self.status,
            "detail": self.detail,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> StepOutcome:
        try:
            return cls(
                action=str(data["action"]),
                action_class=ActionClass(str(data["action_class"])),
                decision=GateDecision(str(data["decision"])),
                status=str(data["status"]),
                detail=str(data.get("detail", "")),
            )
        except (KeyError, ValueError) as exc:
            raise OrchestratorError(f"invalid checkpoint step: {exc}") from exc


@dataclass(frozen=True)
class OrchestratorCheckpoint:
    """A deterministic snapshot of a run, so an interrupted run resumes without
    re-executing completed steps and without ever bypassing re-authorization.

    ``completed`` are steps that ran successfully; only these are trusted on
    resume. Refused, skipped and failed steps are re-attempted (re-gated) when
    the run is resumed, which is what makes recovery self-healing rather than a
    replay of a denied action.
    """

    completed: tuple[str, ...] = ()
    refused: tuple[str, ...] = ()
    skipped: tuple[str, ...] = ()
    failed: tuple[str, ...] = ()
    calls_spent: int = 0
    tokens_spent: int = 0
    trail: tuple[StepOutcome, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_name": "olympus.ai-orchestrator-checkpoint",
            "schema_version": "1.0.0",
            "completed": list(self.completed),
            "refused": list(self.refused),
            "skipped": list(self.skipped),
            "failed": list(self.failed),
            "calls_spent": self.calls_spent,
            "tokens_spent": self.tokens_spent,
            "trail": [step.to_dict() for step in self.trail],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> OrchestratorCheckpoint:
        def _names(key: str) -> tuple[str, ...]:
            raw = data.get(key, [])
            if not isinstance(raw, list) or not all(isinstance(name, str) for name in raw):
                raise OrchestratorError(f"checkpoint {key!r} must be a list of names")
            return tuple(raw)

        def _count(key: str) -> int:
            raw = data.get(key, 0)
            if isinstance(raw, bool) or not isinstance(raw, int):
                raise OrchestratorError(f"checkpoint {key!r} must be a non-negative integer")
            if raw < 0:
                raise OrchestratorError(f"checkpoint {key!r} must not be negative")
            return raw

        raw_trail = data.get("trail", [])
        if not isinstance(raw_trail, list):
            raise OrchestratorError("checkpoint 'trail' must be a list")
        return cls(
            completed=_names("completed"),
            refused=_names("refused"),
            skipped=_names("skipped"),
            failed=_names("failed"),
            calls_spent=_count("calls_spent"),
            tokens_spent=_count("tokens_spent"),
            trail=tuple(StepOutcome.from_dict(step) for step in raw_trail),
        )


@runtime_checkable
class ExecutionAuthority(Protocol):
    """Port for the execution authority (Themis). The orchestrator never bypasses it."""

    def authorize(self, action: AgentAction) -> bool:
        """Whether this action is in scope and authorized to run."""

    def execute(self, action: AgentAction) -> str:
        """Run the action under the authority's isolation; return a short detail."""


@runtime_checkable
class ApprovalGate(Protocol):
    """Port for human approval of destructive actions."""

    def is_approved(self, action: AgentAction) -> bool:
        """Whether a human has approved this specific destructive action."""


def _order(actions: Sequence[AgentAction]) -> list[AgentAction]:
    by_name = {a.name: a for a in actions}
    if len(by_name) != len(actions):
        raise TaskGraphError("duplicate action name in task graph")
    ordered: list[AgentAction] = []
    seen: set[str] = set()
    temp: set[str] = set()

    def visit(name: str) -> None:
        if name in seen:
            return
        if name in temp:
            raise TaskGraphError(f"dependency cycle at {name!r}")
        if name not in by_name:
            raise TaskGraphError(f"unknown dependency {name!r}")
        temp.add(name)
        for dep in by_name[name].depends_on:
            visit(dep)
        temp.discard(name)
        seen.add(name)
        ordered.append(by_name[name])

    for action in actions:
        visit(action.name)
    return ordered


@dataclass
class Orchestrator:
    """Schedule a task graph, gating every step and delegating execution to Themis."""

    authority: ExecutionAuthority
    approvals: ApprovalGate
    env: Mapping[str, str] | None = None
    budget: Budget | None = None
    trail: list[StepOutcome] = field(default_factory=list)
    #: Spend of the most recent run/resume, exposed for the checkpoint.
    calls_spent: int = field(default=0, init=False)
    tokens_spent: int = field(default=0, init=False)
    _completed: set[str] = field(default_factory=set, init=False)
    _refused: set[str] = field(default_factory=set, init=False)
    _skipped: set[str] = field(default_factory=set, init=False)
    _failed: set[str] = field(default_factory=set, init=False)
    #: Outcomes of the most recent run/resume only (the trail is cumulative).
    _last_outcomes: list[StepOutcome] = field(default_factory=list, init=False)

    def run(self, actions: Sequence[AgentAction]) -> list[StepOutcome]:
        """Run the graph in dependency order. Fail-closed and fully recorded.

        A step whose gate is not satisfied — or whose budget is exhausted — is
        **refused**, a step whose execution raises is **failed**, and every step
        that (transitively) depends on a refused or failed step is **skipped**.
        """
        return self._execute(actions, restored=set(), calls=0, tokens=0)

    def resume(
        self, actions: Sequence[AgentAction], checkpoint: OrchestratorCheckpoint
    ) -> list[StepOutcome]:
        """Continue a run from a checkpoint.

        Only the steps that previously **completed** are trusted and not re-run;
        every other step (refused, skipped, failed or never reached) is attempted
        again and **re-gated** — resuming never replays a completed action and
        never skips the fresh authorization check, so a recovered run cannot
        become a way around the authority.
        """
        return self._execute(
            actions,
            restored=set(checkpoint.completed),
            calls=checkpoint.calls_spent,
            tokens=checkpoint.tokens_spent,
        )

    def checkpoint(self) -> OrchestratorCheckpoint:
        """A snapshot of the most recent run/resume, for durable recovery.

        The checkpoint's ``trail`` holds only the most recent run's outcomes, so
        it stays consistent with the step sets even when the same orchestrator
        instance is reused; the instance's ``trail`` attribute remains the
        cumulative provenance log across runs.
        """
        return OrchestratorCheckpoint(
            completed=tuple(sorted(self._completed)),
            refused=tuple(sorted(self._refused)),
            skipped=tuple(sorted(self._skipped)),
            failed=tuple(sorted(self._failed)),
            calls_spent=self.calls_spent,
            tokens_spent=self.tokens_spent,
            trail=tuple(self._last_outcomes),
        )

    def _execute(
        self, actions: Sequence[AgentAction], *, restored: set[str], calls: int, tokens: int
    ) -> list[StepOutcome]:
        if not ai_enabled(self.env):
            raise OrchestratorDisabledError("the AI layer is disabled (set OLYMPUS_AI_ENABLED)")

        outcomes: list[StepOutcome] = []
        completed: set[str] = set()
        blocked: set[str] = set()
        self.calls_spent, self.tokens_spent = calls, tokens

        for action in _order(actions):
            decision = gate_for(action.action_class)

            # Dependencies are checked first, for restored steps too: a step is
            # never trusted (nor run) on a dependency that did not complete in
            # this execution, so a tampered checkpoint cannot vouch for a step
            # whose prerequisites are refused on resume.
            if not all(dep in completed for dep in action.depends_on):
                blocked.add(action.name)
                outcomes.append(
                    StepOutcome(
                        action.name,
                        action.action_class,
                        decision,
                        "skipped",
                        "depends on a step that did not complete",
                    )
                )
                continue

            if action.name in restored:
                # A step that already completed in an earlier run is trusted and
                # never re-executed; it satisfies its dependents directly.
                completed.add(action.name)
                outcomes.append(
                    StepOutcome(
                        action.name,
                        action.action_class,
                        decision,
                        "ran",
                        "restored from checkpoint",
                    )
                )
                continue

            refusal = self._refusal(action, decision)
            if refusal is not None:
                blocked.add(action.name)
                outcomes.append(
                    StepOutcome(action.name, action.action_class, decision, "refused", refusal)
                )
                continue

            calls_after = self.calls_spent + 1
            tokens_after = self.tokens_spent + action.cost_tokens
            if self.budget is not None and not self.budget.permits(calls_after, tokens_after):
                blocked.add(action.name)
                outcomes.append(
                    StepOutcome(
                        action.name,
                        action.action_class,
                        decision,
                        "refused",
                        "budget exhausted",
                    )
                )
                continue

            try:
                detail = self.authority.execute(action)
            except Exception as exc:
                blocked.add(action.name)
                outcomes.append(
                    StepOutcome(
                        action.name,
                        action.action_class,
                        decision,
                        "failed",
                        f"execution error: {type(exc).__name__}",
                    )
                )
                continue

            self.calls_spent, self.tokens_spent = calls_after, tokens_after
            completed.add(action.name)
            outcomes.append(StepOutcome(action.name, action.action_class, decision, "ran", detail))

        self._record(outcomes)
        self.trail.extend(outcomes)
        return outcomes

    def _record(self, outcomes: Sequence[StepOutcome]) -> None:
        self._last_outcomes = list(outcomes)
        self._completed = {o.action for o in outcomes if o.status == "ran"}
        self._refused = {o.action for o in outcomes if o.status == "refused"}
        self._skipped = {o.action for o in outcomes if o.status == "skipped"}
        self._failed = {o.action for o in outcomes if o.status == "failed"}

    def _refusal(self, action: AgentAction, decision: GateDecision) -> str | None:
        """Return a refusal reason if the gate is not satisfied, else None."""
        if decision is GateDecision.REQUIRES_HUMAN_APPROVAL and not self.approvals.is_approved(
            action
        ):
            return "destructive action without human approval"
        if decision in (
            GateDecision.REQUIRES_AUTHORIZATION,
            GateDecision.REQUIRES_HUMAN_APPROVAL,
        ) and not self.authority.authorize(action):
            return "refused by the execution authority (out of scope / unauthorized)"
        return None
