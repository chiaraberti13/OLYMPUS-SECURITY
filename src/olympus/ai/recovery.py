"""Self-healing resume of an interrupted orchestration run (AI-5).

A long multi-step run can be cut off — a worker dies, a container is reclaimed.
AI-1 already makes recovery safe at the core: :meth:`Orchestrator.resume` trusts
only the steps a checkpoint records as ``completed`` and never replays them,
re-attempts and **re-gates** every other step, and refuses to run on a
dependency that did not complete in this execution (so a tampered checkpoint
cannot vouch for a step whose prerequisites are refused now).

This module is the self-healing wrapper around that: it accepts a checkpoint
that may have come from untrusted durable storage, parses it **fail-closed**
(:meth:`OrchestratorCheckpoint.from_dict` rejects a malformed or hostile
document), resumes under the current authority and approvals, and returns a
report that states plainly what was *trusted* (a completed step, not re-run),
what was *re-authorized* (attempted again and re-gated on resume), and what was
*refused on resume*. The point of the report is the two AI-5 invariants, made
observable:

* an interrupted task resumes **without repeating an active effect already
  performed** — a completed active step appears under ``trusted``, never
  re-executed; and
* **re-running outside authorization is refused** — if authorization was
  withdrawn since the original run, the step is re-gated and appears under
  ``refused_on_resume``, never run.

Like the rest of the AI layer it is off by default: resume raises
:class:`OrchestratorDisabledError` when ``OLYMPUS_AI_ENABLED`` is not set.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from olympus.ai.orchestrator import (
    AgentAction,
    ApprovalGate,
    Budget,
    ExecutionAuthority,
    Orchestrator,
    OrchestratorCheckpoint,
    OrchestratorError,
    StepOutcome,
)

SCHEMA_NAME = "olympus.ai-recovery"
SCHEMA_VERSION = "1.0.0"


class RecoveryError(OrchestratorError):
    """A checkpoint could not be loaded for a safe resume."""


@dataclass(frozen=True)
class SelfHealingReport:
    """The outcome of a self-healing resume, with what was trusted vs re-run."""

    outcomes: tuple[StepOutcome, ...]
    checkpoint: OrchestratorCheckpoint
    #: Completed steps restored from the checkpoint and not re-executed.
    trusted: tuple[str, ...]
    #: Steps attempted again on resume and re-gated before running.
    reauthorized: tuple[str, ...]
    #: Steps re-gated on resume and refused (e.g. authorization withdrawn).
    refused_on_resume: tuple[str, ...]

    @property
    def ok(self) -> bool:
        """Sound when nothing failed and nothing was refused on resume."""
        return not self.refused_on_resume and not any(o.status == "failed" for o in self.outcomes)

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_name": SCHEMA_NAME,
            "schema_version": SCHEMA_VERSION,
            "ok": self.ok,
            "trusted": list(self.trusted),
            "reauthorized": list(self.reauthorized),
            "refused_on_resume": list(self.refused_on_resume),
            "outcomes": [o.to_dict() for o in self.outcomes],
        }


def load_checkpoint(
    checkpoint: OrchestratorCheckpoint | Mapping[str, Any],
) -> OrchestratorCheckpoint:
    """Return a checkpoint, parsing an untrusted mapping fail-closed."""
    if isinstance(checkpoint, OrchestratorCheckpoint):
        return checkpoint
    try:
        return OrchestratorCheckpoint.from_dict(checkpoint)
    except (OrchestratorError, ValueError, TypeError, KeyError) as exc:
        raise RecoveryError(f"checkpoint could not be loaded for resume: {exc}") from exc


def resume_run(
    actions: Sequence[AgentAction],
    checkpoint: OrchestratorCheckpoint | Mapping[str, Any],
    authority: ExecutionAuthority,
    approvals: ApprovalGate,
    *,
    env: Mapping[str, str] | None = None,
    budget: Budget | None = None,
) -> SelfHealingReport:
    """Resume an interrupted run from a (possibly untrusted) checkpoint.

    Completed steps are trusted and never replayed; every other step is
    re-gated against the current authority and approvals before it runs. Fails
    closed: a malformed checkpoint raises :class:`RecoveryError`, and a disabled
    AI layer raises :class:`OrchestratorDisabledError` before anything runs.
    """
    restored = load_checkpoint(checkpoint)
    completed_before = set(restored.completed)
    orchestrator = Orchestrator(authority=authority, approvals=approvals, env=env, budget=budget)
    outcomes = orchestrator.resume(actions, restored)
    trusted = tuple(
        o.action for o in outcomes if o.status == "ran" and o.action in completed_before
    )
    reauthorized = tuple(
        o.action for o in outcomes if o.status == "ran" and o.action not in completed_before
    )
    refused = tuple(o.action for o in outcomes if o.status == "refused")
    return SelfHealingReport(
        outcomes=tuple(outcomes),
        checkpoint=orchestrator.checkpoint(),
        trusted=trusted,
        reauthorized=reauthorized,
        refused_on_resume=refused,
    )
