"""Read-only observability of an AI workflow for the console (AI-6).

The pipeline (:mod:`olympus.ai.pipeline`) emits an ``olympus.ai-pipeline-result``
document: the plan, the per-step outcomes, the checkpoint (state and costs) and
the independent verifier's verdict. This module turns that record into a
display-oriented :class:`ConsoleView` for the web console and the CLI — it reads,
it never runs: no planner, no orchestrator, no network, no execution. The AI
feature flag is irrelevant here because nothing is executed; a recorded workflow
is only being read back.

The point of the view is to honour the ``WEB-8`` invariant for AI workflows: **no
step is presented as a verified fact unless the independent verifier agrees, and
no gap is hidden.** Every step carries an explicit epistemic *standing* derived
from the verifier's report, not from the run's own bookkeeping:

* ``verified`` — the step ran and the independent verifier raised no violation
  against it;
* ``recorded-unverified`` — the step ran but a verifier violation references it,
  so the orchestrator's "ran" is not taken at face value;
* ``refused`` / ``skipped`` / ``failed`` — shown exactly as recorded, never
  folded into success.

Parsing is fail-closed: a document of the wrong schema, or with a malformed
outcome, checkpoint or verification section, raises :class:`ConsoleError` rather
than rendering a partial or misleading view.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from olympus.ai.orchestrator import OrchestratorCheckpoint, OrchestratorError, StepOutcome

PIPELINE_SCHEMA = "olympus.ai-pipeline-result"
SCHEMA_NAME = "olympus.ai-console-view"
SCHEMA_VERSION = "1.0.0"

#: The epistemic standing of a step, always shown so a recorded "ran" is never
#: mistaken for an independently verified fact.
STANDING_VERIFIED = "verified"
STANDING_RECORDED = "recorded-unverified"

#: What the console states about the limits of what it shows.
VIEW_LIMIT = (
    "This console reads back a recorded AI workflow; it runs nothing. A step's "
    "status is what the orchestrator recorded — the independent verifier's verdict "
    "is the authority. Refused, skipped and failed steps and every verification "
    "violation are shown as-is: a gap is never hidden, and a recorded step is not "
    "shown as verified unless the verifier raised no violation against it."
)


class ConsoleError(ValueError):
    """Raised when an AI-workflow document cannot be read into a console view."""


@dataclass(frozen=True)
class StepView:
    """One action in the workflow, with its gate, recorded status and standing."""

    action: str
    action_class: str
    gate: str
    status: str
    detail: str
    standing: str
    #: Verifier violation codes that reference this step, sorted (empty when none).
    violation_codes: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "action": self.action,
            "action_class": self.action_class,
            "gate": self.gate,
            "status": self.status,
            "detail": self.detail,
            "standing": self.standing,
            "violation_codes": list(self.violation_codes),
        }


@dataclass(frozen=True)
class ConsoleView:
    """A read-only, display-oriented summary of one recorded AI workflow."""

    target: str
    steps: tuple[StepView, ...]
    completed: int
    refused: int
    skipped: int
    failed: int
    calls_spent: int
    tokens_spent: int
    verification_ok: bool
    violations: tuple[dict[str, str], ...]

    @property
    def ok(self) -> bool:
        """True only when the independent verifier raised no violation."""
        return self.verification_ok and not self.violations

    def summary(self) -> dict[str, object]:
        return {
            "target": self.target,
            "steps": len(self.steps),
            "completed": self.completed,
            "refused": self.refused,
            "skipped": self.skipped,
            "failed": self.failed,
            "calls_spent": self.calls_spent,
            "tokens_spent": self.tokens_spent,
            "verification_ok": self.verification_ok,
            "verified_steps": sum(1 for step in self.steps if step.standing == STANDING_VERIFIED),
            "ok": self.ok,
        }

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_name": SCHEMA_NAME,
            "schema_version": SCHEMA_VERSION,
            "summary": self.summary(),
            "steps": [step.to_dict() for step in self.steps],
            "violations": [dict(violation) for violation in self.violations],
            "limit": VIEW_LIMIT,
        }


def _require_mapping(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ConsoleError(f"{label} must be an object")
    return value


def _parse_verification(section: object) -> tuple[bool, tuple[dict[str, str], ...]]:
    """Read the verification sub-document defensively into (ok, violations)."""
    verification = _require_mapping(section, "verification")
    raw_violations = verification.get("violations", [])
    if not isinstance(raw_violations, Sequence) or isinstance(raw_violations, (str, bytes)):
        raise ConsoleError("verification 'violations' must be a list")
    violations: list[dict[str, str]] = []
    for item in raw_violations:
        entry = _require_mapping(item, "violation")
        try:
            violations.append(
                {
                    "action": str(entry["action"]),
                    "code": str(entry["code"]),
                    "detail": str(entry.get("detail", "")),
                }
            )
        except KeyError as exc:
            raise ConsoleError(f"violation missing field {exc}") from exc
    # Trust the explicit flag only when it agrees with the listed violations; a
    # document claiming ok=true while carrying violations is treated as not ok.
    declared_ok = bool(verification.get("ok", not violations))
    return (declared_ok and not violations), tuple(violations)


def summarize_pipeline_result(document: Mapping[str, Any]) -> ConsoleView:
    """Read an ``olympus.ai-pipeline-result`` document into a :class:`ConsoleView`.

    Fail-closed: a wrong ``schema_name``, or a malformed outcome, checkpoint or
    verification section, raises :class:`ConsoleError`. The per-step standing is
    derived from the verifier's violations (by matching ``action``), never from
    the run's own status alone, so the view cannot present a flagged step as a
    verified fact.
    """
    document = _require_mapping(document, "document")
    if document.get("schema_name") != PIPELINE_SCHEMA:
        raise ConsoleError(f"document is not an {PIPELINE_SCHEMA}")

    raw_outcomes = document.get("outcomes", [])
    if not isinstance(raw_outcomes, Sequence) or isinstance(raw_outcomes, (str, bytes)):
        raise ConsoleError("'outcomes' must be a list")
    try:
        outcomes = [
            StepOutcome.from_dict(_require_mapping(item, "outcome")) for item in raw_outcomes
        ]
    except (OrchestratorError, ValueError, KeyError, TypeError) as exc:
        raise ConsoleError(f"malformed outcome: {exc}") from exc

    try:
        checkpoint = OrchestratorCheckpoint.from_dict(
            _require_mapping(document.get("checkpoint"), "checkpoint")
        )
    except (OrchestratorError, ValueError, KeyError, TypeError) as exc:
        raise ConsoleError(f"malformed checkpoint: {exc}") from exc

    verification_ok, violations = _parse_verification(document.get("verification"))
    codes_by_action: dict[str, list[str]] = {}
    for violation in violations:
        codes_by_action.setdefault(violation["action"], []).append(violation["code"])

    steps: list[StepView] = []
    for outcome in outcomes:
        codes = tuple(sorted(codes_by_action.get(outcome.action, ())))
        if outcome.status == "ran":
            standing = STANDING_RECORDED if codes else STANDING_VERIFIED
        else:
            standing = outcome.status
        steps.append(
            StepView(
                action=outcome.action,
                action_class=outcome.action_class.value,
                gate=outcome.decision.value,
                status=outcome.status,
                detail=outcome.detail,
                standing=standing,
                violation_codes=codes,
            )
        )

    return ConsoleView(
        target=str(document.get("target", "")),
        steps=tuple(steps),
        completed=len(checkpoint.completed),
        refused=len(checkpoint.refused),
        skipped=len(checkpoint.skipped),
        failed=len(checkpoint.failed),
        calls_spent=checkpoint.calls_spent,
        tokens_spent=checkpoint.tokens_spent,
        verification_ok=verification_ok,
        violations=violations,
    )


__all__ = [
    "PIPELINE_SCHEMA",
    "SCHEMA_NAME",
    "SCHEMA_VERSION",
    "STANDING_RECORDED",
    "STANDING_VERIFIED",
    "VIEW_LIMIT",
    "ConsoleError",
    "ConsoleView",
    "StepView",
    "summarize_pipeline_result",
]
