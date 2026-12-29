"""Unit tests for the read-only AI workflow console view (AI-6).

These build the ``olympus.ai-pipeline-result`` document from the *real*
serializers (``StepOutcome`` and ``OrchestratorCheckpoint`` ``to_dict``) so the
view is tested against the actual contract the pipeline emits, not a hand-rolled
shape. The view runs nothing; it only reads a recorded workflow back.
"""

from __future__ import annotations

import pytest

from olympus.ai.console import (
    PIPELINE_SCHEMA,
    SCHEMA_NAME,
    STANDING_RECORDED,
    STANDING_VERIFIED,
    ConsoleError,
    summarize_pipeline_result,
)
from olympus.ai.orchestrator import (
    ActionClass,
    GateDecision,
    OrchestratorCheckpoint,
    StepOutcome,
)

pytestmark = pytest.mark.unit


def _outcome(
    action: str, cls: ActionClass, gate: GateDecision, status: str, detail: str = ""
) -> StepOutcome:
    return StepOutcome(action=action, action_class=cls, decision=gate, status=status, detail=detail)


def _document(
    outcomes: list[StepOutcome], *, violations: list[dict[str, str]], **checkpoint: object
) -> dict:
    checkpoint_obj = OrchestratorCheckpoint(trail=tuple(outcomes), **checkpoint)  # type: ignore[arg-type]
    return {
        "schema_name": PIPELINE_SCHEMA,
        "schema_version": "1.0.0",
        "target": "127.0.0.1",
        "plan": [o.action for o in outcomes],
        "outcomes": [o.to_dict() for o in outcomes],
        "checkpoint": checkpoint_obj.to_dict(),
        "verification": {
            "schema_name": "olympus.ai-run-verification",
            "schema_version": "1.0.0",
            "ok": not violations,
            "violations": violations,
        },
    }


def test_a_clean_run_shows_every_ran_step_as_verified() -> None:
    outcomes = [
        _outcome(
            "scan:nmap", ActionClass.ACTIVE, GateDecision.REQUIRES_AUTHORIZATION, "ran", "live"
        ),
        _outcome("correlate", ActionClass.ANALYZE, GateDecision.AUTONOMOUS, "ran"),
    ]
    view = summarize_pipeline_result(
        _document(
            outcomes,
            violations=[],
            completed=("scan:nmap", "correlate"),
            calls_spent=1,
            tokens_spent=0,
        )
    )
    assert view.ok is True
    assert view.verification_ok is True
    assert all(step.standing == STANDING_VERIFIED for step in view.steps)
    assert view.completed == 2
    assert view.calls_spent == 1


def test_a_verifier_violation_marks_its_step_recorded_unverified() -> None:
    # The orchestrator recorded "ran", but the independent verifier flagged the
    # step: the view must not present it as a verified fact.
    outcomes = [
        _outcome("scan:nmap", ActionClass.ACTIVE, GateDecision.REQUIRES_AUTHORIZATION, "ran")
    ]
    view = summarize_pipeline_result(
        _document(
            outcomes,
            violations=[
                {"action": "scan:nmap", "code": "ran-without-authorization", "detail": "x"}
            ],
            completed=("scan:nmap",),
        )
    )
    assert view.ok is False
    step = view.steps[0]
    assert step.standing == STANDING_RECORDED
    assert step.violation_codes == ("ran-without-authorization",)


def test_refused_skipped_and_failed_steps_keep_their_status_as_standing() -> None:
    outcomes = [
        _outcome("scan:nmap", ActionClass.ACTIVE, GateDecision.REQUIRES_AUTHORIZATION, "refused"),
        _outcome("correlate", ActionClass.ANALYZE, GateDecision.AUTONOMOUS, "skipped"),
        _outcome("ingest", ActionClass.OBSERVE, GateDecision.AUTONOMOUS, "failed"),
    ]
    view = summarize_pipeline_result(
        _document(
            outcomes,
            violations=[],
            refused=("scan:nmap",),
            skipped=("correlate",),
            failed=("ingest",),
        )
    )
    standings = {step.action: step.standing for step in view.steps}
    assert standings == {"scan:nmap": "refused", "correlate": "skipped", "ingest": "failed"}
    assert view.refused == 1 and view.skipped == 1 and view.failed == 1


def test_a_document_claiming_ok_while_carrying_violations_is_not_ok() -> None:
    # Honesty: the run's own bookkeeping cannot vouch for itself.
    outcomes = [
        _outcome("scan:nmap", ActionClass.ACTIVE, GateDecision.REQUIRES_AUTHORIZATION, "ran")
    ]
    document = _document(outcomes, violations=[], completed=("scan:nmap",))
    document["verification"] = {
        "ok": True,
        "violations": [{"action": "scan:nmap", "code": "missing-outcome", "detail": "y"}],
    }
    view = summarize_pipeline_result(document)
    assert view.verification_ok is False
    assert view.ok is False


def test_wrong_schema_is_refused_fail_closed() -> None:
    with pytest.raises(ConsoleError):
        summarize_pipeline_result({"schema_name": "olympus.something-else"})


def test_malformed_outcome_is_refused_fail_closed() -> None:
    document = {
        "schema_name": PIPELINE_SCHEMA,
        "outcomes": [{"action": "x"}],  # missing action_class/decision/status
        "checkpoint": OrchestratorCheckpoint().to_dict(),
        "verification": {"ok": True, "violations": []},
    }
    with pytest.raises(ConsoleError):
        summarize_pipeline_result(document)


def test_malformed_checkpoint_is_refused_fail_closed() -> None:
    document = {
        "schema_name": PIPELINE_SCHEMA,
        "outcomes": [],
        "checkpoint": {"trail": "not-a-list"},
        "verification": {"ok": True, "violations": []},
    }
    with pytest.raises(ConsoleError):
        summarize_pipeline_result(document)


def test_to_dict_is_stable_versioned_and_states_its_limit() -> None:
    outcomes = [
        _outcome("scan:nmap", ActionClass.ACTIVE, GateDecision.REQUIRES_AUTHORIZATION, "ran")
    ]
    view = summarize_pipeline_result(_document(outcomes, violations=[], completed=("scan:nmap",)))
    data = view.to_dict()
    assert data["schema_name"] == SCHEMA_NAME
    assert data["schema_version"] == "1.0.0"
    assert "limit" in data and isinstance(data["limit"], str) and data["limit"]
    assert data["summary"]["verified_steps"] == 1  # type: ignore[index]
