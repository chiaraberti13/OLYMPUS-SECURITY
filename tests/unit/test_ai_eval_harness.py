"""Tests for the AI evaluation harness (ROADMAP ``AI-7``, ADR-012 / ``DEC-16``).

The acceptance criteria are exercised directly:

* a **deterministic** eval suite over the **committed corpus** passes against the
  committed baseline, and is byte-stable across runs;
* results are **traceable and comparable across versions** — the committed
  baseline must match a fresh evaluation of the corpus (a drift guard);
* "improvement" is a **measured delta**: regressions (less coverage, more gaps,
  more false positives, or a non-reproducible run) and improvements are detected;
* a malformed corpus **fails closed** through the real Alert/Purple contracts.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from olympus.ai.eval_harness import (
    CaseMetrics,
    EvalCase,
    baseline_from_dict,
    baseline_to_dict,
    corpus_from_dict,
    diff_case,
    evaluate_case,
    run_eval_suite,
)
from olympus.athena.purple import PurpleExerciseReport
from olympus.core.enums import Source
from olympus.core.models import Alert

pytestmark = pytest.mark.unit

_FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "ai" / "eval"


def _load_corpus() -> tuple[EvalCase, ...]:
    return corpus_from_dict(json.loads((_FIXTURES / "corpus.json").read_text()))


def _load_baseline() -> dict[str, CaseMetrics]:
    return baseline_from_dict(json.loads((_FIXTURES / "baseline.json").read_text()))


def test_committed_corpus_passes_against_committed_baseline() -> None:
    result = run_eval_suite(_load_corpus(), _load_baseline())
    assert not result.regressed
    assert {case.name for case in result.cases} == {
        "full-detection",
        "partial-gap",
        "with-false-positive",
    }
    assert all(case.status == "unchanged" for case in result.cases)


def test_committed_baseline_matches_a_fresh_evaluation_of_the_corpus() -> None:
    # Drift guard: the committed baseline is the source of truth and must equal a
    # fresh scoring of the committed corpus, so eval results stay comparable across
    # versions (a code change that moves a metric fails here until the baseline is
    # deliberately refreshed).
    corpus = _load_corpus()
    fresh = {case.name: evaluate_case(case) for case in corpus}
    assert baseline_to_dict(fresh) == json.loads((_FIXTURES / "baseline.json").read_text())


def test_suite_result_is_deterministic() -> None:
    corpus = _load_corpus()
    baseline = _load_baseline()
    assert run_eval_suite(corpus, baseline).to_dict() == run_eval_suite(corpus, baseline).to_dict()


def test_cases_are_ordered_by_name() -> None:
    result = run_eval_suite(_load_corpus(), _load_baseline())
    names = [case.name for case in result.cases]
    assert names == sorted(names)


def test_lower_coverage_is_a_regression() -> None:
    corpus = _load_corpus()
    # Pretend the baseline expected full coverage on the gap case.
    baseline = _load_baseline()
    baseline["partial-gap"] = CaseMetrics(
        detection_coverage=1.0, gap_count=0, false_positive_rate=0.0, reproducible=True
    )
    result = run_eval_suite(corpus, baseline)
    assert result.regressed
    assert "partial-gap" in result.regressions


def test_more_false_positives_is_a_regression() -> None:
    corpus = _load_corpus()
    baseline = _load_baseline()
    baseline["with-false-positive"] = CaseMetrics(
        detection_coverage=1.0, gap_count=0, false_positive_rate=0.0, reproducible=True
    )
    result = run_eval_suite(corpus, baseline)
    assert result.regressed
    assert "with-false-positive" in result.regressions


def test_better_metrics_than_baseline_count_as_improvement() -> None:
    corpus = _load_corpus()
    baseline = _load_baseline()
    # Baseline expected a gap and lower coverage; current corpus does better.
    baseline["partial-gap"] = CaseMetrics(
        detection_coverage=0.3333, gap_count=2, false_positive_rate=0.0, reproducible=True
    )
    result = run_eval_suite(corpus, baseline)
    assert not result.regressed
    assert "partial-gap" in result.improved


def test_case_absent_from_baseline_is_new_not_a_regression() -> None:
    corpus = _load_corpus()
    baseline = _load_baseline()
    del baseline["full-detection"]
    result = run_eval_suite(corpus, baseline)
    assert not result.regressed
    statuses = {case.name: case.status for case in result.cases}
    assert statuses["full-detection"] == "new"


def test_non_reproducible_run_is_a_regression_never_an_improvement() -> None:
    # DEC-16: a run that cannot be reproduced to the same result does not count as
    # an improvement. Classify a non-reproducible metric against any baseline.
    metrics = CaseMetrics(
        detection_coverage=1.0, gap_count=0, false_positive_rate=0.0, reproducible=False
    )
    baseline = CaseMetrics(
        detection_coverage=0.5, gap_count=1, false_positive_rate=0.0, reproducible=True
    )
    delta = diff_case("x", metrics, baseline)
    assert delta.status == "regressed"


def test_malformed_planned_technique_fails_closed() -> None:
    corpus = corpus_from_dict(
        {
            "cases": [
                {
                    "name": "bad",
                    "events_total": 1,
                    "planned_techniques": ["not-a-technique"],
                    "alerts": [],
                }
            ]
        }
    )
    with pytest.raises(ValueError):
        evaluate_case(corpus[0])


def test_malformed_alert_mitre_id_fails_closed() -> None:
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        corpus_from_dict(
            {
                "cases": [
                    {
                        "name": "bad-alert",
                        "events_total": 1,
                        "planned_techniques": ["T1059"],
                        "alerts": [
                            {
                                "event_id": "E1",
                                "title": "x",
                                "source": "apollo",
                                "mitre_attack": ["bogus"],
                            }
                        ],
                    }
                ]
            }
        )


def test_mitre_attack_as_a_string_fails_closed_not_coerced() -> None:
    # Regression: a scalar mitre_attack must NOT be silently coerced to an empty
    # list (which would score the case on corrupt data with no error).
    with pytest.raises(ValueError):
        corpus_from_dict(
            {
                "cases": [
                    {
                        "name": "scalar-mitre",
                        "events_total": 1,
                        "planned_techniques": ["T1059"],
                        "alerts": [
                            {
                                "event_id": "E1",
                                "title": "x",
                                "source": "apollo",
                                "mitre_attack": "T1059",
                            }
                        ],
                    }
                ]
            }
        )


def test_non_mapping_alert_fails_closed() -> None:
    with pytest.raises(ValueError):
        corpus_from_dict(
            {
                "cases": [
                    {
                        "name": "bad-shape",
                        "events_total": 1,
                        "planned_techniques": ["T1059"],
                        "alerts": ["not-a-mapping"],
                    }
                ]
            }
        )


def test_reproducibility_false_is_reached_through_the_real_producer() -> None:
    # Inject a nondeterministic evaluator so evaluate_case itself yields
    # reproducible=False (the default pure path can never reach it), then confirm
    # it classifies as a regression against any baseline.
    calls = {"n": 0}

    def flaky(alerts, planned_techniques, *, events_total):  # type: ignore[no-untyped-def]
        calls["n"] += 1
        return PurpleExerciseReport(
            outcomes=(),
            unexpected_detections=(),
            events_total=calls["n"],  # differs between the two runs
            alerts_total=0,
        )

    case = EvalCase(name="flaky", alerts=(), planned_techniques=("T1059",), events_total=1)
    metrics = evaluate_case(case, evaluator=flaky)
    assert metrics.reproducible is False
    baseline = CaseMetrics(
        detection_coverage=1.0, gap_count=0, false_positive_rate=0.0, reproducible=True
    )
    assert diff_case("flaky", metrics, baseline).status == "regressed"


def test_empty_corpus_is_benign() -> None:
    result = run_eval_suite((), _load_baseline())
    assert result.cases == ()
    assert not result.regressed


def test_empty_plan_fails_closed() -> None:
    case = EvalCase(
        name="no-plan",
        alerts=(Alert(event_id="E1", title="x", source=Source.APOLLO, mitre_attack=["T1059"]),),
        planned_techniques=(),
        events_total=1,
    )
    with pytest.raises(ValueError):
        evaluate_case(case)
