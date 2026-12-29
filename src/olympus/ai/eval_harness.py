"""Deterministic, offline evaluation harness for the AI layer (ROADMAP ``AI-7``).

A reproducible quality gate for the AI workflows, settled by ADR-012 / ``DEC-16``:

* it is **deterministic, reproducible and offline** and **reuses the existing
  evaluation path** (`olympus.athena.purple.evaluate_detection_exercise`, which
  scores detection over Apollo telemetry) — it is *not* a new scoring engine;
* "improvement" is a **measured delta against a committed baseline** on honest
  metrics (detection coverage, gap count, false-positive rate) plus
  **reproducibility** — never an opaque learned score. A case that cannot be
  reproduced to the same result does not count as an improvement; it is a
  regression;
* it is **additive**: it weakens no existing gate. The suite simply reports
  whether any case regressed against the committed baseline, so the result is
  traceable and comparable across versions.

The corpus of cases and the baseline are committed data (see
``tests/fixtures/ai/eval/``); this module is the pure logic that scores a case,
diffs it against the baseline and classifies the change. It performs no I/O and
no network call — a caller loads the committed JSON and passes plain mappings in.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Literal, Protocol

from olympus.athena.purple import PurpleExerciseReport, evaluate_detection_exercise
from olympus.core.enums import Source
from olympus.core.models import Alert

#: Self-describing header for a serialised suite result / baseline (an internal AI
#: artifact, not a published cross-tool catalog contract).
DOCUMENT_KIND = "olympus.ai-eval"
DOCUMENT_VERSION = "1.0.0"

#: How a case's metrics compare to the committed baseline.
CaseStatus = Literal["improved", "regressed", "unchanged", "new"]


class DetectionEvaluator(Protocol):
    """The detection-scoring seam: the existing Purple evaluation path by default.

    Injectable so reproducibility can be exercised for real — a test can supply an
    evaluator that returns different reports on successive calls to drive the
    non-reproducible branch, which the default pure path can never reach.
    """

    def __call__(
        self,
        alerts: Sequence[Alert],
        planned_techniques: Iterable[str],
        *,
        events_total: int,
    ) -> PurpleExerciseReport: ...


@dataclass(frozen=True)
class EvalCase:
    """One committed evaluation case: an attack plan, its replayed detections.

    ``alerts`` are what the detection set produced over the attack telemetry
    (Apollo alerts); ``planned_techniques`` is the red-team plan; ``events_total``
    is how many events were replayed. These are exactly the inputs the existing
    Purple evaluation path consumes — the harness adds no new scoring.
    """

    name: str
    alerts: tuple[Alert, ...]
    planned_techniques: tuple[str, ...]
    events_total: int


@dataclass(frozen=True)
class CaseMetrics:
    """The reproducible metrics for one case (``DEC-16``)."""

    detection_coverage: float
    gap_count: int
    false_positive_rate: float
    reproducible: bool

    def to_dict(self) -> dict[str, object]:
        """A JSON-serialisable projection (rounded, so byte-stable)."""
        return {
            "detection_coverage": self.detection_coverage,
            "gap_count": self.gap_count,
            "false_positive_rate": self.false_positive_rate,
            "reproducible": self.reproducible,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> CaseMetrics:
        """Rebuild metrics from :meth:`to_dict` output (for a committed baseline)."""
        return cls(
            detection_coverage=round(float(str(data.get("detection_coverage", 0.0))), 4),
            gap_count=int(str(data.get("gap_count", 0))),
            false_positive_rate=round(float(str(data.get("false_positive_rate", 0.0))), 4),
            reproducible=bool(data.get("reproducible", False)),
        )


@dataclass(frozen=True)
class CaseDelta:
    """One case's current metrics, the baseline it was compared to, and the verdict."""

    name: str
    metrics: CaseMetrics
    baseline: CaseMetrics | None
    coverage_delta: float
    gap_delta: int
    fp_delta: float
    status: CaseStatus

    def to_dict(self) -> dict[str, object]:
        """A JSON-serialisable projection of this case delta."""
        return {
            "name": self.name,
            "metrics": self.metrics.to_dict(),
            "baseline": self.baseline.to_dict() if self.baseline is not None else None,
            "coverage_delta": self.coverage_delta,
            "gap_delta": self.gap_delta,
            "fp_delta": self.fp_delta,
            "status": self.status,
        }


@dataclass(frozen=True)
class EvalSuiteResult:
    """The outcome of running the whole eval corpus against the baseline."""

    cases: tuple[CaseDelta, ...]

    @property
    def regressed(self) -> bool:
        """Whether any case regressed — the additive gate's fail condition."""
        return any(case.status == "regressed" for case in self.cases)

    @property
    def improved(self) -> tuple[str, ...]:
        """Names of cases that improved, sorted."""
        return tuple(case.name for case in self.cases if case.status == "improved")

    @property
    def regressions(self) -> tuple[str, ...]:
        """Names of cases that regressed, sorted."""
        return tuple(case.name for case in self.cases if case.status == "regressed")

    def to_dict(self) -> dict[str, object]:
        """A deterministic, JSON-serialisable projection of the suite result."""
        return {
            "kind": DOCUMENT_KIND,
            "version": DOCUMENT_VERSION,
            "regressed": self.regressed,
            "cases": [case.to_dict() for case in self.cases],
        }


def evaluate_case(
    case: EvalCase, *, evaluator: DetectionEvaluator = evaluate_detection_exercise
) -> CaseMetrics:
    """Score one case through the existing Purple evaluation path.

    The evaluation is run twice and the metrics count as ``reproducible`` only when
    the two runs agree byte-for-byte; a non-reproducible case never counts as an
    improvement (``DEC-16``). With the default evaluator, which is pure and
    deterministic, this always holds — the check guards against a future runtime
    nondeterminism in the scoring path, and ``evaluator`` is injectable so the
    non-reproducible branch can be exercised.
    """
    first = evaluator(case.alerts, case.planned_techniques, events_total=case.events_total)
    second = evaluator(case.alerts, case.planned_techniques, events_total=case.events_total)
    reproducible = first.to_dict() == second.to_dict()

    detected = len(first.detected)
    unexpected = len(first.unexpected_detections)
    fired_total = detected + unexpected
    false_positive_rate = round(unexpected / fired_total, 4) if fired_total else 0.0
    return CaseMetrics(
        detection_coverage=first.detection_rate,
        gap_count=len(first.missed),
        false_positive_rate=false_positive_rate,
        reproducible=reproducible,
    )


def _classify(metrics: CaseMetrics, baseline: CaseMetrics | None) -> CaseStatus:
    """Classify a case's change versus its baseline (improvement is measured)."""
    if baseline is None:
        return "new"
    # A case that cannot be reproduced to the same result is a regression, never
    # an improvement — DEC-16's reproducibility requirement.
    if not metrics.reproducible:
        return "regressed"
    coverage_delta = round(metrics.detection_coverage - baseline.detection_coverage, 4)
    gap_delta = metrics.gap_count - baseline.gap_count
    fp_delta = round(metrics.false_positive_rate - baseline.false_positive_rate, 4)
    # Any metric moving the wrong way is a regression (less coverage, more gaps,
    # more false positives), even if another metric improved.
    if coverage_delta < 0 or gap_delta > 0 or fp_delta > 0:
        return "regressed"
    if coverage_delta > 0 or gap_delta < 0 or fp_delta < 0:
        return "improved"
    return "unchanged"


def diff_case(name: str, metrics: CaseMetrics, baseline: CaseMetrics | None) -> CaseDelta:
    """Build the :class:`CaseDelta` for one case against its baseline."""
    if baseline is None:
        return CaseDelta(
            name=name,
            metrics=metrics,
            baseline=None,
            coverage_delta=0.0,
            gap_delta=0,
            fp_delta=0.0,
            status="new",
        )
    return CaseDelta(
        name=name,
        metrics=metrics,
        baseline=baseline,
        coverage_delta=round(metrics.detection_coverage - baseline.detection_coverage, 4),
        gap_delta=metrics.gap_count - baseline.gap_count,
        fp_delta=round(metrics.false_positive_rate - baseline.false_positive_rate, 4),
        status=_classify(metrics, baseline),
    )


def run_eval_suite(
    cases: Sequence[EvalCase],
    baseline: Mapping[str, CaseMetrics],
) -> EvalSuiteResult:
    """Score every case and diff it against the committed baseline, deterministically.

    Cases are evaluated in sorted-by-name order, so the suite result is stable and
    comparable across versions. A case missing from the baseline is reported as
    ``new`` (not a regression); the gate fails only on a real regression.
    """
    deltas = tuple(
        diff_case(case.name, evaluate_case(case), baseline.get(case.name))
        for case in sorted(cases, key=lambda c: c.name)
    )
    return EvalSuiteResult(cases=deltas)


def case_from_dict(data: Mapping[str, object]) -> EvalCase:
    """Build an :class:`EvalCase` from a committed corpus entry.

    Each alert is a minimal mapping (``event_id``, ``title``, ``source``,
    ``rule_id``, ``mitre_attack``); it is validated through the real
    :class:`~olympus.core.models.Alert` contract. The corpus **fails closed**:
    a malformed entry (a non-mapping alert, or ``mitre_attack`` /
    ``planned_techniques`` / ``alerts`` that is not a list) raises ``ValueError``
    rather than being silently coerced and scored as if it were valid data.
    """
    raw_alerts = data.get("alerts", [])
    if not isinstance(raw_alerts, list):
        raise ValueError("corpus case 'alerts' must be a list")
    alerts: list[Alert] = []
    for item in raw_alerts:
        if not isinstance(item, Mapping):
            raise ValueError("corpus alert must be a mapping")
        raw_mitre = item.get("mitre_attack", [])
        if not isinstance(raw_mitre, list):
            raise ValueError("corpus alert 'mitre_attack' must be a list")
        rule_id = item.get("rule_id")
        alerts.append(
            Alert(
                event_id=str(item.get("event_id", "")),
                title=str(item.get("title", "")),
                source=Source(str(item.get("source", Source.APOLLO.value))),
                rule_id=str(rule_id) if rule_id is not None else None,
                mitre_attack=[str(t) for t in raw_mitre],
            )
        )
    raw_planned = data.get("planned_techniques", [])
    if not isinstance(raw_planned, list):
        raise ValueError("corpus case 'planned_techniques' must be a list")
    planned = tuple(str(t) for t in raw_planned)
    return EvalCase(
        name=str(data.get("name", "")),
        alerts=tuple(alerts),
        planned_techniques=planned,
        events_total=int(str(data.get("events_total", 0))),
    )


def corpus_from_dict(data: Mapping[str, object]) -> tuple[EvalCase, ...]:
    """Build the eval corpus (a tuple of cases) from a committed document."""
    raw_cases = data.get("cases", [])
    if not isinstance(raw_cases, list):
        return ()
    return tuple(case_from_dict(item) for item in raw_cases if isinstance(item, Mapping))


def baseline_from_dict(data: Mapping[str, object]) -> dict[str, CaseMetrics]:
    """Build a name->metrics baseline from a committed document."""
    raw_cases = data.get("cases", [])
    baseline: dict[str, CaseMetrics] = {}
    if isinstance(raw_cases, list):
        for item in raw_cases:
            if not isinstance(item, Mapping):
                continue
            metrics = item.get("metrics")
            if not isinstance(metrics, Mapping):
                continue
            baseline[str(item.get("name", ""))] = CaseMetrics.from_dict(metrics)
    return baseline


def baseline_to_dict(baseline: Mapping[str, CaseMetrics]) -> dict[str, object]:
    """Serialise a baseline deterministically (cases sorted by name)."""
    return {
        "kind": DOCUMENT_KIND,
        "version": DOCUMENT_VERSION,
        "cases": [{"name": name, "metrics": baseline[name].to_dict()} for name in sorted(baseline)],
    }


__all__ = [
    "DOCUMENT_KIND",
    "DOCUMENT_VERSION",
    "CaseDelta",
    "CaseMetrics",
    "CaseStatus",
    "EvalCase",
    "EvalSuiteResult",
    "baseline_from_dict",
    "baseline_to_dict",
    "case_from_dict",
    "corpus_from_dict",
    "diff_case",
    "evaluate_case",
    "run_eval_suite",
]
