"""Specialized Red/Blue/Purple + Verifier/Remediation agents (AI-4).

This is the agent layer the roadmap's AI-4 describes: not a parallel engine, but
a thin, deterministic composition of the verified pieces already in the
platform, threaded into the end-to-end **Purple cycle**:

* **Red** proposes a controlled verification — it compiles the goal into a plan
  (`olympus.ai.planner`) and runs it through the gated pipeline
  (`olympus.ai.pipeline.run_goal`), so every active step is authorized by the
  live Themis authority and leaves signed evidence. Red never executes directly.
* **Blue** assesses the observed findings against the loaded detection rules:
  which ATT&CK techniques the detections cover (`olympus.apollo.attack`), and
  which observed findings have **no** correlation support and are therefore
  candidate detection gaps — flagged as candidates, never asserted as gaps.
* **Purple** correlates the observed findings (`olympus.vulcan.correlate`, each
  correlation keeping its own epistemic class) and emits an ATT&CK Navigator
  layer from the detections.
* **Verifier** is the independent trail audit already produced by the pipeline
  (`olympus.ai.verifier`): the cycle surfaces it, it does not re-run it.
* **Remediation** proposes a fix per observed finding and **requires a retest**:
  a proposal is never ``resolved`` until a retest outcome is recorded (VAL-2).

Epistemic honesty is structural: observed findings are facts; correlations carry
their class; detection-gap candidates and remediation proposals are explicitly
proposals, and nothing here promotes one to the other. The layer is off by
default with the rest of the AI stack (the pipeline refuses when the flag is
off), and it adds no capability whose deterministic path does not already exist.

Scope note (AI-4): the *full* acceptance — an authorized, reproducible Purple
lab with an expected outcome per agent, and retest-validated closure — also
depends on PURPLE-1, VAL-2 and VAL-3, which are still in progress. This module
provides the deterministic agent composition and its invariants; the lab-bound
acceptance is tracked there.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace

from olympus.ai.orchestrator import ApprovalGate, Budget, ExecutionAuthority
from olympus.ai.pipeline import PipelineResult, run_goal
from olympus.ai.planner import PlanRequest
from olympus.ai.verifier import VerificationReport
from olympus.apollo.attack import build_navigator_layer, techniques_from_rules
from olympus.apollo.rules import DetectionRule
from olympus.core.enums import Severity
from olympus.core.models import Finding
from olympus.vulcan.correlate import Correlation, correlate_findings

SCHEMA_NAME = "olympus.ai-purple-cycle"
SCHEMA_VERSION = "1.0.0"


@dataclass(frozen=True)
class RedReport:
    """What Red proposed and what the gated run actually did."""

    plan_actions: tuple[str, ...]
    executed: tuple[str, ...]
    observed_findings: tuple[Finding, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "plan_actions": list(self.plan_actions),
            "executed": list(self.executed),
            "observed_finding_count": len(self.observed_findings),
        }


@dataclass(frozen=True)
class BlueReport:
    """Blue's defensive read of the observed findings and the loaded detections."""

    #: ATT&CK techniques the loaded detection rules cover, with their counts.
    covered_techniques: tuple[tuple[str, int], ...]
    #: Finding ids with no correlation support — candidate detection gaps, not
    #: asserted gaps (a single tool reporting something unseen elsewhere).
    uncorrelated_findings: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "covered_techniques": [list(pair) for pair in self.covered_techniques],
            "uncorrelated_findings": list(self.uncorrelated_findings),
        }


@dataclass(frozen=True)
class PurpleReport:
    """Purple's correlation of Red/Blue and its ATT&CK coverage layer."""

    correlations: tuple[Correlation, ...]
    attack_layer: Mapping[str, object]

    def to_dict(self) -> dict[str, object]:
        return {
            "correlations": [c.to_dict() for c in self.correlations],
            "attack_layer": dict(self.attack_layer),
        }


@dataclass(frozen=True)
class RemediationProposal:
    """A proposed fix for one finding that is not closed until a retest passes.

    ``resolved`` cannot be set to ``True`` directly: only :meth:`record_retest`
    with a passing retest flips it, which is the structural form of the VAL-2
    rule that a fix never closes a finding without a retest.
    """

    finding_id: str
    title: str
    severity: Severity
    proposed_fix: str
    retest_action: str
    retested: bool = False
    resolved: bool = False

    def record_retest(self, *, passed: bool) -> RemediationProposal:
        """Return a copy with the retest recorded; resolved only when it passed."""
        return replace(self, retested=True, resolved=passed)

    def to_dict(self) -> dict[str, object]:
        return {
            "finding_id": self.finding_id,
            "title": self.title,
            "severity": self.severity.value,
            "proposed_fix": self.proposed_fix,
            "retest_action": self.retest_action,
            "retested": self.retested,
            "resolved": self.resolved,
        }


@dataclass(frozen=True)
class PurpleCycleReport:
    """The end-to-end Purple cycle output: Red → Blue → Purple → Verify → Remediate."""

    target: str
    red: RedReport
    blue: BlueReport
    purple: PurpleReport
    verification: VerificationReport
    remediation: tuple[RemediationProposal, ...]
    run_ok: bool

    @property
    def ok(self) -> bool:
        """Sound only when the gated run succeeded and the trail verified."""
        return self.run_ok and self.verification.ok

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_name": SCHEMA_NAME,
            "schema_version": SCHEMA_VERSION,
            "target": self.target,
            "ok": self.ok,
            "red": self.red.to_dict(),
            "blue": self.blue.to_dict(),
            "purple": self.purple.to_dict(),
            "verification": self.verification.to_dict(),
            "remediation": [r.to_dict() for r in self.remediation],
        }


def _remediation_hint(finding: Finding) -> str:
    """A concrete-as-possible fix hint from the finding, never invented detail."""
    if finding.remediation.strip():
        return finding.remediation.strip()
    if finding.cve:
        return f"Patch or mitigate {', '.join(sorted(set(finding.cve)))} on the affected asset."
    return "Review and remediate the reported weakness on the affected asset, then retest."


def propose_remediation(findings: Sequence[Finding]) -> tuple[RemediationProposal, ...]:
    """One fix proposal per finding, each requiring a retest before closure."""
    return tuple(
        RemediationProposal(
            finding_id=f.finding_id,
            title=f.title,
            severity=f.severity,
            proposed_fix=_remediation_hint(f),
            retest_action=f"re-run the producing scanner against {f.asset_id} and confirm resolved",
        )
        for f in findings
    )


def assess_blue(
    findings: Sequence[Finding],
    correlations: Sequence[Correlation],
    rules: Sequence[DetectionRule],
) -> BlueReport:
    """Blue's read: detection coverage over rules and uncorrelated findings."""
    counts = techniques_from_rules(rules)
    covered = tuple(sorted((tech, n) for tech, n in counts.items()))
    correlated_ids = {member for c in correlations for member in c.members}
    uncorrelated = tuple(
        sorted(f.finding_id for f in findings if f.finding_id not in correlated_ids)
    )
    return BlueReport(covered_techniques=covered, uncorrelated_findings=uncorrelated)


def run_purple_cycle(
    request: PlanRequest,
    authority: ExecutionAuthority,
    approvals: ApprovalGate,
    *,
    rules: Sequence[DetectionRule] = (),
    budget: Budget | None = None,
    env: Mapping[str, str] | None = None,
) -> PurpleCycleReport:
    """Run the deterministic Purple cycle around a single gated pipeline run.

    Red proposes and the pipeline executes under gating (``run_goal``); the
    observed findings are read from the authority's recorded results; Blue, Purple
    and Remediation then operate deterministically on those findings, and the
    pipeline's own verification is surfaced. Fails closed with the pipeline (a
    disabled AI layer or a malformed goal raises before anything executes).
    """
    result: PipelineResult = run_goal(request, authority, approvals, budget=budget, env=env)
    findings = _observed_findings(authority)
    red = RedReport(
        plan_actions=result.plan.names(),
        executed=tuple(o.action for o in result.outcomes if o.status == "ran"),
        observed_findings=findings,
    )
    correlations = correlate_findings(findings)
    layer = build_navigator_layer(techniques_from_rules(rules)) if rules else {}
    purple = PurpleReport(correlations=correlations, attack_layer=layer)
    blue = assess_blue(findings, correlations, rules)
    remediation = propose_remediation(findings)
    return PurpleCycleReport(
        target=request.target,
        red=red,
        blue=blue,
        purple=purple,
        verification=result.verification,
        remediation=remediation,
        run_ok=result.ok,
    )


def _observed_findings(authority: ExecutionAuthority) -> tuple[Finding, ...]:
    """Read the observed findings the authority recorded, if it records any.

    Works with the live :class:`~olympus.ai.themis_authority.ThemisExecutionAuthority`
    (which keeps a ``results`` map of real ``ScanResult``s) and with any test
    double exposing the same attribute; an authority that records nothing yields
    no findings rather than an error.
    """
    collected: list[Finding] = []
    results = getattr(authority, "results", None)
    if isinstance(results, Mapping):
        for action_name in sorted(results):
            scan = results[action_name]
            collected.extend(getattr(scan, "findings", ()))
    return tuple(collected)
