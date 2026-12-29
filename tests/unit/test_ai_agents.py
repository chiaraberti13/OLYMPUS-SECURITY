"""Deterministic Purple-cycle agents (AI-4), offline with an injected authority.

The authority is an injected port, exactly as in the pipeline tests: a double
that records real ``ScanResult``s with synthetic findings drives the cycle, so
the Red/Blue/Purple/Verifier/Remediation composition and its invariants are
exercised without a live engine. The live counterpart (real nmap through the
real Themis authority) lives in tests/live_lab/test_ai_themis_live.py.
"""

from __future__ import annotations

import pytest

from olympus.ai.agents import RemediationProposal, propose_remediation, run_purple_cycle
from olympus.ai.orchestrator import AgentAction, OrchestratorDisabledError
from olympus.ai.planner import PlanRequest
from olympus.ai.themis_authority import scanner_of
from olympus.apollo.rules import DetectionRule
from olympus.core.enums import Severity, Source
from olympus.core.models import Finding
from olympus.themis.model import ScanResult
from olympus.themis.states import ExecutionState

pytestmark = pytest.mark.unit

ON = {"OLYMPUS_AI_ENABLED": "1"}
OFF: dict[str, str] = {}


def _finding(asset_id: str, title: str, *, cve: list[str] | None = None) -> Finding:
    return Finding(
        asset_id=asset_id,
        source=Source.THEMIS,
        title=title,
        severity=Severity.HIGH,
        cve=cve or [],
    )


class _RecordingAuthority:
    """Authority double: runs scan steps and records synthetic ScanResults."""

    def __init__(self, produced: dict[str, list[Finding]]) -> None:
        self._produced = produced
        self.results: dict[str, ScanResult] = {}
        self.executed: list[str] = []

    def authorize(self, action: AgentAction) -> bool:
        return True

    def execute(self, action: AgentAction) -> str:
        scanner = scanner_of(action.name)
        if scanner is None:
            return f"coordinator step: {action.name}"
        findings = self._produced.get(scanner, [])
        self.results[action.name] = ScanResult(
            scanner=scanner,
            state=ExecutionState.LIVE,
            target="127.0.0.1",
            findings=list(findings),
        )
        self.executed.append(action.name)
        return f"{scanner}: live, {len(findings)} finding(s)"


class _ApproveAll:
    def is_approved(self, action: AgentAction) -> bool:
        return True


def _rule() -> DetectionRule:
    return DetectionRule(
        rule_id="APL-TEST-1",
        title="Suspicious service exposure",
        event_type="network.connection",
        conditions={"dest_port": "8080"},
        mitre_attack=["T1046", "T1595"],
    )


def _authority() -> _RecordingAuthority:
    # Same CVE on two distinct assets -> a shared-cve correlation is derivable.
    return _RecordingAuthority(
        {
            "nmap": [
                _finding("asset-a", "Open port 8080/tcp", cve=["CVE-2024-0001"]),
                _finding("asset-b", "Open port 9090/tcp", cve=["CVE-2024-0001"]),
            ]
        }
    )


def test_purple_cycle_runs_end_to_end_and_is_sound() -> None:
    report = run_purple_cycle(
        PlanRequest(target="127.0.0.1", scanners=("nmap",)),
        _authority(),
        _ApproveAll(),
        rules=[_rule()],
        env=ON,
    )
    assert report.ok
    assert report.verification.ok
    assert "scan:nmap" in report.red.plan_actions
    assert "scan:nmap" in report.red.executed
    assert len(report.red.observed_findings) == 2


def test_blue_reports_rule_coverage_and_correlation_support() -> None:
    report = run_purple_cycle(
        PlanRequest(target="127.0.0.1", scanners=("nmap",)),
        _authority(),
        _ApproveAll(),
        rules=[_rule()],
        env=ON,
    )
    techniques = dict(report.blue.covered_techniques)
    assert techniques == {"T1046": 1, "T1595": 1}
    # Both findings share a CVE across distinct assets, so both are correlated:
    # neither is a detection-gap candidate.
    assert report.blue.uncorrelated_findings == ()


def test_purple_correlates_and_preserves_epistemic_class() -> None:
    report = run_purple_cycle(
        PlanRequest(target="127.0.0.1", scanners=("nmap",)),
        _authority(),
        _ApproveAll(),
        rules=[_rule()],
        env=ON,
    )
    assert report.purple.correlations, "a shared-cve correlation was expected"
    for correlation in report.purple.correlations:
        # The cycle never invents or promotes: each correlation keeps its class.
        assert correlation.epistemic_class is not None
    assert report.purple.attack_layer  # Navigator layer built from the rules


def test_remediation_requires_a_retest_before_closing_a_finding() -> None:
    findings = [_finding("asset-a", "Open port 8080/tcp", cve=["CVE-2024-0001"])]
    proposals = propose_remediation(findings)
    assert len(proposals) == 1
    proposal = proposals[0]
    # VAL-2: a fresh proposal is never resolved; it carries a retest action.
    assert proposal.resolved is False
    assert proposal.retested is False
    assert proposal.retest_action
    # A failed retest does not close it; only a passing retest does.
    assert proposal.record_retest(passed=False).resolved is False
    assert proposal.record_retest(passed=False).retested is True
    assert proposal.record_retest(passed=True).resolved is True


def test_no_api_sets_resolved_without_a_retest() -> None:
    # The only way to resolved=True is record_retest(passed=True): there is no
    # constructor path or mutator that closes a finding without a retest.
    proposal = RemediationProposal(
        finding_id="finding-x",
        title="x",
        severity=Severity.LOW,
        proposed_fix="fix",
        retest_action="retest",
    )
    assert proposal.resolved is False
    assert proposal.record_retest(passed=True).resolved is True


def test_cycle_fails_closed_when_the_ai_layer_is_disabled() -> None:
    with pytest.raises(OrchestratorDisabledError):
        run_purple_cycle(
            PlanRequest(target="127.0.0.1", scanners=("nmap",)),
            _authority(),
            _ApproveAll(),
            rules=[_rule()],
            env=OFF,
        )


def test_report_to_dict_is_stable_and_versioned() -> None:
    report = run_purple_cycle(
        PlanRequest(target="127.0.0.1", scanners=("nmap",)),
        _authority(),
        _ApproveAll(),
        rules=[_rule()],
        env=ON,
    )
    first = report.to_dict()
    second = report.to_dict()
    assert first == second
    assert first["schema_name"] == "olympus.ai-purple-cycle"
    assert first["schema_version"] == "1.0.0"
    assert first["ok"] is True
    assert first["target"] == "127.0.0.1"
