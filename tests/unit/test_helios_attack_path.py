"""Tests for the AD attack-path analysis core (ROADMAP ``REDK-2``).

Offline, on a committed **synthetic** directory snapshot. Exercises scope-gating,
shortest-path ranking, remediation, the Finding mapping, fail-closed
authorization, deterministic output and the absence of any network call.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from olympus.cli import app
from olympus.core.enums import Severity, Source
from olympus.core.execution import AuthorizationRequiredError, ExecutionPolicy
from olympus.helios.attack_path import (
    AttackPath,
    AttackPathScope,
    AttackPathScopeError,
    AttackStep,
    DirectoryCollector,
    analyze_recorded,
    assess_attack_paths,
    find_attack_paths,
    load_scope,
    parse_directory,
)

pytestmark = pytest.mark.unit

_FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "helios" / "ad"


def _snapshot() -> str:
    return (_FIXTURES / "snapshot.json").read_text()


def _scope() -> AttackPathScope:
    return AttackPathScope(domains=["corp.local"])


class _StaticCollector:
    def __init__(self, payload: str) -> None:
        self._payload = payload

    def collect(self) -> str:
        return self._payload


def test_scope_requires_at_least_one_domain() -> None:
    # The public boundary (load_scope) normalises every construction error to
    # AttackPathScopeError; the raw constructor raises Pydantic's ValidationError.
    with pytest.raises(AttackPathScopeError, match="at least one"):
        load_scope(json.dumps({"domains": []}))


def test_scope_rejects_an_invalid_domain() -> None:
    with pytest.raises(AttackPathScopeError, match="invalid"):
        load_scope(json.dumps({"domains": ["not a domain"]}))


def test_analyze_finds_ranked_paths() -> None:
    run = analyze_recorded(_scope(), _snapshot())
    # Two high-value targets reachable; u-ext (OTHER.LOCAL) is out of scope.
    assert run.total == 2
    # Ordered by (length, start, target): the direct AdminTo to DC01 first.
    first, second = run.paths
    assert first.target_id == "c-dc01"
    assert first.length == 1
    assert first.severity is Severity.CRITICAL
    assert second.target_id == "g-da"
    assert second.length == 3
    assert second.severity is Severity.HIGH


def test_out_of_scope_principal_and_its_edges_are_dropped() -> None:
    graph = parse_directory(_scope(), _snapshot())
    assert graph.get("u-ext") is None  # OTHER.LOCAL dropped
    assert len(graph.principals) == 5
    # No path ever reaches the out-of-scope target.
    assert all(path.target_id != "u-ext" for path in find_attack_paths(graph))


def test_unrecognised_edge_type_is_dropped() -> None:
    graph = parse_directory(_scope(), _snapshot())
    assert all(step.edge_type != "NotARealEdge" for step in graph.edges)


def test_remediation_points_at_the_first_dangerous_acl() -> None:
    run = analyze_recorded(_scope(), _snapshot())
    da_path = next(p for p in run.paths if p.target_id == "g-da")
    remediation = da_path.remediation_step()
    assert remediation is not None
    # MemberOf is structural; the first grantable right is ForceChangePassword.
    assert remediation.edge_type == "ForceChangePassword"


def test_findings_map_to_the_shared_contract() -> None:
    run = analyze_recorded(_scope(), _snapshot())
    findings = run.findings(engagement_id=None)
    assert {f.asset_id for f in findings} == {"c-dc01", "g-da"}
    assert all(f.source is Source.HELIOS for f in findings)
    assert all("attack-path" in f.tags for f in findings)
    da = next(f for f in findings if f.asset_id == "g-da")
    assert any("remediation: remove ForceChangePassword" in line for line in da.evidence)
    # A path whose only step is a lateral edge (AdminTo) has no grantable ACL to
    # cut, so the remediation is phrased honestly as access to review/limit.
    dc = next(f for f in findings if f.asset_id == "c-dc01")
    assert any(
        "no grantable ACL on this path; review/limit AdminTo" in line for line in dc.evidence
    )


def test_assess_is_fail_closed_without_authorization() -> None:
    with pytest.raises(AuthorizationRequiredError):
        assess_attack_paths(_scope(), collector=_StaticCollector(_snapshot()), authorized=False)


def test_assess_with_authorization_and_collector_finds_paths() -> None:
    run = assess_attack_paths(_scope(), collector=_StaticCollector(_snapshot()), authorized=True)
    assert run.total == 2
    assert run.principals_in_scope == 5


def test_assess_without_a_collector_is_inert_but_authorized() -> None:
    # Authorization still required; with no collector there is simply nothing to do.
    run = assess_attack_paths(_scope(), collector=None, authorized=True)
    assert run.total == 0
    with pytest.raises(AuthorizationRequiredError):
        assess_attack_paths(_scope(), collector=None, authorized=False)


def test_collector_error_is_captured_not_raised() -> None:
    class _Boom:
        def collect(self) -> str:
            raise RuntimeError("network down")

    run = assess_attack_paths(_scope(), collector=_Boom(), authorized=True)
    assert run.total == 0
    assert run.errors and run.errors[0][0] == "collector"


def test_policy_argument_also_gates_authorization() -> None:
    with pytest.raises(AuthorizationRequiredError):
        assess_attack_paths(
            _scope(),
            collector=_StaticCollector(_snapshot()),
            authorized=True,
            policy=ExecutionPolicy(authorized=False),
        )


def test_severity_scales_with_path_length() -> None:
    def path_of(n: int) -> AttackPath:
        steps = tuple(
            AttackStep(source_id=f"p{i}", edge_type="MemberOf", target_id=f"p{i + 1}")
            for i in range(n)
        )
        return AttackPath(start_id="p0", target_id=f"p{n}", steps=steps)

    assert path_of(1).severity is Severity.CRITICAL
    assert path_of(3).severity is Severity.HIGH
    assert path_of(5).severity is Severity.MEDIUM
    assert path_of(7).severity is Severity.LOW


def test_analysis_is_deterministic() -> None:
    scope = _scope()
    payload = _snapshot()
    first = analyze_recorded(scope, payload).manifest()
    second = analyze_recorded(scope, payload).manifest()
    assert first == second


def test_malformed_snapshot_fails_closed() -> None:
    scope = _scope()
    with pytest.raises(AttackPathScopeError):
        parse_directory(scope, "not json")
    with pytest.raises(AttackPathScopeError):
        parse_directory(scope, "[]")  # not an object
    with pytest.raises(AttackPathScopeError):
        parse_directory(scope, json.dumps({"principals": "nope"}))


def test_deeply_nested_snapshot_is_rejected_before_decoding() -> None:
    payload = '{"principals":' + "[" * 100 + "]" * 100 + "}"
    with pytest.raises(AttackPathScopeError):
        parse_directory(_scope(), payload)


def test_load_scope_validates_json_and_domains() -> None:
    scope = load_scope(json.dumps({"domains": ["corp.local"]}))
    assert scope.covers("corp.local")
    assert scope.covers("child.corp.local")
    assert not scope.covers("other.local")
    with pytest.raises(AttackPathScopeError):
        load_scope("not json")
    with pytest.raises(AttackPathScopeError):
        load_scope(json.dumps({"domains": []}))


def test_build_makes_no_network_call(forbid_preflight_network) -> None:  # type: ignore[no-untyped-def]
    run = analyze_recorded(_scope(), _snapshot())
    assert run.total == 2
    # Confirm the injected-port design: a Protocol collector is all the live path needs.
    assert hasattr(DirectoryCollector, "collect")


# --- CLI (olympus helios attack-path), offline analyzer of a collected snapshot ---

_RUNNER = CliRunner()


def _write_scope(tmp_path: Path) -> Path:
    path = tmp_path / "scope.json"
    path.write_text(json.dumps({"domains": ["corp.local"]}))
    return path


def _write_snapshot(tmp_path: Path) -> Path:
    path = tmp_path / "snapshot.json"
    path.write_text(_snapshot())
    return path


def test_cli_reports_paths_with_findings_exit(tmp_path: Path) -> None:
    result = _RUNNER.invoke(
        app,
        [
            "helios",
            "attack-path",
            "--input",
            str(_write_snapshot(tmp_path)),
            "--scope",
            str(_write_scope(tmp_path)),
            "--i-am-authorized",
        ],
    )
    assert result.exit_code == 1  # findings
    manifest = json.loads(result.stdout)
    assert manifest["paths_found"] == 2
    assert manifest["schema_name"] == "olympus.helios-attack-paths"


def test_cli_is_fail_closed_without_authorization(tmp_path: Path) -> None:
    result = _RUNNER.invoke(
        app,
        [
            "helios",
            "attack-path",
            "--input",
            str(_write_snapshot(tmp_path)),
            "--scope",
            str(_write_scope(tmp_path)),
        ],
    )
    assert result.exit_code == 4  # not authorized


def test_cli_rejects_a_malformed_snapshot(tmp_path: Path) -> None:
    snapshot = tmp_path / "bad.json"
    snapshot.write_text("not json")
    result = _RUNNER.invoke(
        app,
        [
            "helios",
            "attack-path",
            "--input",
            str(snapshot),
            "--scope",
            str(_write_scope(tmp_path)),
            "--i-am-authorized",
        ],
    )
    assert result.exit_code == 2  # usage


def test_cli_writes_manifest_to_output_file_0600(tmp_path: Path) -> None:
    out = tmp_path / "paths.json"
    result = _RUNNER.invoke(
        app,
        [
            "helios",
            "attack-path",
            "--input",
            str(_write_snapshot(tmp_path)),
            "--scope",
            str(_write_scope(tmp_path)),
            "--i-am-authorized",
            "--output",
            str(out),
        ],
    )
    assert result.exit_code == 1
    assert out.exists()
    assert (out.stat().st_mode & 0o777) == 0o600
    manifest = json.loads(out.read_text())
    assert manifest["paths_found"] == 2
