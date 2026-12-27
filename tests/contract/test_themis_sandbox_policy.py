"""Portable policy and contract tests for the THEMIS sandbox boundary."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from olympus.cli import app
from olympus.integrations.themis_cli.environment import sandbox_check
from olympus.themis.model import ScanResult
from olympus.themis.runner import TerminationCause, TerminationReport
from olympus.themis.sandbox import (
    DEFAULT_SANDBOX_USER,
    SCANNER_RUNTIME_ATTESTATION_SHA256,
    SandboxError,
    SandboxPolicy,
    UnprivilegedIdentity,
    inspect_scanner_isolation,
)
from olympus.themis.states import ExecutionState


def _policy(**overrides: object) -> SandboxPolicy:
    return SandboxPolicy(**overrides)  # type: ignore[arg-type]


def test_policy_rejects_limits_outside_their_bounds() -> None:
    for field, value in (
        ("cpu_seconds", 0),
        ("memory_bytes", 1024),
        ("max_processes", 0),
        ("open_files", 4),
        ("file_size_bytes", 10),
        ("grace_seconds", 600.0),
        ("user", "  "),
    ):
        with pytest.raises(SandboxError):
            _policy(**{field: value})


def test_policy_reads_the_environment_and_refuses_unparsable_values(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AEGIS_SANDBOX_CPU_SECONDS", "120")
    monkeypatch.setenv("AEGIS_SANDBOX_MAX_PROCESSES", "8")
    monkeypatch.setenv("AEGIS_SANDBOX_GRACE_SECONDS", "1.5")
    monkeypatch.setenv("AEGIS_SANDBOX_USER", "scanner")
    policy = SandboxPolicy.from_environment()
    assert (policy.cpu_seconds, policy.max_processes, policy.user) == (120, 8, "scanner")
    assert policy.grace_seconds == 1.5

    monkeypatch.setenv("AEGIS_SANDBOX_CPU_SECONDS", "lots")
    with pytest.raises(SandboxError, match="must be an integer"):
        SandboxPolicy.from_environment()
    monkeypatch.delenv("AEGIS_SANDBOX_CPU_SECONDS")
    monkeypatch.setenv("AEGIS_SANDBOX_ALLOW_ROOT", "perhaps")
    with pytest.raises(SandboxError, match="true/false"):
        SandboxPolicy.from_environment()


def test_default_policy_targets_an_unprivileged_account() -> None:
    assert SandboxPolicy().user == DEFAULT_SANDBOX_USER


def _isolation_fixture(tmp_path: Path) -> tuple[Path, Path, Path, Path]:
    status = tmp_path / "status"
    status.write_text(
        "CapEff:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t1\n",
        encoding="utf-8",
    )
    mountinfo = tmp_path / "mountinfo"
    mountinfo.write_text("31 23 0:28 / / ro,relatime - overlay overlay rw\n", encoding="utf-8")
    marker = tmp_path / ".dockerenv"
    marker.write_text("", encoding="utf-8")
    attestation = tmp_path / "scanner-runtime.json"
    canonical = Path("deploy/security/scanner-runtime-attestation.json")
    attestation.write_bytes(canonical.read_bytes())
    return status, mountinfo, marker, attestation


def test_live_scanner_isolation_requires_all_kernel_and_image_guards(tmp_path: Path) -> None:
    status, mountinfo, marker, attestation = _isolation_fixture(tmp_path)

    observed = inspect_scanner_isolation(
        status_path=status,
        mountinfo_path=mountinfo,
        runtime_markers=(marker,),
        attestation_path=attestation,
        trusted_uid=marker.stat().st_uid,
        platform_name="linux",
    )

    assert observed.ready
    assert observed.attestation_sha256 == SCANNER_RUNTIME_ATTESTATION_SHA256
    assert observed.missing() == ()


@pytest.mark.parametrize(
    ("mutation", "missing"),
    [
        ("marker", "OCI runtime marker"),
        ("attestation", "pinned scanner image attestation"),
        ("root", "read-only root filesystem"),
        ("capabilities", "empty effective capability set"),
        ("privileges", "no-new-privileges"),
        ("seccomp", "seccomp filter"),
    ],
)
def test_live_scanner_isolation_fails_closed_for_each_missing_guard(
    tmp_path: Path, mutation: str, missing: str
) -> None:
    status, mountinfo, marker, attestation = _isolation_fixture(tmp_path)
    runtime_markers = (marker,)
    if mutation == "marker":
        runtime_markers = (tmp_path / "absent",)
    elif mutation == "attestation":
        attestation.write_text("tampered", encoding="utf-8")
    elif mutation == "root":
        mountinfo.write_text("31 23 0:28 / / rw,relatime - overlay overlay rw\n")
    else:
        replacements = {
            "capabilities": ("CapEff:\t0000000000000000", "CapEff:\t0000000000000001"),
            "privileges": ("NoNewPrivs:\t1", "NoNewPrivs:\t0"),
            "seccomp": ("Seccomp:\t2", "Seccomp:\t0"),
        }
        old, new = replacements[mutation]
        status.write_text(status.read_text().replace(old, new))

    observed = inspect_scanner_isolation(
        status_path=status,
        mountinfo_path=mountinfo,
        runtime_markers=runtime_markers,
        attestation_path=attestation,
        trusted_uid=marker.stat().st_uid,
        platform_name="linux",
    )

    assert not observed.ready
    assert missing in observed.missing()


def test_unprivileged_identity_rejects_uid_zero() -> None:
    with pytest.raises(SandboxError):
        UnprivilegedIdentity(name="root", uid=0, gid=0)


def test_the_result_contract_carries_no_termination_when_nothing_ran() -> None:
    result = ScanResult(scanner="fake", state=ExecutionState.DISABLED, target="127.0.0.1")
    assert result.to_dict()["termination"] is None


def test_timeout_reports_reach_the_result_contract() -> None:
    report = TerminationReport(
        cause=TerminationCause.TIMEOUT, detail="slow", limit="timeout_seconds"
    )
    result = ScanResult(
        scanner="fake", state=ExecutionState.FAILED, target="127.0.0.1", termination=report
    )
    assert result.to_dict()["termination"] == {
        "cause": "timeout",
        "detail": "slow",
        "exit_code": None,
        "signal_name": None,
        "limit": "timeout_seconds",
        "escalated_to_kill": False,
        "process_group_signalled": False,
        "unprivileged_user": None,
    }


def test_doctor_reports_the_isolation_scanners_will_actually_get() -> None:
    from typer.testing import CliRunner

    result = CliRunner().invoke(app, ["themis", "doctor"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    check = next(item for item in payload["checks"] if item["name"] == "sandbox:isolation")
    assert "limits cpu_seconds=" in check["detail"]
    assert "open_files=" in check["detail"]


def test_doctor_reports_a_misconfigured_sandbox_as_not_ok(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AEGIS_SANDBOX_OPEN_FILES", "unlimited")
    check = sandbox_check()
    assert check.ok is False
    assert "must be an integer" in check.detail
