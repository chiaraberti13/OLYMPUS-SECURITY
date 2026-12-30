"""CLI tests for ``olympus themis api-scan`` (offline)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from olympus.core.exit_codes import ExitCode
from olympus.integrations.cli import themis_app

pytestmark = pytest.mark.unit

runner = CliRunner()


def _scope(tmp_path: Path) -> Path:
    path = tmp_path / "scope.json"
    path.write_text(
        json.dumps(
            {
                "schema_name": "olympus.themis-scope",
                "schema_version": "1.0.0",
                "allowed_hosts": ["example.com"],
            }
        ),
        encoding="utf-8",
    )
    return path


def test_list_reports_only_implemented_engines() -> None:
    result = runner.invoke(themis_app, ["api-scan", "--list"])
    assert result.exit_code == 0
    assert json.loads(result.stdout) == {"api_engines": ["openvas", "zap"]}


def test_simulate_needs_no_daemon_and_is_labelled(tmp_path: Path) -> None:
    result = runner.invoke(
        themis_app,
        [
            "api-scan",
            "zap",
            "--target",
            "http://example.com/",
            "--scope",
            str(_scope(tmp_path)),
            "--simulate",
        ],
    )
    assert result.exit_code == ExitCode.OK
    document = json.loads(result.stdout)
    assert document["state"] == "simulation"
    assert "[SIMULATION]" in document["findings"][0]["title"]


def test_real_scan_without_daemon_credentials_is_usage_error(tmp_path: Path) -> None:
    result = runner.invoke(
        themis_app,
        ["api-scan", "zap", "--target", "http://example.com/", "--scope", str(_scope(tmp_path))],
    )
    assert result.exit_code == ExitCode.USAGE
    assert "THEMIS_ZAP_API_KEY" in result.stderr


def test_unimplemented_engine_is_usage_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("THEMIS_NESSUS_URL", "http://nessus:8834")
    monkeypatch.setenv("THEMIS_NESSUS_API_KEY", "x")
    result = runner.invoke(
        themis_app,
        ["api-scan", "nessus", "--target", "http://example.com/", "--scope", str(_scope(tmp_path))],
    )
    assert result.exit_code == ExitCode.USAGE
    assert "not implemented" in result.stderr
