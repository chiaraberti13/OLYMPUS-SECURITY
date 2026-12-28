"""The L3 all-engines runner and its target keep the lab honest (QA-3 / TOOLS-4.2).

``labs/l3/run_all.sh`` builds the deliberately-vulnerable target and runs every engine
against it live, then fails unless each engine's result actually contains the weakness
declared in ``labs/l3/expected.toml``. These tests pin that contract (and the target's
refusal to start outside a container) so a careless edit cannot turn the lab into a
rubber stamp.
"""

from __future__ import annotations

import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

_ROOT = Path(__file__).resolve().parents[2]
_RUN_ALL = _ROOT / "labs" / "l3" / "run_all.sh"
_EXPECTED = _ROOT / "labs" / "l3" / "expected.toml"
_TARGET = _ROOT / "labs" / "l3" / "target" / "app.py"


def test_scripts_and_fixtures_exist() -> None:
    assert _RUN_ALL.is_file() and _EXPECTED.is_file() and _TARGET.is_file()


def test_run_all_is_valid_bash() -> None:
    bash = shutil.which("bash")
    if bash is None:  # pragma: no cover - bash is present in CI and dev images
        pytest.skip("bash is not available")
    result = subprocess.run(
        [bash, "-n", str(_RUN_ALL)], capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stderr


def test_run_all_drives_the_engagement_runner_and_checks_findings() -> None:
    text = _RUN_ALL.read_text(encoding="utf-8")
    # It must authorize each scan through the engagement runner, not a weaker path.
    assert "run_engagement.sh" in text
    assert "expected.toml" in text
    # A missing result, a non-live state, or the declared text absent from the
    # findings must each fail the lab (never a silent pass).
    assert 'state") != "live"' in text
    assert "no result" in text and "not in" in text


def test_target_refuses_to_start_outside_a_container() -> None:
    # The target is deliberately vulnerable (command and SQL injection), so it must
    # never run on a developer's host, only inside the isolated lab container.
    text = _TARGET.read_text(encoding="utf-8")
    assert "/.dockerenv" in text
    assert "deliberately vulnerable" in text


def test_every_expected_entry_names_a_target_and_a_needle() -> None:
    spec = tomllib.loads(_EXPECTED.read_text(encoding="utf-8"))
    assert spec, "expected.toml must declare at least one engine"
    for engine, entry in spec.items():
        assert entry.get("target"), f"{engine} has no target"
        assert entry.get("finds"), f"{engine} has no expected finding text"
