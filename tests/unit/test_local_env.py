"""The local test environment of ``QA-7``: its data is readable and its suites exist."""

from __future__ import annotations

import importlib.util
import json
import socket
import sys
from pathlib import Path
from types import ModuleType

import pytest

from olympus.themis.jobs import ThemisJobStore
from olympus.themis.schedules import ScheduleStore
from olympus.vulcan.aggregate import load_findings

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def local(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    spec = importlib.util.spec_from_file_location("local_env", ROOT / "scripts/local_env.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, "local_env", module)
    spec.loader.exec_module(module)
    for name in ("HOME", "DATA", "KEY_FILE", "CERTIFICATE", "PRIVATE_KEY", "READY", "PORTS"):
        path: Path = getattr(module, name)
        monkeypatch.setattr(module, name, tmp_path / path.relative_to(ROOT / ".olympus/local"))
    return module


def test_the_synthetic_data_fills_the_pages(local: ModuleType) -> None:
    local._seed()
    now = {item.finding_id for item in load_findings([local.DATA / "findings/scan.json"])}
    before = {item.finding_id for item in load_findings([local.DATA / "baseline/scan.json"])}
    assert len(now & before) == 2 and now - before and before - now
    jobs = ThemisJobStore(local.DATA / "themis-jobs.sqlite3")
    assert {job.state.value for job in jobs.list(limit=10)} == {
        "succeeded",
        "partial",
        "cancelled",
    }
    assert len(ScheduleStore(jobs).all().schedules) == 1
    assert local.READY.exists()
    if sys.platform != "win32":
        assert {path.stat().st_mode & 0o777 for path in (local.PRIVATE_KEY, local.KEY_FILE)} == {
            0o600
        }


def test_reset_refuses_while_the_environment_answers(local: ModuleType) -> None:
    local.DATA.mkdir()
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen()
        local.PORTS.write_text(json.dumps([busy.getsockname()[1]]), encoding="utf-8")
        assert local.reset(False) == 2
        assert local.DATA.exists()
    assert local.reset(False) == 0
    assert not local.DATA.exists()


def test_every_suite_names_files_that_exist(local: ModuleType) -> None:
    parallel, alone = local._checks(everything=True)
    for check in [*parallel, *alone]:
        for command in check.commands:
            for word in command:
                path = word.removeprefix("--ignore=")
                if path.startswith(("tests/", "scripts/", "src/", ".github/")):
                    assert (ROOT / path).exists(), f"{check.name}: {path}"
