"""Nothing reaches a scanner environment without an exact version and a hash (offline)."""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path

import pytest

from olympus.engines.loader import load_all
from olympus.integrations.scanners import by_name

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[2]
LOCKS = ROOT / "docker" / "locks"


def _script():  # type: ignore[no-untyped-def]
    path = ROOT / "scripts" / "lock_engine_environments.py"
    spec = importlib.util.spec_from_file_location("lock_engine_environments", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _locked() -> dict[str, tuple[str, list[str]]]:
    script = _script()
    return {
        name: needed
        for name, manifest in load_all().items()
        if (needed := script.requirements(manifest)) is not None
        and (spec := by_name(name)) is not None
        and spec.in_scanner_image
    }


def test_there_is_one_lock_for_every_python_and_ruby_environment() -> None:
    assert {path.stem for path in LOCKS.glob("*.txt")} == set(_locked())


@pytest.mark.parametrize("name", sorted(_locked()))
def test_the_lock_holds_the_pins_of_the_manifest_and_only_hashed_files(name: str) -> None:
    kind, pins = _locked()[name]
    lines = (LOCKS / f"{name}.txt").read_text(encoding="utf-8").splitlines()
    body = [line for line in lines if line and not line.startswith("#")]
    if kind == "gem":
        for pin in pins:
            assert any(line.startswith(pin.replace("==", " ") + " ") for line in body), pin
        for line in body:
            assert re.fullmatch(r"[\w.-]+ [0-9][\w.]* [\w-]+ [0-9a-f]{64}", line), line
        return
    for pin in pins:
        assert any(line.startswith(pin + " ") for line in body), pin
    for index, line in enumerate(body):
        if line.startswith(" "):
            assert re.fullmatch(r"    --hash=sha256:[0-9a-f]{64}( \\)?", line), line
        else:
            assert re.match(r"[\w.-]+(\[[\w,-]+\])?==[0-9]", line), line
            assert body[index + 1].startswith("    --hash="), line


def test_the_image_and_the_locks_use_the_same_python() -> None:
    dockerfile = (ROOT / "docker" / "Dockerfile.scanners").read_text(encoding="utf-8")
    assert f"FROM python:{_script().IMAGE_PYTHON}-slim@sha256:" in dockerfile
    helper = (ROOT / "docker" / "bin" / "pip_engine").read_text(encoding="utf-8")
    assert "--require-hashes" in helper
    assert "sha256sum -c" in (ROOT / "docker" / "bin" / "gem_lock").read_text(encoding="utf-8")
