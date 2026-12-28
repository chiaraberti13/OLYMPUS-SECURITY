"""The audit of the Ruby and Go engines reads its tools correctly and never fails open."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[2]


def _script():  # type: ignore[no-untyped-def]
    path = ROOT / "scripts" / "audit_scanner_engines.py"
    spec = importlib.util.spec_from_file_location("audit_scanner_engines", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _go(*findings: dict[str, object]) -> str:
    messages = [{"config": {}}, {"SBOM": {"modules": []}}, *({"finding": f} for f in findings)]
    return "\n".join(json.dumps(message, indent=2) for message in messages) + "\n"


def test_a_gem_lock_becomes_a_bundler_lock_with_one_line_per_gem() -> None:
    lock = "# gem environment\nffi 1.17.0 x86_64-linux-gnu aa\nffi 1.17.0 aarch64-linux-gnu bb\n"
    written = _script().gemfile_lock(lock)
    assert written.count("    ffi (1.17.0)\n") == 1
    assert "DEPENDENCIES\n  ffi\n" in written


def test_ruby_advisories_name_the_gem_and_the_fix() -> None:
    advisory = {"id": "CVE-2026-1", "title": "Bad", "patched_versions": [">= 2.0"]}
    report = {"results": [{"gem": {"name": "uri", "version": "1.0"}, "advisory": advisory}]}
    assert _script().ruby_findings(json.dumps(report)) == {"CVE-2026-1": "uri 1.0: Bad (>= 2.0)"}


def test_only_vulnerable_go_code_that_is_in_the_program_counts() -> None:
    module = {"module": "example.test/m", "version": "v1.0.0"}
    present = {"osv": "GO-1", "fixed_version": "v1.0.1", "trace": [{**module, "function": "F"}]}
    dependency = {"osv": "GO-2", "trace": [module]}
    assert _script().go_findings(_go(present, dependency)) == {
        "GO-1": "example.test/m v1.0.0 (fixed: v1.0.1)"
    }


def test_a_report_about_nothing_is_an_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    script = _script()
    with pytest.raises(script.AuditError):
        script.go_findings('{"config": {}}')
    assert script.main(["go", str(tmp_path)]) == 1
    assert "incomplete" in capsys.readouterr().err


def test_only_a_registered_waiver_lets_a_vulnerability_through(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    script = _script()
    monkeypatch.setattr(script, "audit_ruby", lambda: {"wpscan": {"CVE-2026-1": "uri"}})
    monkeypatch.setattr(script, "active_ignores", lambda path: [])
    assert script.main(["ruby"]) == 1
    monkeypatch.setattr(script, "active_ignores", lambda path: ["CVE-2026-1"])
    assert script.main(["ruby"]) == 0
