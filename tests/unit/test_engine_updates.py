"""Checking pins upstream and changing one of them, with the upstream replaced by a table."""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from olympus.cli import app
from olympus.core.exit_codes import ExitCode
from olympus.engines import updates
from olympus.engines.loader import ENGINES_ROOT, load_all, load_manifest
from olympus.engines.schema import MOBILE_REFERENCES
from olympus.engines.updates import (
    Releases,
    UpdateError,
    UpdateState,
    UpstreamError,
    apply_update,
    change_between,
    check_updates,
    newest,
    parse_git_tags,
    parse_pypi,
    parse_rubygems,
    plan_update,
)

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[2]
NEW_COMMIT = "a" * 40


def _pins(name: str) -> tuple[str, str | None]:
    engine = load_all()[name].engine
    return str(engine.pinned_version), engine.source.commit


def _table(name: str, extra: dict[str, str | None] | None = None):  # type: ignore[no-untyped-def]
    version, commit = _pins(name)
    return lambda kind, source: {version: commit, **(extra or {})}


@pytest.fixture
def checkout(tmp_path: Path) -> Path:
    """The files an update may change, copied out of the repository."""
    shutil.copytree(
        ENGINES_ROOT,
        tmp_path / "src/olympus/engines",
        ignore=shutil.ignore_patterns("__pycache__", "*.py"),
    )
    (tmp_path / "docker").mkdir()
    shutil.copy(ROOT / "docker/Dockerfile.scanners", tmp_path / "docker")
    return tmp_path


# --- reading an upstream ----------------------------------------------------- #
def test_an_annotated_tag_resolves_to_its_commit() -> None:
    tag, commit = "1" * 40, "2" * 40
    output = f"{tag}\trefs/tags/v1.0\n{commit}\trefs/tags/v1.0^{{}}\n{tag}\trefs/tags/v2.0\n"
    assert parse_git_tags(output) == {"v1.0": commit, "v2.0": tag}
    assert parse_git_tags("<html>not git</html>\nzz\trefs/tags/x\n") == {}


def test_registry_answers_skip_withdrawn_and_prerelease_files() -> None:
    document = {"releases": {"1.0": [{"yanked": False}], "1.1": [{"yanked": True}], "1.2": []}}
    assert parse_pypi(document) == {"1.0": None}
    gems = [{"number": "1.0"}, {"number": "2.0.rc1", "prerelease": True}]
    assert parse_rubygems(gems) == {"1.0": None}
    for wrong in ({}, [], "x"):
        with pytest.raises(UpstreamError):
            parse_pypi(wrong)
    with pytest.raises(UpstreamError):
        parse_rubygems({"error": "x"})


def test_versions_are_compared_as_numbers_and_only_when_stable() -> None:
    assert newest(["v1.9.0", "v1.10.0", "v2.0.0-rc1", "nightly"]) == "v1.10.0"
    assert newest(["nightly"]) is None
    assert change_between("v1.2.3", "v1.2.4") == "patch"
    assert change_between("1.2", "1.3.1") == "minor"
    assert change_between("7.9", "8.0") == "major"
    assert change_between("2024-spring", "1.0") is None


# --- check-updates ------------------------------------------------------------ #
def _state(name: str, releases: Releases) -> UpdateState:
    (pin,) = check_updates((name,), resolver=lambda kind, source: releases).pins
    return pin.state


def test_each_answer_of_the_upstream_has_its_own_state() -> None:
    version, _ = _pins("httpx")  # policy: minor
    assert _state("httpx", {version: None}) is UpdateState.CURRENT
    assert _state("httpx", {version: None, "v1.99.0": None}) is UpdateState.UPDATE_AVAILABLE
    assert _state("httpx", {version: None, "v9.0.0": None}) is UpdateState.HELD_BY_POLICY
    assert _state("httpx", {"v0.1.0": None}) is UpdateState.PIN_NOT_FOUND
    tag, _ = _pins("testssl")  # git: the tag must still be the pinned commit
    assert _state("testssl", {tag: NEW_COMMIT}) is UpdateState.PIN_MOVED


def test_a_wrong_address_is_an_explicit_failure_and_hides_nothing() -> None:
    def resolver(kind: str, source: str) -> Releases:
        if "nmap" in source:
            raise UpstreamError(f"{source}: repository not found")
        return {str(e.pinned_version): e.source.commit for e in engines if source in _sources(e)}

    engines = [m.engine for m in load_all().values()]

    def _sources(engine) -> tuple[object, ...]:  # type: ignore[no-untyped-def]
        return engine.source.package, engine.source.repo, engine.upstream

    report = check_updates(tuple(m.name for m in engines), resolver=resolver)
    states = {pin.name: pin.state for pin in report.pins}
    assert states["nmap"] is UpdateState.UNREACHABLE
    assert states["zap"] is UpdateState.EXTERNAL_PRODUCT
    assert set(states.values()) == {
        UpdateState.UNREACHABLE,
        UpdateState.EXTERNAL_PRODUCT,
        UpdateState.CURRENT,
    }
    assert report.exit_code == ExitCode.FAILED


def test_the_command_prints_a_versioned_report(monkeypatch: pytest.MonkeyPatch) -> None:
    runner = CliRunner()
    checked = check_updates
    resolver = _table("httpx", {"v1.99.0": None})
    monkeypatch.setattr(updates, "check_updates", lambda only: checked(only, resolver=resolver))
    command = ["engines", "check-updates", "--engine", "httpx"]
    result = runner.invoke(app, [*command, "--format", "json"])
    assert result.exit_code == ExitCode.FINDINGS
    document = json.loads(result.stdout)
    assert document["schema_name"] == "olympus.engine-updates"
    assert document["pins"][0]["latest"] == "v1.99.0"
    assert "update-available" in runner.invoke(app, command).output
    unknown = runner.invoke(app, ["engines", "check-updates", "--engine", "nope"])
    assert unknown.exit_code == ExitCode.USAGE


# --- update ------------------------------------------------------------------- #
def _content(root: Path) -> dict[str, str]:
    return {
        str(path.relative_to(root)): path.read_text(encoding="utf-8")
        for path in root.rglob("*")
        if path.is_file()
    }


def test_an_update_moves_the_manifest_and_the_image_and_can_be_undone(checkout: Path) -> None:
    before = _content(checkout)
    version, commit = _pins("testssl")
    resolver = _table("testssl", {"v3.99.0": NEW_COMMIT})
    first = plan_update("testssl", "v3.99.0", root=checkout, beyond_policy=True, resolver=resolver)
    again = plan_update("testssl", "v3.99.0", root=checkout, beyond_policy=True, resolver=resolver)
    assert first.diff(checkout) == again.diff(checkout)  # reproducible
    assert _content(checkout) == before  # planning writes nothing

    apply_update(first)
    changed = _content(checkout)
    assert {name for name in before if before[name] != changed[name]} == {
        "src/olympus/engines/testssl/engine.toml",
        "docker/Dockerfile.scanners",
    }
    manifest = load_manifest(checkout / "src/olympus/engines/testssl/engine.toml")
    assert manifest.engine.pinned_version == "v3.99.0"
    assert manifest.engine.source.commit == NEW_COMMIT
    assert commit not in changed["docker/Dockerfile.scanners"]

    back = plan_update("testssl", version, root=checkout, beyond_policy=True, resolver=resolver)
    apply_update(back)
    assert _content(checkout) == before


@pytest.mark.parametrize(
    ("name", "old", "new", "fragment"),
    [
        ("httpx", "v", "v1.99.0", "cmd/httpx@v1.99.0"),
        ("sqlmap", "", "1.99", "sqlmap==1.99"),
    ],
)
def test_registry_engines_move_in_the_image_too(
    checkout: Path, name: str, old: str, new: str, fragment: str
) -> None:
    apply_update(plan_update(name, new, root=checkout, resolver=_table(name, {new: None})))
    assert fragment in (checkout / "docker/Dockerfile.scanners").read_text(encoding="utf-8")


def test_a_data_dependency_can_be_updated(checkout: Path) -> None:
    resolver = _table("nmap", {"v99.0.0": NEW_COMMIT})
    plan = plan_update(
        "nuclei-templates", "v99.0.0", root=checkout, beyond_policy=True, resolver=resolver
    )
    apply_update(plan)
    text = (checkout / "src/olympus/engines/_data/nuclei-templates.toml").read_text("utf-8")
    assert NEW_COMMIT in text and "v99.0.0" in text


def test_refused_updates_say_why(checkout: Path) -> None:
    before = _content(checkout)
    resolver = _table("httpx", {"v9.0.0": None})
    cases = {
        ("httpx", "v9.0.0"): "major change",
        ("httpx", "v1.98.0"): "not published",
        ("httpx", _pins("httpx")[0]): "already pinned",
        ("httpx", "latest"): "not an exact release",
        ("httpx", "v1;rm"): "not an exact release",
        ("zap", "1.0"): "external product",
        ("nope", "1.0"): "unknown engine",
        ("../httpx", "1.0"): "unknown engine",
    }
    for (name, tag), reason in cases.items():
        with pytest.raises(UpdateError, match=re.escape(reason)):
            plan_update(name, tag, root=checkout, resolver=resolver)
    assert _content(checkout) == before


def test_a_change_that_breaks_the_manifest_is_put_back(
    checkout: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = _content(checkout)
    plan = plan_update(
        "httpx", "v1.99.0", root=checkout, resolver=_table("httpx", {"v1.99.0": None})
    )

    def refuse(path: Path) -> None:
        raise ValueError("invalid")

    monkeypatch.setattr(updates, "load_manifest", refuse)
    with pytest.raises(ValueError, match="invalid"):
        apply_update(plan)
    assert _content(checkout) == before


def test_the_update_command_previews_by_default(
    checkout: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    planned = plan_update
    resolver = _table("httpx", {"v1.99.0": None, "v9.0.0": None})
    monkeypatch.setattr(
        updates, "plan_update", lambda *args, **kw: planned(*args, **kw, resolver=resolver)
    )
    runner = CliRunner()
    before = _content(checkout)
    command = ["engines", "update", "httpx", "--repository", str(checkout), "--to"]
    preview = runner.invoke(app, [*command, "v1.99.0"])
    assert preview.exit_code == 0 and '+pinned_version = "v1.99.0"' in preview.output
    assert _content(checkout) == before
    assert runner.invoke(app, [*command, "v9.0.0"]).exit_code == ExitCode.USAGE
    assert runner.invoke(app, [*command, "v1.99.0", "--apply"]).exit_code == 0
    assert _content(checkout) != before


# --- no moving reference anywhere --------------------------------------------- #
def test_no_manifest_image_or_adapter_follows_a_moving_reference() -> None:
    moving = "|".join(sorted(MOBILE_REFERENCES))
    install = re.compile(
        rf"@({moving})\b|--branch\b|/archive/refs/heads/|:(latest|edge|nightly)\b", re.IGNORECASE
    )
    files = [
        ROOT / "docker" / "Dockerfile.scanners",
        *(ROOT / "docker" / "bin").iterdir(),
        *ENGINES_ROOT.rglob("*.toml"),
        *(ROOT / "src/olympus/themis/adapters").glob("*.py"),
    ]
    assert len(files) > 40
    for path in files:
        code = "\n".join(
            line
            for line in path.read_text(encoding="utf-8").splitlines()
            if not line.lstrip().startswith("#")
        )
        assert install.search(code) is None, path
