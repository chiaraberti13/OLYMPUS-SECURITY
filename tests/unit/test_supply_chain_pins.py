"""Third-party actions, audited extras and update automation (SEC-8)."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import pytest
import yaml

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))

_USES = re.compile(r"^\s*(?:-\s*)?uses:\s*(\S+)(.*)$", re.MULTILINE)
_PINNED = re.compile(r"[\w./-]+@[0-9a-f]{40}")
_VERSION_COMMENT = re.compile(r"\s+# v\d+\.\d+\.\d+\s*")

#: The SLSA generator verifies its own tag and cannot run from a commit SHA:
#: https://github.com/slsa-framework/slsa-github-generator#referencing-slsa-builders-and-generators
_TAG_ONLY = "slsa-framework/slsa-github-generator/"
#: Extras for contributors; users of the product never install them.
_DEVELOPMENT_EXTRAS = {"browser-test", "dev"}


def _unpinned(text: str) -> list[str]:
    problems = []
    for reference, trailer in _USES.findall(text):
        if reference.startswith("./"):
            continue
        if reference.startswith(_TAG_ONLY):
            if not re.search(r"@v\d+\.\d+\.\d+$", reference):
                problems.append(reference)
        elif not _PINNED.fullmatch(reference) or not _VERSION_COMMENT.fullmatch(trailer):
            problems.append(reference)
    return problems


@pytest.mark.parametrize("workflow", WORKFLOWS, ids=lambda path: path.name)
def test_every_action_is_pinned_to_a_commit_with_its_version(workflow: Path) -> None:
    assert _unpinned(workflow.read_text(encoding="utf-8")) == []


@pytest.mark.parametrize(
    "line",
    [
        "- uses: actions/checkout@v7",
        "- uses: pypa/gh-action-pypi-publish@release/v1",
        "- uses: actions/checkout@3d3c42e",
        "- uses: actions/checkout@" + "a" * 40,
        "  uses: slsa-framework/slsa-github-generator/.github/workflows/x.yml@main",
    ],
)
def test_the_pin_check_rejects_movable_references(line: str) -> None:
    assert _unpinned(line)


def test_ci_audits_every_extra_a_user_can_install() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    # ``vap`` only forwards to ``themis``.
    shipped = set(project["optional-dependencies"]) - _DEVELOPMENT_EXTRAS - {"vap"}
    ci = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    job = ci["jobs"]["dependency-audit"]
    assert set(job["env"]["AUDITED_EXTRAS"].split(",")) == shipped
    commands = " ".join(step.get("run", "") for step in job["steps"])
    assert '".[$AUDITED_EXTRAS]"' in commands
    assert "extras=frozenset(os.environ['AUDITED_EXTRAS']" in commands


def test_update_proposals_cover_every_ecosystem() -> None:
    config = yaml.safe_load((ROOT / ".github/dependabot.yml").read_text(encoding="utf-8"))
    ecosystems = {entry["package-ecosystem"] for entry in config["updates"]}
    assert ecosystems == {"github-actions", "pip", "docker", "npm"}
    for entry in config["updates"]:
        assert (ROOT / entry["directory"].lstrip("/")).is_dir()


def test_waived_pillow_advisory_stays_unreachable() -> None:
    # The waiver of CVE-2026-137940 holds only while no first-party code uses Pillow.
    for source in (ROOT / "src").rglob("*.py"):
        text = source.read_text(encoding="utf-8")
        assert not re.search(r"^\s*(from|import) PIL\b", text, re.MULTILINE), source
        assert "drawImage" not in text and "drawInlineImage" not in text, source
