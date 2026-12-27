"""Compare every pin with its upstream, and prepare a reviewed change of one pin.

``check_updates`` answers three questions about an engine without installing anything: does
the upstream still exist, is the pinned release still published (and, for git, still at the
pinned commit), and is there a newer stable release the ``update_policy`` allows?

``plan_update`` turns ``name --to tag`` into the exact text changes of the manifest and of the
scanner image. The tag is resolved upstream first, so a git engine is always pinned by the
full commit and never by the tag alone. Nothing is written until :func:`apply_update`.

Upstream answers are untrusted text: only strict version and commit shapes are read from them.
"""

from __future__ import annotations

import difflib
import json
import os
import re
import subprocess
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Literal
from urllib.parse import quote

from pydantic import BaseModel, ConfigDict

from olympus.core.exit_codes import ExitCode
from olympus.core.fileio import atomic_write_text
from olympus.core.models import OlympusModel
from olympus.engines.loader import load_all, load_all_data, load_data_manifest, load_manifest
from olympus.engines.schema import MOBILE_REFERENCES, DataManifest, EngineManifest

#: Published releases of one source: version or tag -> commit (``None`` for registries).
Releases = Mapping[str, str | None]
Resolver = Callable[[str, str], Releases]

_TIMEOUT_SECONDS = 30
_MAX_RESPONSE_BYTES = 32 * 1024 * 1024
_STABLE = re.compile(r"^v?(\d{1,6}(?:\.\d{1,6}){1,3})$")
_TAG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,79}$")
_TAG_LINE = re.compile(r"^([0-9a-f]{40})\trefs/tags/([A-Za-z0-9][A-Za-z0-9._+-]{0,79})(\^\{\})?$")


class UpstreamError(RuntimeError):
    """The upstream did not answer, or answered something that is not a release list."""


class UpdateError(ValueError):
    """The requested change of pin is not allowed or cannot be made."""


class UpdateState(StrEnum):
    CURRENT = "current"
    UPDATE_AVAILABLE = "update-available"
    HELD_BY_POLICY = "held-by-policy"
    PIN_NOT_FOUND = "pin-not-found"
    PIN_MOVED = "pin-moved"
    UNREACHABLE = "unreachable"
    EXTERNAL_PRODUCT = "external-product"


#: States that mean the pin cannot be trusted or could not be checked.
PROBLEM_STATES = frozenset(
    {UpdateState.PIN_NOT_FOUND, UpdateState.PIN_MOVED, UpdateState.UNREACHABLE}
)


class PinStatus(BaseModel):
    """What the upstream says about one pin."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    kind: Literal["engine", "data"]
    source: str | None
    pinned: str | None
    latest: str | None
    change: Literal["patch", "minor", "major"] | None
    update_policy: str
    state: UpdateState
    detail: str


class EngineUpdatesReport(OlympusModel):
    schema_name: Literal["olympus.engine-updates"] = "olympus.engine-updates"
    schema_version: Literal["1.0.0"] = "1.0.0"
    pins: list[PinStatus]
    exit_code: int


# --- upstream access --------------------------------------------------------- #
def _fetch_json(url: str) -> object:
    request = urllib.request.Request(url, headers={"Accept": "application/json"})  # noqa: S310
    try:
        with urllib.request.urlopen(request, timeout=_TIMEOUT_SECONDS) as response:  # noqa: S310
            if not response.geturl().startswith("https://"):
                raise UpstreamError(f"{url} redirected to an insecure address")
            body = response.read(_MAX_RESPONSE_BYTES + 1)
    except OSError as exc:
        raise UpstreamError(f"{url}: {exc}") from exc
    if len(body) > _MAX_RESPONSE_BYTES:
        raise UpstreamError(f"{url}: the answer is too large")
    try:
        return json.loads(body)
    except ValueError as exc:
        raise UpstreamError(f"{url}: the answer is not JSON") from exc


def parse_git_tags(output: str) -> dict[str, str | None]:
    """Read ``git ls-remote --tags``; a peeled ``^{}`` line is the commit of an annotated tag."""
    tags: dict[str, str | None] = {}
    for line in output.splitlines():
        match = _TAG_LINE.fullmatch(line)
        if match is not None and (match[3] or match[2] not in tags):
            tags[match[2]] = match[1]
    return tags


def _git_tags(repo: str) -> dict[str, str | None]:
    try:
        completed = subprocess.run(  # noqa: S603 - fixed argv, manifest-validated https URL
            ["git", "-c", "credential.helper=", "ls-remote", "--tags", "--", repo],  # noqa: S607
            capture_output=True,
            text=True,
            timeout=_TIMEOUT_SECONDS,
            check=False,
            # A missing repository must be an error, not a prompt for a user name.
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "true"},
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise UpstreamError(f"{repo}: {type(exc).__name__}") from exc
    if completed.returncode != 0:
        reason = completed.stderr.strip().splitlines()[-1:] or ["git failed"]
        raise UpstreamError(f"{repo}: {reason[0][:200]}")
    return parse_git_tags(completed.stdout)


def parse_pypi(document: object) -> dict[str, str | None]:
    """Versions with at least one file that was not yanked."""
    releases = document.get("releases") if isinstance(document, dict) else None
    if not isinstance(releases, dict):
        raise UpstreamError("PyPI answered without a release list")
    return {
        str(version): None
        for version, files in releases.items()
        if isinstance(files, list)
        and any(isinstance(item, dict) and not item.get("yanked") for item in files)
    }


def parse_rubygems(document: object) -> dict[str, str | None]:
    if not isinstance(document, list):
        raise UpstreamError("RubyGems answered without a release list")
    return {
        str(item["number"]): None
        for item in document
        if isinstance(item, dict) and "number" in item and not item.get("prerelease")
    }


def resolve_releases(kind: str, source: str) -> Releases:
    """List the releases of one upstream: ``git``, ``pypi`` or ``rubygems``."""
    if kind == "pypi":
        return parse_pypi(_fetch_json(f"https://pypi.org/pypi/{quote(source, safe='')}/json"))
    if kind == "rubygems":
        return parse_rubygems(
            _fetch_json(f"https://rubygems.org/api/v1/versions/{quote(source, safe='')}.json")
        )
    return _git_tags(source)


# --- comparison --------------------------------------------------------------- #
def _numbers(version: str) -> tuple[int, ...] | None:
    match = _STABLE.fullmatch(version)
    return tuple(int(part) for part in match[1].split(".")) if match else None


def _padded(numbers: tuple[int, ...]) -> tuple[int, ...]:
    return numbers + (0,) * (4 - len(numbers))


def change_between(old: str, new: str) -> Literal["patch", "minor", "major"] | None:
    """Size of the jump, or ``None`` when either is not a plain numeric version."""
    before, after = _numbers(old), _numbers(new)
    if before is None or after is None:
        return None
    if before[0] != after[0]:
        return "major"
    return "minor" if _padded(before)[1] != _padded(after)[1] else "patch"


def newest(releases: Iterable[str]) -> str | None:
    """The highest stable release; pre-releases and free-form tags are ignored."""
    stable = [(_padded(numbers), item) for item in releases if (numbers := _numbers(item))]
    return max(stable)[1] if stable else None


def _allowed(change: str | None, policy: str) -> bool:
    """``manual`` never proposes a jump on its own: someone has to decide it."""
    order = {"patch": 1, "minor": 2, "major": 3}
    return change is not None and order[change] <= order.get(policy, 0)


@dataclass(frozen=True)
class _Pin:
    name: str
    kind: Literal["engine", "data"]
    registry: str
    source: str
    version: str
    commit: str | None
    policy: str


def _engine_pin(name: str, manifest: EngineManifest) -> _Pin | None:
    engine = manifest.engine
    if engine.distribution == "api" or engine.pinned_version is None:
        return None
    registry, source = {
        "pip": ("pypi", engine.source.package),
        "gem": ("rubygems", engine.source.package),
    }.get(engine.distribution, ("git", engine.source.repo or engine.upstream))
    return _Pin(
        name=name,
        kind="engine",
        registry=registry,
        source=str(source),
        version=engine.pinned_version,
        commit=engine.source.commit,
        policy=engine.update_policy,
    )


def _data_pin(name: str, manifest: DataManifest) -> _Pin:
    data = manifest.data
    return _Pin(
        name=name,
        kind="data",
        registry="git",
        source=str(data.source.repo),
        version=data.pinned_version,
        commit=data.source.commit,
        policy=data.update_policy,
    )


def _compare(pin: _Pin, resolver: Resolver) -> PinStatus:
    def status(
        state: UpdateState,
        detail: str,
        latest: str | None = None,
        change: Literal["patch", "minor", "major"] | None = None,
    ) -> PinStatus:
        return PinStatus(
            name=pin.name,
            kind=pin.kind,
            source=pin.source,
            pinned=pin.version,
            latest=latest,
            change=change,
            update_policy=pin.policy,
            state=state,
            detail=detail,
        )

    try:
        releases = resolver(pin.registry, pin.source)
    except UpstreamError as exc:
        return status(UpdateState.UNREACHABLE, str(exc))
    latest = newest(releases)
    if pin.version not in releases:
        return status(
            UpdateState.PIN_NOT_FOUND, f"{pin.version} is not published by {pin.source}", latest
        )
    if pin.commit is not None and releases[pin.version] != pin.commit:
        return status(
            UpdateState.PIN_MOVED,
            f"{pin.version} now points to {releases[pin.version]}, pinned {pin.commit}",
            latest,
        )
    current, best = _numbers(pin.version), _numbers(latest or "")
    if current is None or best is None or _padded(best) <= _padded(current):
        return status(UpdateState.CURRENT, "the pin is the newest stable release", latest)
    change = change_between(pin.version, str(latest))
    if _allowed(change, pin.policy):
        return status(UpdateState.UPDATE_AVAILABLE, f"{change} update", latest, change)
    return status(
        UpdateState.HELD_BY_POLICY,
        f"{change} update, held by policy '{pin.policy}': decide it by hand",
        latest,
        change,
    )


def check_updates(
    only: tuple[str, ...] = (), *, resolver: Resolver = resolve_releases
) -> EngineUpdatesReport:
    """Check the named pins, or all of them; one failure never hides the others."""
    manifests, data = load_all(), load_all_data()
    unknown = [name for name in only if name not in manifests and name not in data]
    if unknown:
        raise KeyError(", ".join(unknown))
    pins: list[PinStatus] = []
    for name, manifest in sorted(manifests.items()):
        if only and name not in only:
            continue
        pin = _engine_pin(name, manifest)
        if pin is None:
            pins.append(
                PinStatus(
                    name=name,
                    kind="engine",
                    source=None,
                    pinned=None,
                    latest=None,
                    change=None,
                    update_policy=manifest.engine.update_policy,
                    state=UpdateState.EXTERNAL_PRODUCT,
                    detail="an external product: Olympus installs and pins nothing",
                )
            )
        else:
            pins.append(_compare(pin, resolver))
    pins += [
        _compare(_data_pin(name, item), resolver)
        for name, item in sorted(data.items())
        if not only or name in only
    ]
    if any(pin.state in PROBLEM_STATES for pin in pins):
        code = ExitCode.FAILED
    elif any(pin.state is UpdateState.UPDATE_AVAILABLE for pin in pins):
        code = ExitCode.FINDINGS
    else:
        code = ExitCode.OK
    return EngineUpdatesReport(pins=pins, exit_code=int(code))


# --- changing one pin ---------------------------------------------------------- #
@dataclass(frozen=True)
class UpdatePlan:
    """The complete new text of every file one update changes."""

    name: str
    old: str
    new: str
    change: str | None
    files: Mapping[Path, tuple[str, str]]

    def diff(self, root: Path) -> str:
        parts: list[str] = []
        for path, (before, after) in self.files.items():
            label = path.relative_to(root).as_posix()
            parts += difflib.unified_diff(
                before.splitlines(keepends=True),
                after.splitlines(keepends=True),
                f"a/{label}",
                f"b/{label}",
            )
        return "".join(parts)


def _replace_value(text: str, key: str, old: str, new: str) -> str:
    """Replace one ``key = "old"`` assignment, refusing an ambiguous manifest."""
    pattern = re.compile(rf'^({re.escape(key)} = "){re.escape(old)}(")', re.MULTILINE)
    changed, count = pattern.subn(lambda match: f"{match[1]}{new}{match[2]}", text)
    if count != 1:
        raise UpdateError(f"the manifest holds {count} lines '{key} = \"{old}\"', expected one")
    return changed


def _image_text(text: str, pin: _Pin, manifest: EngineManifest | None, new: str, sha: str) -> str:
    """Move the pin in the scanner image; an engine it does not ship leaves it unchanged."""
    if pin.commit is not None:
        return text.replace(pin.commit, sha)
    if manifest is None:
        return text
    source = manifest.engine.source
    old_new = {
        "go": (f"{source.module}@{pin.version}", f"{source.module}@{new}"),
        "pip": (f"{source.package}=={pin.version}", f"{source.package}=={new}"),
        "gem": (f"{source.package} -v {pin.version}", f"{source.package} -v {new}"),
    }.get(manifest.engine.distribution)
    return text.replace(*old_new) if old_new else text


def plan_update(
    name: str,
    tag: str,
    *,
    root: Path,
    beyond_policy: bool = False,
    resolver: Resolver = resolve_releases,
) -> UpdatePlan:
    """Work out the change of one pin in the source checkout at ``root``."""
    if _TAG.fullmatch(tag) is None or tag.lower() in MOBILE_REFERENCES:
        raise UpdateError(f"{tag!r} is not an exact release")
    engines = root / "src" / "olympus" / "engines"
    engine_path, data_path = engines / name / "engine.toml", engines / "_data" / f"{name}.toml"
    manifest: EngineManifest | None = None
    pin: _Pin | None
    if re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", name) is None:
        raise UpdateError(f"unknown engine: {name!r}")
    if engine_path.is_file():
        path, manifest = engine_path, load_manifest(engine_path)
        pin = _engine_pin(name, manifest)
        if pin is None:
            raise UpdateError(f"{name} is an external product: there is no pin to update")
    elif data_path.is_file():
        path, pin = data_path, _data_pin(name, load_data_manifest(data_path))
    else:
        raise UpdateError(f"unknown engine {name!r}, or {root} is not an Olympus source checkout")
    if tag == pin.version:
        raise UpdateError(f"{name} is already pinned at {tag}")
    releases = resolver(pin.registry, pin.source)
    if tag not in releases:
        raise UpdateError(f"{tag} is not published by {pin.source}")
    change = change_between(pin.version, tag)
    if not _allowed(change, pin.policy) and not beyond_policy:
        raise UpdateError(
            f"{pin.version} -> {tag} is a {change or 'non-numeric'} change and the update policy "
            f"of {name} is '{pin.policy}'; read the release notes, then repeat with --beyond-policy"
        )
    before = path.read_text(encoding="utf-8")
    after = _replace_value(before, "pinned_version", pin.version, tag)
    commit = releases[tag]
    if pin.commit is not None:
        if commit is None:
            raise UpdateError(f"{pin.source} did not give the commit of {tag}")
        after = _replace_value(after, "commit", pin.commit, commit)
    files = {path: (before, after)}
    image = root / "docker" / "Dockerfile.scanners"
    if image.is_file():
        text = image.read_text(encoding="utf-8")
        moved = _image_text(text, pin, manifest, tag, commit or "")
        if moved != text:
            files[image] = (text, moved)
    return UpdatePlan(name=name, old=pin.version, new=tag, change=change, files=files)


def apply_update(plan: UpdatePlan) -> None:
    """Write the planned files, putting all of them back if the new manifest is not valid."""
    try:
        for path, (_, after) in plan.files.items():
            atomic_write_text(path, after)
        manifest = next(iter(plan.files))
        (load_data_manifest if manifest.parent.name == "_data" else load_manifest)(manifest)
    except BaseException:
        for path, (before, _) in plan.files.items():
            atomic_write_text(path, before)
        raise
