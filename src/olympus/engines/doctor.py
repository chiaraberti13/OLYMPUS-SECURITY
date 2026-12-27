"""Is each engine really here, the right one, at the pinned version? (no network, no target)

``check_all`` inspects the host against the manifests: the executable must be on ``PATH``,
answer its ``presence_probe``, be the engine the adapter expects (``httpx`` is also the
name of an unrelated Python HTTP client), match the pin (the commit for git engines, the
version for the rest) and have its pinned data dependencies in place. Anything that is not
fine comes with the exact install command derived from the manifest.

Three levels are reported apart, and none is ever worked out from another:

1. **presence**: the right engine, at the pinned version or commit, with its data;
2. **startup**: it answered its probe with this user, in this environment;
3. **authorized scan**: the repository holds signed evidence of a real scan by this version.

All I/O is injected (:class:`Environment`) so the checks are deterministic offline and the
probe can run through the same sandboxed runner scanners use.
"""

from __future__ import annotations

import importlib
import os
import platform
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from enum import StrEnum
from importlib import metadata
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict

from olympus.core.exit_codes import ExitCode
from olympus.core.i18n import msg
from olympus.core.models import OlympusModel
from olympus.engines.loader import load_all, load_all_data
from olympus.engines.schema import EngineManifest
from olympus.integrations.scanners import by_name
from olympus.themis.base import VERSION_TOKEN, ScannerAdapter, version_line

Which = Callable[[str], str | None]
#: Runs a fixed argv, returns ``(exit_code, combined_output)``; never raises.
Probe = Callable[[list[str]], tuple[int, str]]
#: ``git rev-parse HEAD`` of a checkout directory, or ``None`` when it is not one.
GitHead = Callable[[str], str | None]

_ENTRYPOINT_PREFIX = "olympus."


class Level(StrEnum):
    PASSED = "passed"
    FAILED = "failed"
    #: Not checked here: an external product, or an engine that never got that far.
    NOT_CHECKED = "not-checked"
    #: Level 3 only: proven, but with another version than the pinned one.
    OUTDATED = "outdated"
    #: Level 3 only: the repository holds no evidence.
    NOT_PROVEN = "not-proven"


class EngineState(StrEnum):
    PRESENT = "present"
    MISSING = "missing"
    UNUSABLE = "unusable"
    WRONG_TOOL = "wrong-tool"
    VERSION_MISMATCH = "version-mismatch"
    COMMIT_MISMATCH = "commit-mismatch"
    DATA_PROBLEM = "data-problem"
    PREREQUISITE_MISSING = "prerequisite-missing"
    REQUIRES_PRODUCT = "requires-product"


def _installed_cli_version(package: str, executable: str) -> str | None:
    """Read the distribution version only when its install record owns the CLI."""
    try:
        binary = Path(executable).resolve(strict=True)
        prefix = binary.parent.parent
        if binary.parent.name == "bin" and (prefix / "pyvenv.cfg").is_file():
            # Each pip engine in the scanner image lives in its own POSIX venv.
            # Read its install records without running the engine's interpreter.
            sites = [str(site) for site in (prefix / "lib").glob("python*/site-packages")]
            distributions = list(metadata.Distribution.discover(name=package, path=sites))
            if len(distributions) != 1:
                return None
            dist = distributions[0]
        else:
            dist = metadata.distribution(package)
        for item in dist.files or ():
            if item.name != binary.name:
                continue
            location = dist.locate_file(item)
            if isinstance(location, Path) and location.resolve() == binary:
                return dist.version
    except (metadata.PackageNotFoundError, OSError, RuntimeError, ValueError):
        return None
    return None


@dataclass(frozen=True)
class HostFacts:
    """What this host or container offers to every engine."""

    system: str = "Linux"
    machine: str = "x86_64"
    scratch_dir: str = "/tmp"  # noqa: S108 - only reported; the real one is read by from_system
    scratch_free_bytes: int | None = None
    scratch_writable: bool = True

    @classmethod
    def from_system(cls) -> HostFacts:
        from olympus.themis.resources import host_capacity

        try:
            scratch = tempfile.gettempdir()
            with tempfile.TemporaryDirectory():
                writable = True
        except OSError:
            scratch, writable = os.environ.get("TMPDIR", "(none)"), False
        return cls(
            system=platform.system(),
            machine=platform.machine(),
            scratch_dir=scratch,
            scratch_free_bytes=host_capacity().scratch_bytes if writable else None,
            scratch_writable=writable,
        )

    def problems(self) -> tuple[str, ...]:
        """Reasons no engine at all can run here."""
        from olympus.themis.resources import MIN_SCRATCH_BYTES

        found: list[str] = []
        if self.system not in ("Linux", "Darwin"):
            found.append(
                msg(
                    "%(system)s has no process sandbox: use Linux, WSL2 or the image",
                    system=self.system,
                )
            )
        if not self.scratch_writable:
            found.append(
                msg(
                    "the temporary directory %(scratch_dir)s is not writable by this user; "
                    "point TMPDIR to one that is",
                    scratch_dir=self.scratch_dir,
                )
            )
        elif self.scratch_free_bytes is not None and self.scratch_free_bytes < MIN_SCRATCH_BYTES:
            found.append(
                msg("the temporary directory %(scratch_dir)s is full", scratch_dir=self.scratch_dir)
            )
        return tuple(found)


@dataclass(frozen=True)
class Environment:
    """Everything the checks need from the host, injectable for tests."""

    which: Which
    probe: Probe
    git_head: GitHead
    environ: Mapping[str, str] = field(default_factory=lambda: dict(os.environ))
    #: Address-space limit the Themis sandbox would apply to a scanner on this host.
    sandbox_memory_bytes: int = 2 * 1024**3
    installed_cli_version: Callable[[str, str], str | None] = _installed_cli_version
    host: HostFacts = field(default_factory=HostFacts)


@dataclass(frozen=True)
class DataStatus:
    name: str
    ok: bool
    expected_commit: str
    found_commit: str | None
    install_command: str


@dataclass(frozen=True)
class EngineStatus:
    name: str
    state: EngineState
    mandatory: bool
    pinned_version: str | None = None
    detected_version: str | None = None
    #: ``match`` / ``reported`` / ``mismatch`` / ``unknown`` / ``None`` (not checked).
    version_check: str | None = None
    path: str | None = None
    detail: str = ""
    install_command: str | None = None
    configured: bool | None = None
    data: tuple[DataStatus, ...] = ()
    in_scanner_image: bool = False
    #: Non-blocking observations (e.g. the sandbox memory limit is below what the engine needs).
    notes: tuple[str, ...] = ()
    authorized_scan: Level = Level.NOT_PROVEN
    scan_version: str | None = None
    scan_document: str | None = None

    @property
    def presence(self) -> Level:
        if self.state is EngineState.REQUIRES_PRODUCT:
            return Level.NOT_CHECKED
        if self.state is EngineState.UNUSABLE:
            return Level.NOT_CHECKED  # it never said which version it is
        proven = (EngineState.PRESENT, EngineState.PREREQUISITE_MISSING)
        return Level.PASSED if self.state in proven else Level.FAILED

    @property
    def startup(self) -> Level:
        if self.state in (EngineState.REQUIRES_PRODUCT, EngineState.MISSING):
            return Level.NOT_CHECKED
        broken = (EngineState.UNUSABLE, EngineState.PREREQUISITE_MISSING, EngineState.WRONG_TOOL)
        return Level.FAILED if self.state in broken else Level.PASSED

    @property
    def levels(self) -> str:
        """The levels that hold, for people: ``L1 L2``, or ``-``."""
        results = (self.presence, self.startup, self.authorized_scan)
        held = [f"L{number}" for number, level in enumerate(results, 1) if level is Level.PASSED]
        return " ".join(held) or "-"

    @property
    def ok(self) -> bool:
        return self.state is EngineState.PRESENT

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "state": self.state.value,
            "ok": self.ok,
            "mandatory": self.mandatory,
            "pinned_version": self.pinned_version,
            "detected_version": self.detected_version,
            "version_check": self.version_check,
            "path": self.path,
            "detail": self.detail,
            "install_command": self.install_command,
            "configured": self.configured,
            "in_scanner_image": self.in_scanner_image,
            "notes": list(self.notes),
            "presence": self.presence.value,
            "startup": self.startup.value,
            "authorized_scan": self.authorized_scan.value,
            "scan_version": self.scan_version,
            "scan_document": self.scan_document,
            "data": [
                {
                    "name": item.name,
                    "ok": item.ok,
                    "expected_commit": item.expected_commit,
                    "found_commit": item.found_commit,
                    "install_command": item.install_command,
                }
                for item in self.data
            ],
        }


@dataclass(frozen=True)
class Verdict:
    exit_code: ExitCode
    blocking: tuple[str, ...]
    optional_missing: tuple[str, ...]
    #: Reasons no engine can run on this host; any of them blocks.
    host_problems: tuple[str, ...] = ()


# --- versioned machine-readable report (TOOLS-4.2) -------------------------- #
# The JSON `engines doctor --format json` prints is a public, CI/CD-consumable
# contract, so it is a versioned Olympus schema (olympus.engine-doctor) rather
# than an ad-hoc dict: a consumer can pin schema_name/schema_version and reject an
# incompatible report instead of guessing.


class _ReportPart(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class DoctorDataStatus(_ReportPart):
    name: str
    ok: bool
    expected_commit: str
    found_commit: str | None
    install_command: str


class DoctorEngineStatus(_ReportPart):
    name: str
    state: str
    ok: bool
    mandatory: bool
    pinned_version: str | None
    detected_version: str | None
    version_check: str | None
    path: str | None
    detail: str
    install_command: str | None
    configured: bool | None
    in_scanner_image: bool
    notes: list[str]
    presence: Level
    startup: Level
    authorized_scan: Level
    scan_version: str | None
    scan_document: str | None
    data: list[DoctorDataStatus]


class DoctorHostStatus(_ReportPart):
    system: str
    machine: str
    scratch_dir: str
    scratch_free_bytes: int | None
    sandbox_memory_bytes: int
    problems: list[str]


class EngineDoctorReport(OlympusModel):
    schema_name: Literal["olympus.engine-doctor"] = "olympus.engine-doctor"
    schema_version: Literal["2.0.0"] = "2.0.0"  # type: ignore[assignment]
    host: DoctorHostStatus
    engines: list[DoctorEngineStatus]
    blocking: list[str]
    optional_missing: list[str]
    exit_code: int


def build_report(
    statuses: list[EngineStatus], result: Verdict, env: Environment
) -> EngineDoctorReport:
    """Assemble the versioned, machine-readable doctor report from the raw statuses."""
    return EngineDoctorReport(
        host=DoctorHostStatus(
            system=env.host.system,
            machine=env.host.machine,
            scratch_dir=env.host.scratch_dir,
            scratch_free_bytes=env.host.scratch_free_bytes,
            sandbox_memory_bytes=env.sandbox_memory_bytes,
            problems=list(result.host_problems),
        ),
        engines=[
            DoctorEngineStatus(
                name=status.name,
                state=status.state.value,
                ok=status.ok,
                mandatory=status.mandatory,
                pinned_version=status.pinned_version,
                detected_version=status.detected_version,
                version_check=status.version_check,
                path=status.path,
                detail=status.detail,
                install_command=status.install_command,
                configured=status.configured,
                in_scanner_image=status.in_scanner_image,
                notes=list(status.notes),
                presence=status.presence,
                startup=status.startup,
                authorized_scan=status.authorized_scan,
                scan_version=status.scan_version,
                scan_document=status.scan_document,
                data=[
                    DoctorDataStatus(
                        name=item.name,
                        ok=item.ok,
                        expected_commit=item.expected_commit,
                        found_commit=item.found_commit,
                        install_command=item.install_command,
                    )
                    for item in status.data
                ],
            )
            for status in statuses
        ],
        blocking=list(result.blocking),
        optional_missing=list(result.optional_missing),
        exit_code=int(result.exit_code),
    )


def adapter_for(manifest: EngineManifest) -> ScannerAdapter | None:
    """Instantiate the manifest's adapter, refusing entrypoints outside ``olympus.``."""
    if manifest.adapter is None:
        return None
    module_name, _, class_name = manifest.adapter.entrypoint.partition(":")
    if not module_name.startswith(_ENTRYPOINT_PREFIX):
        raise ValueError(f"adapter entrypoint {manifest.adapter.entrypoint!r} is outside olympus.*")
    adapter_class = getattr(importlib.import_module(module_name), class_name)
    if not (isinstance(adapter_class, type) and issubclass(adapter_class, ScannerAdapter)):
        raise ValueError(f"{manifest.adapter.entrypoint} is not a ScannerAdapter")
    instance: ScannerAdapter = adapter_class()
    return instance


def _version_check(manifest: EngineManifest, text: str) -> str:
    tokens = [match.group(1).lower() for match in VERSION_TOKEN.finditer(text)]
    if not tokens:
        return "unknown"
    engine = manifest.engine
    pinned = (engine.pinned_version or "").lower().removeprefix("v")
    if pinned and any(token == pinned or token.startswith(pinned + "-") for token in tokens):
        return "match"
    reported = (engine.reported_version or "").lower().removeprefix("v")
    if reported and reported in tokens:
        return "reported"
    return "mismatch"


def _inspect_data(manifest: EngineManifest, env: Environment) -> tuple[DataStatus, ...]:
    available = load_all_data()
    statuses: list[DataStatus] = []
    for name in manifest.engine.requires_data:
        dependency = available[name]
        source = dependency.data.source
        found = env.git_head(str(source.checkout_path))
        statuses.append(
            DataStatus(
                name=name,
                ok=found == source.commit,
                expected_commit=str(source.commit),
                found_commit=found,
                install_command=dependency.install_command(),
            )
        )
    return tuple(statuses)


def _memory_notes(name: str, manifest: EngineManifest, env: Environment) -> tuple[str, ...]:
    adapter = manifest.adapter
    if adapter is None or adapter.min_memory_bytes is None:
        return ()
    if env.sandbox_memory_bytes >= adapter.min_memory_bytes:
        return ()
    return (
        f"the sandbox allows {env.sandbox_memory_bytes / 1024**3:.0f} GiB of address space but "
        f"{name} needs {adapter.min_memory_bytes / 1024**3:.0f} GiB with its full data set; "
        "raise THEMIS_SANDBOX_MEMORY_BYTES (the sandbox limit is never raised automatically)",
    )


def _missing_prerequisites(manifest: EngineManifest, env: Environment) -> list[str]:
    """Commands, interpreter and Perl modules the engine needs beside its own executable."""
    engine = manifest.engine
    runtime = engine.source.runtime
    commands = [*([runtime] if runtime else []), *engine.requires_commands]
    if runtime == "python":
        commands = commands[1:]  # its virtualenv has its own interpreter; the probe covers it
    missing = [command for command in commands if env.which(command) is None]
    if "perl" in commands and "perl" not in missing:
        for module in engine.requires_perl_modules:
            code, _ = env.probe(["perl", f"-M{module}", "-e", "1"])
            if code != 0:
                missing.append(f"Perl module {module}")
    return missing


def inspect_engine(
    name: str, manifest: EngineManifest, env: Environment, *, strict: bool = False
) -> EngineStatus:
    """Check one engine against its manifest; never touches a target or the network."""
    status = _inspect(name, manifest, env, strict=strict)
    proof = manifest.engine.authorized_scan
    if proof is None:
        return status
    current = proof.version == manifest.engine.pinned_version
    return replace(
        status,
        authorized_scan=Level.PASSED if current else Level.OUTDATED,
        scan_version=proof.version,
        scan_document=proof.document,
    )


def _inspect(
    name: str, manifest: EngineManifest, env: Environment, *, strict: bool
) -> EngineStatus:
    engine, source = manifest.engine, manifest.engine.source
    spec = by_name(name)
    shipped = bool(spec and spec.in_scanner_image)
    install = manifest.install_command()
    base = {
        "name": name,
        "mandatory": engine.mandatory,
        "pinned_version": engine.pinned_version,
        "in_scanner_image": shipped,
    }
    if engine.distribution == "api":
        missing = [var for var in source.env_vars if not env.environ.get(var, "").strip()]
        return EngineStatus(
            **base,  # type: ignore[arg-type]
            state=EngineState.REQUIRES_PRODUCT,
            configured=not missing,
            detail=f"external product: {source.requires_product}"
            + (f"; unset: {', '.join(missing)}" if missing else ""),
        )

    binary = engine.presence_probe[0]
    path = env.which(binary)
    if path is None:
        return EngineStatus(
            **base,  # type: ignore[arg-type]
            state=EngineState.MISSING,
            detail=msg("'%(binary)s' is not on PATH", binary=binary),
            install_command=install,
        )
    code, output = env.probe(list(engine.presence_probe))
    text = version_line(output)
    missing = _missing_prerequisites(manifest, env)
    if code != 0 and missing:
        return EngineStatus(
            **base,  # type: ignore[arg-type]
            state=EngineState.UNUSABLE,
            path=path,
            detail=msg(
                "it cannot start because these prerequisites are missing: %(missing)s",
                missing=", ".join(missing),
            ),
        )
    if code != 0:
        return EngineStatus(
            **base,  # type: ignore[arg-type]
            state=EngineState.UNUSABLE,
            path=path,
            detail=msg(
                "probe %(presence_probe)s exited %(code)s: %(text)s",
                presence_probe=engine.presence_probe,
                code=code,
                text=text[:200],
            ),
            install_command=install,
        )
    adapter = adapter_for(manifest)
    if adapter is not None and text and not adapter.recognises(text):
        return EngineStatus(
            **base,  # type: ignore[arg-type]
            state=EngineState.WRONG_TOOL,
            path=path,
            detected_version=text,
            detail=msg("'%(binary)s' on PATH is not the %(name)s engine", binary=binary, name=name),
            install_command=install,
        )
    if engine.distribution == "pip" and "--help" in engine.presence_probe:
        # Help can include IP addresses and examples that look like version numbers.
        installed = env.installed_cli_version(str(source.package), path)
        if installed != engine.pinned_version or not installed:
            return EngineStatus(
                **base,  # type: ignore[arg-type]
                state=EngineState.VERSION_MISMATCH,
                path=path,
                detected_version=installed,
                version_check="mismatch" if installed else "unknown",
                detail=msg(
                    "installed package version %(installed)s, pinned %(pinned_version)s",
                    installed=repr(installed),
                    pinned_version=engine.pinned_version,
                ),
                install_command=install,
            )
        text, check = installed, "match"
    else:
        check = _version_check(manifest, output)
    data = _inspect_data(manifest, env)
    common = {**base, "path": path, "detected_version": text or None, "data": data}
    if engine.distribution == "git":
        head = env.git_head(str(source.checkout_path))
        if head != source.commit:
            return EngineStatus(
                **common,  # type: ignore[arg-type]
                state=EngineState.COMMIT_MISMATCH,
                version_check=check,
                detail=msg(
                    "checkout %(checkout_path)s is at %(head)s, pinned %(commit)s",
                    checkout_path=source.checkout_path,
                    head=head,
                    commit=source.commit,
                ),
                install_command=install,
            )
    elif check == "mismatch":
        return EngineStatus(
            **common,  # type: ignore[arg-type]
            state=EngineState.VERSION_MISMATCH,
            version_check=check,
            detail=msg(
                "detected %(text)s, pinned %(pinned_version)s",
                text=repr(text),
                pinned_version=engine.pinned_version,
            ),
            install_command=install,
        )
    if any(not item.ok for item in data):
        bad = next(item for item in data if not item.ok)
        return EngineStatus(
            **common,  # type: ignore[arg-type]
            state=EngineState.DATA_PROBLEM,
            version_check=check,
            detail=(
                msg(
                    "data dependency %(bad)s is at %(found_commit)s, pinned %(expected_commit)s",
                    bad=bad.name,
                    found_commit=bad.found_commit,
                    expected_commit=bad.expected_commit,
                )
            ),
            install_command=bad.install_command,
        )
    if missing:
        # The engine itself is present and pinned, but it shells out to auxiliary
        # commands at runtime (e.g. testssl.sh needs hexdump). Without them it is
        # present-but-unusable, so it must not read as ready: a prerequisite gap is a
        # non-ok state, blocking under --strict exactly like any other (TOOLS-4.2).
        return EngineStatus(
            **common,  # type: ignore[arg-type]
            state=EngineState.PREREQUISITE_MISSING,
            version_check=check,
            detail=(
                msg(
                    "engine is present but these runtime prerequisites are missing: %(missing)s",
                    missing=", ".join(missing),
                )
            ),
        )
    notes = _memory_notes(name, manifest, env)
    if strict and notes:
        return EngineStatus(
            **common,  # type: ignore[arg-type]
            state=EngineState.PREREQUISITE_MISSING,
            version_check=check,
            detail=notes[0],
        )
    return EngineStatus(
        **common,  # type: ignore[arg-type]
        state=EngineState.PRESENT,
        version_check=check,
        notes=notes,
    )


def check_all(
    env: Environment, only: tuple[str, ...] = (), *, strict: bool = False
) -> list[EngineStatus]:
    manifests = load_all()
    names = sorted(only) if only else sorted(manifests)
    unknown = [name for name in names if name not in manifests]
    if unknown:
        raise KeyError(", ".join(unknown))
    return [inspect_engine(name, manifests[name], env, strict=strict) for name in names]


def verdict(
    statuses: list[EngineStatus], *, strict: bool = False, host: HostFacts | None = None
) -> Verdict:
    """Blocking = a mandatory engine that is not fine (and, strict, any engine the image ships).

    A host on which no engine can run blocks as well, whatever is installed.
    """
    host_problems = host.problems() if host is not None else ()
    blocking = [
        status.name
        for status in statuses
        if not status.ok
        and status.state is not EngineState.REQUIRES_PRODUCT
        and (status.mandatory or (strict and status.in_scanner_image))
    ]
    optional = [
        status.name
        for status in statuses
        if not status.ok
        and status.state is not EngineState.REQUIRES_PRODUCT
        and status.name not in blocking
    ]
    return Verdict(
        exit_code=ExitCode.ENGINE_MISSING if blocking or host_problems else ExitCode.OK,
        blocking=tuple(blocking),
        optional_missing=tuple(optional),
        host_problems=host_problems,
    )
