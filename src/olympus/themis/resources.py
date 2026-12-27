"""Shared, fail-closed engine runtime budget resolution (TOOLS-4.3).

All execution surfaces converge on :class:`ThemisApplicationService`.  This
module resolves the effective timeout there, and checks a reviewed engine's
minimum address-space request against the sandbox ceiling before the adapter
can resolve or contact a target.
"""

from __future__ import annotations

import shutil
import tempfile
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path

from olympus.engines.loader import ManifestError, manifest_for
from olympus.themis.sandbox import SandboxPolicy

DEFAULT_ENGINE_TIMEOUT_SECONDS = 300.0
DEFAULT_ENGINE_DEADLINE_SECONDS = 600.0
DEADLINE_HEADROOM_SECONDS = 300.0
#: The longest timeout any interface may ask for; the engine manifests share this bound.
MAX_ENGINE_TIMEOUT_SECONDS = 3_600.0
#: Scratch space every run needs for its private working directory.
MIN_SCRATCH_BYTES = 16 * 1024 * 1024


class EngineResourceError(ValueError):
    """The selected engine cannot run inside the configured safety ceilings."""


@dataclass(frozen=True)
class EngineRuntimeBudget:
    """Effective, redaction-safe limits for one engine run."""

    timeout_seconds: float
    deadline_seconds: float
    resource_profile: str | None
    resource_confidence: str
    sandbox_memory_bytes: int
    required_memory_bytes: int | None


@dataclass(frozen=True)
class HostCapacity:
    """What this host or container still has free; ``None`` means it cannot be read."""

    memory_bytes: int | None
    scratch_bytes: int | None


def _read_number(path: Path) -> int | None:
    with suppress(OSError, ValueError):
        return int(path.read_text(encoding="ascii").strip())
    return None  # absent, unreadable, or the literal "max": no limit to compare with


def host_capacity(
    *,
    meminfo: Path = Path("/proc/meminfo"),
    cgroup: Path = Path("/sys/fs/cgroup"),
    scratch: Path | None = None,
) -> HostCapacity:
    """Measure free memory, the smaller of host and cgroup v2, and free scratch space."""
    free: list[int] = []
    with suppress(OSError, ValueError, IndexError):
        for line in meminfo.read_text(encoding="ascii").splitlines():
            if line.startswith("MemAvailable:"):
                free.append(int(line.split()[1]) * 1024)
    limit, used = _read_number(cgroup / "memory.max"), _read_number(cgroup / "memory.current")
    if limit is not None and used is not None:
        free.append(max(limit - used, 0))
    scratch_bytes = None
    with suppress(OSError):
        scratch_bytes = shutil.disk_usage(scratch or tempfile.gettempdir()).free
    return HostCapacity(memory_bytes=min(free, default=None), scratch_bytes=scratch_bytes)


def _mib(value: int) -> str:
    return f"{value // (1024 * 1024)} MiB"


def _require_capacity(scanner: str, resident: int | None, capacity: HostCapacity) -> None:
    """Refuse a run the host cannot finish; an unreadable measure never blocks one."""
    memory, scratch = capacity.memory_bytes, capacity.scratch_bytes
    if resident is not None and memory is not None and memory < resident:
        raise EngineResourceError(
            f"{scanner} needs {_mib(resident)} of free memory for its reviewed run, but only "
            f"{_mib(memory)} are free on this host or container; free some memory or raise the "
            "container limit"
        )
    if scratch is not None and scratch < MIN_SCRATCH_BYTES:
        raise EngineResourceError(
            f"{scanner} needs {_mib(MIN_SCRATCH_BYTES)} of free temporary space, but only "
            f"{_mib(scratch)} are free; free some disk space or point TMPDIR elsewhere"
        )


def resolve_engine_runtime_budget(
    scanner: str,
    *,
    timeout_seconds: float | None,
    deadline_seconds: float | None,
    sandbox: SandboxPolicy | None = None,
    enforce_memory: bool = True,
    engine_profile: str | None = None,
    capacity: HostCapacity | None = None,
) -> EngineRuntimeBudget:
    """Resolve one runtime budget and reject requests above sandbox ceilings.

    Explicit timeouts remain explicit.  When a caller omits them, a reviewed
    manifest supplies the engine default, so CLI, API, Web and workers use the
    same value.  Estimated manifest values remain documentation until reviewed.
    A reviewed minimum-memory request is compared with the configured sandbox
    address-space ceiling and is never used to raise that ceiling automatically.
    Before a live run, the reviewed resident memory and the scratch space are compared
    with what is free on the host. An unknown ``engine_profile`` is refused.
    """

    if sandbox is not None:
        policy = sandbox
    elif enforce_memory:
        policy = SandboxPolicy.from_environment()
    else:
        # Simulation/preview launches no child, so a host sandbox setting is
        # irrelevant and must not make an offline operation fail.
        policy = SandboxPolicy()
    manifest = adapter = None
    with suppress(ManifestError, OSError):
        manifest = manifest_for(scanner)
        adapter = manifest.adapter
    if manifest is None and engine_profile is not None:
        raise ValueError(f"{scanner} has no profile {engine_profile!r} (available: none)")
    profile = manifest.profile(engine_profile) if manifest is not None else None

    reviewed = adapter is not None and adapter.reviewed
    declared_timeout = (
        float(adapter.timeout_seconds)
        if reviewed and adapter is not None
        else DEFAULT_ENGINE_TIMEOUT_SECONDS
    )
    if profile is not None and profile.timeout_seconds is not None:
        declared_timeout = float(profile.timeout_seconds)
    effective_timeout = declared_timeout if timeout_seconds is None else timeout_seconds
    effective_deadline = (
        max(DEFAULT_ENGINE_DEADLINE_SECONDS, effective_timeout + DEADLINE_HEADROOM_SECONDS)
        if deadline_seconds is None
        else deadline_seconds
    )

    required_memory = adapter.min_memory_bytes if reviewed and adapter is not None else None
    if enforce_memory and required_memory is not None and required_memory > policy.memory_bytes:
        raise EngineResourceError(
            f"{scanner} requires at least {required_memory} bytes of address space for its "
            f"reviewed profile, but the sandbox ceiling is {policy.memory_bytes} bytes; "
            "raise THEMIS_SANDBOX_MEMORY_BYTES within the deployment security policy or "
            "choose a smaller reviewed engine profile"
        )

    if enforce_memory:
        resident = adapter.min_resident_bytes if reviewed and adapter is not None else None
        _require_capacity(scanner, resident, capacity or host_capacity())

    return EngineRuntimeBudget(
        timeout_seconds=effective_timeout,
        deadline_seconds=effective_deadline,
        resource_profile=adapter.resource_profile if adapter is not None else None,
        resource_confidence="measured" if reviewed else "estimated",
        sandbox_memory_bytes=policy.memory_bytes,
        required_memory_bytes=required_memory,
    )


__all__ = [
    "DEFAULT_ENGINE_DEADLINE_SECONDS",
    "DEFAULT_ENGINE_TIMEOUT_SECONDS",
    "MAX_ENGINE_TIMEOUT_SECONDS",
    "EngineResourceError",
    "EngineRuntimeBudget",
    "HostCapacity",
    "host_capacity",
    "resolve_engine_runtime_budget",
]
