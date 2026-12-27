"""Durable, dependency-light Themis job control plane.

This module replaces the legacy VAP/Celery ownership boundary for local and
single-node deployments. SQLite owns job lifecycle, leases and cancellation
intent; the existing Themis application service remains the only path that may
execute an adapter, so authorization, scope, SSRF controls, audit and output
limits are not bypassed by queued work.

Three properties matter beyond "it stores rows":

* **Nothing is lost when a worker dies.** A claim is a *lease*, renewed by a
  heartbeat. When renewal stops, the job is requeued (or failed, if its attempt
  budget is spent) instead of sitting in ``running`` forever, and the worker
  that lost the lease is told to stop.
* **A state means one thing.** ``failed`` is a scanner that ran and failed;
  ``timed_out``, ``cancelled``, ``policy_denied`` and ``partial`` are not
  folded into it, so an operator can tell a broken scan from a refused one.
* **Persisted text is not a leak.** Errors are redacted before they are stored,
  and the job document exposes a scope *name*, never the server's filesystem
  layout.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import sqlite3
import tempfile
import threading
import time
from collections.abc import Callable, Collection, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import ClassVar, Literal, Protocol
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from olympus.core.execution import (
    Cancellation,
    CancellationRequested,
    NeverCancelled,
    StructuredAuditRecord,
    append_structured_audit,
    redact_text,
    redact_url,
)
from olympus.core.migrations import migrate_document
from olympus.core.observability import Correlation, Observability
from olympus.core.risk import RiskClass
from olympus.engines.evidence import EvidenceError, Signer, attempt_evidence_path
from olympus.engines.preflight import PreflightVerdict
from olympus.integrations.activity import profile as activity_profile
from olympus.themis.application import ThemisApplicationService, ThemisRunRequest
from olympus.themis.config import get as get_env
from olympus.themis.config import live_enabled
from olympus.themis.model import ScanResult
from olympus.themis.resources import MAX_ENGINE_TIMEOUT_SECONDS, resolve_engine_runtime_budget
from olympus.themis.runner import TerminationCause
from olympus.themis.states import ExecutionState

#: Bumped whenever the SQLite layout changes; ``initialize`` migrates forward.
SCHEMA_VERSION = 5

DEFAULT_LEASE_SECONDS = 300.0
DEFAULT_HEARTBEAT_SECONDS = 60.0
MAX_ATTEMPTS_LIMIT = 10
#: Jobs that may wait at once before new ones are refused (``THEMIS_MAX_QUEUED_JOBS``).
DEFAULT_MAX_QUEUED_JOBS = 1_000
MAX_QUEUED_JOBS_LIMIT = 100_000

WORKER_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
IDEMPOTENCY_KEY_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
SHA256_PATTERN = re.compile(r"^[a-f0-9]{64}$")


class JobState(StrEnum):
    """Lifecycle state of one durable job.

    The terminal states are deliberately distinct: collapsing them into
    ``failed`` hides whether a scan broke, was refused, ran out of time, or
    never ran at all.
    """

    #: Waiting for a worker (including a job awaiting its retry backoff).
    QUEUED = "queued"
    #: Leased by a worker that is renewing its heartbeat.
    RUNNING = "running"
    #: The scanner ran and produced a result.
    SUCCEEDED = "succeeded"
    #: Nothing ran, for a reason that is not a failure: the dependency is
    #: missing, or live scanning is switched off.
    PARTIAL = "partial"
    #: The scanner ran and failed, or the worker raised.
    FAILED = "failed"
    #: A timeout or deadline stopped the work.
    TIMED_OUT = "timed_out"
    #: Cancellation was requested and honoured.
    CANCELLED = "cancelled"
    #: Authorization, scope or SSRF policy refused the work before traffic.
    POLICY_DENIED = "policy_denied"


TERMINAL_STATES = frozenset(
    {
        JobState.SUCCEEDED,
        JobState.PARTIAL,
        JobState.FAILED,
        JobState.TIMED_OUT,
        JobState.CANCELLED,
        JobState.POLICY_DENIED,
    }
)

#: The states a job can still leave on its own. Together with
#: ``TERMINAL_STATES`` this partitions ``JobState`` — a test pins that, so a new
#: state cannot quietly fall outside retention or recovery.
ACTIVE_STATES = frozenset({JobState.QUEUED, JobState.RUNNING})

#: Only transient outcomes are retried. A refused policy, a cancellation or a
#: scanner that ran and failed will fail again; retrying them wastes a budget
#: and re-sends traffic to a target for no reason.
RETRYABLE_STATES = frozenset({JobState.TIMED_OUT})


class JobStoreError(RuntimeError):
    """Raised when a job transition is not valid for the store's current state."""


class LeaseLostError(JobStoreError):
    """Raised when a worker acts on a job it no longer owns."""


class SchemaVersionError(JobStoreError):
    """Raised when the database was written by a newer Olympus release."""


class QueueFullError(JobStoreError):
    """Raised when the queue is at its limit: submit again later, nothing was stored."""


class JobCheckpoint(StrEnum):
    """How far a running attempt got, recorded before the step it names begins.

    It decides what an interruption means. A worker lost while ``checking`` never sent
    anything to the target, so its attempt is given back; from ``scanning`` on, the target
    may have been contacted and the attempt counts.
    """

    CHECKING = "checking"
    SCANNING = "scanning"


class IdempotencyConflict(ValueError):
    """Raised when an idempotency key is reused for a different request."""


class EnginePreflightError(RuntimeError):
    """A required engine is missing/unusable, so a live job must not launch (TOOLS-4.1).

    Not a policy refusal: it means the host cannot run the scan, so ``classify_exception``
    maps it to :data:`JobState.FAILED` (a failed run, never a clean or partial result).
    """


#: Injected engine preflight (TOOLS-4.1): map a scanner name to a fail-closed verdict.
#: The default inspects the real host; tests inject a double for determinism.
EnginePreflight = Callable[[str], PreflightVerdict]


class ThemisJob(BaseModel):
    """Versioned job document returned consistently by CLI, API and workers.

    ``3.0.0`` adds the digest of the signed engagement manifest; ``4.0.0`` the engine
    profile, the requested timeout and the last checkpoint. Legacy jobs migrate with
    ``None`` rather than receiving invented provenance.
    """

    model_config = ConfigDict(extra="forbid")

    schema_name: Literal["olympus.themis-job"] = "olympus.themis-job"
    schema_version: Literal["4.0.0"] = "4.0.0"
    job_id: str = Field(pattern=r"^THEMIS-[A-F0-9]{32}$")
    idempotency_key: str | None = Field(default=None, max_length=128)
    manifest_sha256: str | None = Field(default=None, pattern=SHA256_PATTERN.pattern)
    scanner: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,63}$")
    target: str = Field(min_length=1, max_length=2_048)
    target_kind: Literal["host", "domain", "url"]
    scope_name: str = Field(min_length=1, max_length=255)
    state: JobState
    authorized: bool
    attempts: int = Field(ge=0, le=MAX_ATTEMPTS_LIMIT)
    max_attempts: int = Field(ge=1, le=MAX_ATTEMPTS_LIMIT)
    engine_profile: str | None = Field(default=None, pattern=r"^[a-z0-9][a-z0-9-]{0,31}$")
    timeout_seconds: int | None = Field(default=None, ge=1, le=3_600)
    checkpoint: JobCheckpoint | None = None
    worker_id: str | None = Field(default=None, max_length=64)
    created_at: datetime
    updated_at: datetime
    available_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None
    lease_expires_at: datetime | None = None
    heartbeat_at: datetime | None = None
    result: dict[str, object] | None = None
    error: str | None = Field(default=None, max_length=2_000)


def load_job_document(raw: object) -> ThemisJob:
    """Load a current job document or migrate a declared legacy shape."""
    candidate = migrate_document(raw, schema_name="olympus.themis-job", current_version="4.0.0")
    return ThemisJob.model_validate(candidate)


@dataclass(frozen=True)
class JobExecution:
    """Server-side execution record: the parts a worker needs but no API shows."""

    job_id: str
    scanner: str
    target: str
    target_kind: str
    scope_path: Path
    manifest_sha256: str | None
    authorized: bool
    attempts: int
    max_attempts: int
    engine_profile: str | None = None
    timeout_seconds: int | None = None


@dataclass(frozen=True)
class HistoricalJobImport:
    """One terminal, non-executable record imported from reviewed history."""

    idempotency_key: str
    scanner: str
    target: str
    target_kind: str
    scope_path: Path
    state: JobState
    created_at: datetime
    finished_at: datetime
    result: dict[str, object]


@dataclass(frozen=True)
class ThemisBackupInfo:
    """Verification facts for one Themis jobs SQLite snapshot."""

    schema_version: int
    job_count: int
    size_bytes: int
    sha256: str


@dataclass(frozen=True)
class EngineHealth:
    """A read-only snapshot of the durable execution engine's operational health (ARCH-3).

    It makes the engine observable as an explicit service: how many jobs sit in each canonical
    state, how many are active (queued or running), and how many running jobs hold an **expired
    lease** — i.e. a worker stopped reporting and the job is orphaned until recovery. A non-zero
    expired-lease count means the engine is ``degraded`` and ``themis jobs recover`` should run.
    """

    by_state: dict[str, int]
    active: int
    expired_leases: int
    queue_limit: int = DEFAULT_MAX_QUEUED_JOBS

    @property
    def queue_full(self) -> bool:
        """New jobs are being refused; running work is not affected."""
        return self.by_state.get(JobState.QUEUED.value, 0) >= self.queue_limit

    @property
    def degraded(self) -> bool:
        return self.expired_leases > 0

    def to_dict(self) -> dict[str, object]:
        return {
            "by_state": dict(self.by_state),
            "active": self.active,
            "expired_leases": self.expired_leases,
            "degraded": self.degraded,
            "queue_limit": self.queue_limit,
            "queue_full": self.queue_full,
        }


class ManifestAuthorizer(Protocol):
    """Port used to revalidate a queued signed manifest immediately before execution."""

    def authorize(
        self,
        *,
        manifest_sha256: str,
        target: str,
        technique: str,
        now: datetime,
        risk: RiskClass | None = None,
    ) -> None: ...


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _at(offset_seconds: float) -> str:
    return (datetime.now(UTC) + timedelta(seconds=offset_seconds)).isoformat()


def generate_worker_id() -> str:
    """Return an opaque worker identity.

    Deliberately not hostname/PID based: worker identity is published through
    the API, and the control plane's internal topology is not the caller's
    business.
    """
    return f"themis-{uuid4().hex[:12]}"


#: ``ThemisJobStore.list`` shadows the builtin inside the class body, so the
#: methods that return several jobs name this alias instead.
JobRecords = list[ThemisJob]

MAX_CONCURRENT_JOBS_LIMIT = 4_096


def _validated_concurrency_limit(limit: int | None) -> int | None:
    if limit is None:
        return None
    if (
        isinstance(limit, bool)
        or not isinstance(limit, int)
        or not 1 <= limit <= MAX_CONCURRENT_JOBS_LIMIT
    ):
        raise ValueError(
            f"max_concurrent_jobs must be an integer between 1 and {MAX_CONCURRENT_JOBS_LIMIT}"
        )
    return limit


def configured_queue_limit() -> int:
    """Return the queue limit from ``THEMIS_MAX_QUEUED_JOBS``, refusing an invalid value."""
    raw = get_env("THEMIS_MAX_QUEUED_JOBS", "").strip()
    if not raw:
        return DEFAULT_MAX_QUEUED_JOBS
    if not raw.isascii() or not raw.isdigit() or not 1 <= int(raw) <= MAX_QUEUED_JOBS_LIMIT:
        raise ValueError(
            f"THEMIS_MAX_QUEUED_JOBS must be an integer between 1 and {MAX_QUEUED_JOBS_LIMIT}"
        )
    return int(raw)


@dataclass(frozen=True)
class ThemisJobStore:
    """SQLite repository with atomic claims, leases and explicit transitions."""

    path: Path
    lease_seconds: float = DEFAULT_LEASE_SECONDS
    backoff_seconds: float = 5.0
    max_backoff_seconds: float = 300.0
    max_queued_jobs: int = field(default_factory=configured_queue_limit)

    #: Bounded budget (seconds) for switching a cold database to WAL under
    #: concurrent opens; not a dataclass field.
    _WAL_SWITCH_BUDGET_SECONDS: ClassVar[float] = 10.0

    def __post_init__(self) -> None:
        if not 1.0 <= self.lease_seconds <= 86_400.0:
            raise ValueError("lease_seconds must be between 1 and 86400")
        if not 0.0 <= self.backoff_seconds <= self.max_backoff_seconds <= 3_600.0:
            raise ValueError("backoff must be between 0 and max_backoff (<= 3600)")
        if not 1 <= self.max_queued_jobs <= MAX_QUEUED_JOBS_LIMIT:
            raise ValueError(f"max_queued_jobs must be between 1 and {MAX_QUEUED_JOBS_LIMIT}")

    # -- schema ------------------------------------------------------------- #
    def initialize(self) -> None:
        """Create or migrate the schema; safe to call before every operation."""
        self._validate_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # Keep the normal current-schema path read-only so WAL readers remain
        # available while another connection writes. Only an actual migration
        # acquires the serialized write lock.
        with self._reading() as db:
            version = int(db.execute("PRAGMA user_version").fetchone()[0])
            tables = {
                str(row[0])
                for row in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
                if not str(row[0]).startswith("sqlite_")
            }
            if not is_native_layout(tables):
                raise SchemaVersionError("not a native Themis job database; migration refused")
            if version == SCHEMA_VERSION and tables != _TABLES:
                raise SchemaVersionError("Themis job schema is missing; migration refused")
        if version > SCHEMA_VERSION:
            raise SchemaVersionError(
                f"Themis job database is at schema {version}, but this release understands "
                f"{SCHEMA_VERSION}: upgrade Olympus rather than downgrading the database"
            )
        if version < SCHEMA_VERSION:
            # Migration and version bump are one serialized transaction. Read
            # the version again after taking the lock: a concurrent initializer
            # may have completed the same migration while this caller waited.
            # Do not use ``executescript`` here because sqlite3 commits a
            # pending transaction before running it.
            with self._transaction(immediate=True) as db:
                locked_version = int(db.execute("PRAGMA user_version").fetchone()[0])
                if locked_version > SCHEMA_VERSION:
                    raise SchemaVersionError(
                        f"Themis job database is at schema {locked_version}, but this release "
                        f"understands {SCHEMA_VERSION}: upgrade Olympus rather than downgrading "
                        "the database"
                    )
                if locked_version < SCHEMA_VERSION:
                    self._migrate(db, locked_version)
                    db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        self.path.chmod(0o600)

    def backup(self, destination: Path) -> ThemisBackupInfo:
        """Atomically publish a verified snapshot of this jobs database only.

        SQLite's online backup API captures committed WAL state. The artifact
        does not include the separate request-concurrency sidecar or any other
        Olympus store; operators must stop writers before restoration.
        """
        self._validate_path()
        if self.path.is_symlink() or not self.path.is_file():
            raise JobStoreError("Themis jobs database must be an existing regular file")
        if destination.is_symlink():
            raise OSError("backup destination must not be a symlink")
        source_path = self.path.resolve()
        destination = destination.resolve()
        if destination == source_path or _same_file(source_path, destination):
            raise ValueError("backup destination must differ from the live database")
        source, _ = _open_verified_job_database(source_path)
        temporary: Path | None = None
        try:
            destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            descriptor, temporary_name = tempfile.mkstemp(
                prefix=f".{destination.name}.", suffix=".tmp", dir=destination.parent
            )
            os.close(descriptor)
            temporary = Path(temporary_name)
            target = sqlite3.connect(temporary)
            try:
                source.backup(target)
                # The online backup copies the WAL flag; a read-only verification would
                # then leave orphan -wal/-shm sidecars next to the published snapshot.
                target.execute("PRAGMA journal_mode = DELETE")
            finally:
                target.close()
            temporary.chmod(0o600)
            info = self.verify_backup(temporary)
            temporary.replace(destination)
            destination.chmod(0o600)
            return info
        except BaseException:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
            raise
        finally:
            source.close()

    @staticmethod
    def verify_backup(backup: Path) -> ThemisBackupInfo:
        """Verify a single-store snapshot's schema, SQLite integrity and digest."""
        connection, info = _open_verified_job_database(backup)
        connection.close()
        return info

    @staticmethod
    def restore_backup(backup: Path, destination: Path) -> ThemisBackupInfo:
        """Restore a verified snapshot to a new, absent database path.

        The destination cannot replace an existing database: stop API and worker
        processes, then restore to a new path before changing service config.
        """
        source, info = _open_verified_job_database(backup)
        temporary: Path | None = None
        try:
            if destination.is_symlink():
                raise OSError("restore destination must not be a symlink")
            destination = destination.resolve()
            if destination == backup.resolve() or _same_file(backup, destination):
                raise ValueError("restore destination must differ from the backup")
            sidecars = (
                Path(f"{destination}-wal"),
                Path(f"{destination}-shm"),
                Path(f"{destination}-journal"),
                destination.with_name(f"{destination.name}.requests"),
            )
            if (
                destination.exists()
                or destination.is_symlink()
                or any(sidecar.exists() or sidecar.is_symlink() for sidecar in sidecars)
            ):
                raise FileExistsError("restore destination and SQLite sidecars must be absent")
            destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            descriptor, temporary_name = tempfile.mkstemp(
                prefix=f".{destination.name}.", suffix=".restore", dir=destination.parent
            )
            os.close(descriptor)
            temporary = Path(temporary_name)
            target = sqlite3.connect(temporary)
            try:
                source.backup(target)
            finally:
                target.close()
            temporary.chmod(0o600)
            info = ThemisJobStore.verify_backup(temporary)
            # Hard-link publication is an atomic create-only operation: if a
            # path appeared since the absence check, never replace it.
            os.link(temporary, destination)
            temporary.unlink()
            return info
        except BaseException:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
            raise
        finally:
            source.close()

    def _migrate(self, db: sqlite3.Connection, version: int) -> None:
        if version not in {0, 2, 3, 4, SCHEMA_VERSION}:
            raise SchemaVersionError(f"unsupported Themis job schema {version}; migration refused")
        legacy = db.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'themis_jobs'"
        ).fetchone()
        db.execute(_CREATE_SCHEDULES_V5)
        if version == 0 and legacy is None:
            _execute_schema_statements(db, _SCHEMA_V4_STATEMENTS)
            return
        if version == 0:
            # A pre-versioning database: add what v2/v3 introduced, keeping rows.
            for column, definition in (
                ("idempotency_key", "TEXT"),
                ("attempts", "INTEGER NOT NULL DEFAULT 0"),
                ("max_attempts", "INTEGER NOT NULL DEFAULT 1"),
                ("available_at", "TEXT NOT NULL DEFAULT '1970-01-01T00:00:00+00:00'"),
                ("worker_id", "TEXT"),
                ("lease_expires_at", "TEXT"),
                ("heartbeat_at", "TEXT"),
                ("manifest_sha256", _MANIFEST_COLUMN),
                *_V4_COLUMNS,
            ):
                db.execute(f"ALTER TABLE themis_jobs ADD COLUMN {column} {definition}")
            db.execute("UPDATE themis_jobs SET available_at = created_at")
            _execute_schema_statements(db, _INDEXES_V2_STATEMENTS)
            return
        if version == 2:
            db.execute(f"ALTER TABLE themis_jobs ADD COLUMN manifest_sha256 {_MANIFEST_COLUMN}")
        if version in {2, 3}:
            for column, definition in _V4_COLUMNS:
                db.execute(f"ALTER TABLE themis_jobs ADD COLUMN {column} {definition}")

    # -- submission --------------------------------------------------------- #
    def submit(
        self,
        *,
        scanner: str,
        target: str,
        target_kind: str,
        scope_path: Path,
        authorized: bool,
        manifest_sha256: str | None = None,
        idempotency_key: str | None = None,
        max_attempts: int = 1,
        engine_profile: str | None = None,
        timeout_seconds: int | None = None,
    ) -> ThemisJob:
        """Persist one authorized job; an idempotency key makes retries safe.

        A full queue refuses the job with :class:`QueueFullError` and stores nothing. An
        idempotent resubmission still returns its existing job.
        """
        self.initialize()
        if not 1 <= max_attempts <= MAX_ATTEMPTS_LIMIT:
            raise ValueError(f"max_attempts must be between 1 and {MAX_ATTEMPTS_LIMIT}")
        if idempotency_key is not None and not IDEMPOTENCY_KEY_PATTERN.fullmatch(idempotency_key):
            raise ValueError(
                "idempotency_key must be 1-128 characters of letters, digits, '_', '.', ':' or '-'"
            )
        if manifest_sha256 is not None and not SHA256_PATTERN.fullmatch(manifest_sha256):
            raise ValueError("manifest_sha256 must be a lowercase SHA-256 digest")
        # Reuse the strict request validation before persisting untrusted data.
        ThemisRunRequest(
            scanner=scanner,
            target=target,
            target_kind=target_kind,
            scope_path=scope_path,
            authorized=authorized,
            live_enabled=False,
        )
        # The same resolver the worker uses, so a wrong profile or timeout is refused now.
        resolve_engine_runtime_budget(
            scanner,
            timeout_seconds=timeout_seconds,
            deadline_seconds=None,
            enforce_memory=False,
            engine_profile=engine_profile,
        )
        if timeout_seconds is not None and not 1 <= timeout_seconds <= MAX_ENGINE_TIMEOUT_SECONDS:
            raise ValueError(
                f"timeout_seconds must be between 1 and {MAX_ENGINE_TIMEOUT_SECONDS:.0f}"
            )
        resolved_scope = str(scope_path.resolve())
        if idempotency_key is not None:
            existing = self._by_idempotency_key(idempotency_key)
            if existing is not None:
                self._require_same_request(
                    existing,
                    scanner,
                    target,
                    target_kind,
                    resolved_scope,
                    authorized,
                    manifest_sha256,
                    engine_profile,
                    timeout_seconds,
                )
                return self.get(existing["job_id"])
        timestamp = _now()
        job_id = f"THEMIS-{uuid4().hex.upper()}"
        try:
            # Counting and inserting under one write lock keeps the limit exact when several
            # interfaces submit at the same time.
            with self._transaction(immediate=True) as db:
                waiting = db.execute(
                    "SELECT COUNT(*) FROM themis_jobs WHERE state = ?", (JobState.QUEUED.value,)
                ).fetchone()[0]
                if int(waiting) >= self.max_queued_jobs:
                    raise QueueFullError(
                        f"the job queue is full ({self.max_queued_jobs} jobs waiting): wait for "
                        "workers to finish some, or cancel jobs that are no longer needed"
                    )
                db.execute(
                    """INSERT INTO themis_jobs
                    (job_id, idempotency_key, manifest_sha256, scanner, target, target_kind,
                     scope_path, authorized, state, attempts, max_attempts, available_at,
                     created_at, updated_at, engine_profile, timeout_seconds)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?)""",
                    (
                        job_id,
                        idempotency_key,
                        manifest_sha256,
                        scanner,
                        target,
                        target_kind,
                        resolved_scope,
                        int(authorized),
                        JobState.QUEUED.value,
                        max_attempts,
                        timestamp,
                        timestamp,
                        timestamp,
                        engine_profile,
                        timeout_seconds,
                    ),
                )
        except sqlite3.IntegrityError:  # concurrent submit with the same key
            if idempotency_key is None:
                raise
            existing = self._by_idempotency_key(idempotency_key)
            if existing is None:
                raise
            self._require_same_request(
                existing,
                scanner,
                target,
                target_kind,
                resolved_scope,
                authorized,
                manifest_sha256,
                engine_profile,
                timeout_seconds,
            )
            return self.get(existing["job_id"])
        return self.get(job_id)

    def import_historical_terminal(self, records: Collection[HistoricalJobImport]) -> JobRecords:
        """Atomically persist reviewed history without making anything runnable.

        Imported records are always terminal, unauthorized for execution and
        idempotent.  They deliberately carry no execution-manifest provenance:
        a current manifest may authorize the import, but cannot retroactively
        authorize the historical scan.
        """
        self.initialize()
        prepared: list[tuple[HistoricalJobImport, str, str, str]] = []
        keys: set[str] = set()
        for record in records:
            if record.state not in TERMINAL_STATES:
                raise ValueError("historical imports must use a terminal job state")
            if record.idempotency_key in keys:
                raise ValueError("historical import idempotency keys must be unique")
            keys.add(record.idempotency_key)
            if not IDEMPOTENCY_KEY_PATTERN.fullmatch(record.idempotency_key):
                raise ValueError("invalid historical import idempotency key")
            if record.created_at.tzinfo is None or record.finished_at.tzinfo is None:
                raise ValueError("historical import timestamps must include a timezone")
            if record.finished_at < record.created_at:
                raise ValueError("historical import finished_at must not precede created_at")
            ThemisRunRequest(
                scanner=record.scanner,
                target=record.target,
                target_kind=record.target_kind,
                scope_path=record.scope_path,
                authorized=False,
                live_enabled=False,
            )
            result_json = json.dumps(record.result, sort_keys=True, separators=(",", ":"))
            if len(result_json.encode("utf-8")) > 100_000:
                raise ValueError("historical import result exceeds 100000 bytes")
            created_at = record.created_at.astimezone(UTC).isoformat()
            finished_at = record.finished_at.astimezone(UTC).isoformat()
            job_id = f"THEMIS-{secrets.token_hex(16).upper()}"
            prepared.append((record, job_id, created_at, finished_at))

        job_ids: list[str] = []
        with self._transaction(immediate=True) as db:
            for record, proposed_job_id, created_at, finished_at in prepared:
                scope_path = str(record.scope_path.resolve())
                result_json = json.dumps(record.result, sort_keys=True, separators=(",", ":"))
                existing = db.execute(
                    "SELECT * FROM themis_jobs WHERE idempotency_key = ?",
                    (record.idempotency_key,),
                ).fetchone()
                if existing is not None:
                    expected = (
                        record.scanner,
                        record.target,
                        record.target_kind,
                        scope_path,
                        record.state.value,
                        created_at,
                        finished_at,
                        result_json,
                    )
                    actual = (
                        existing["scanner"],
                        existing["target"],
                        existing["target_kind"],
                        existing["scope_path"],
                        existing["state"],
                        existing["created_at"],
                        existing["finished_at"],
                        existing["result_json"],
                    )
                    if actual != expected or bool(existing["authorized"]):
                        raise IdempotencyConflict(
                            f"idempotency key {record.idempotency_key!r} was already used for "
                            "different historical data"
                        )
                    job_ids.append(str(existing["job_id"]))
                    continue
                db.execute(
                    """INSERT INTO themis_jobs
                    (job_id, idempotency_key, manifest_sha256, scanner, target, target_kind,
                     scope_path, authorized, state, attempts, max_attempts, available_at,
                     created_at, updated_at, finished_at, result_json)
                    VALUES (?, ?, NULL, ?, ?, ?, ?, 0, ?, 0, 1, ?, ?, ?, ?, ?)""",
                    (
                        proposed_job_id,
                        record.idempotency_key,
                        record.scanner,
                        record.target,
                        record.target_kind,
                        scope_path,
                        record.state.value,
                        created_at,
                        created_at,
                        finished_at,
                        finished_at,
                        result_json,
                    ),
                )
                job_ids.append(proposed_job_id)
        return [self.get(job_id) for job_id in job_ids]

    @staticmethod
    def _require_same_request(
        row: sqlite3.Row,
        scanner: str,
        target: str,
        target_kind: str,
        scope_path: str,
        authorized: bool,
        manifest_sha256: str | None,
        engine_profile: str | None,
        timeout_seconds: int | None,
    ) -> None:
        recorded = (
            row["scanner"],
            row["target"],
            row["target_kind"],
            row["scope_path"],
            bool(row["authorized"]),
            row["manifest_sha256"],
            row["engine_profile"],
            row["timeout_seconds"],
        )
        if recorded != (
            scanner,
            target,
            target_kind,
            scope_path,
            authorized,
            manifest_sha256,
            engine_profile,
            timeout_seconds,
        ):
            raise IdempotencyConflict(
                f"idempotency key {row['idempotency_key']!r} was already used for a "
                "different request"
            )

    def _by_idempotency_key(self, key: str) -> sqlite3.Row | None:
        with self._reading() as db:
            row: sqlite3.Row | None = db.execute(
                "SELECT * FROM themis_jobs WHERE idempotency_key = ?", (key,)
            ).fetchone()
        return row

    # -- reads -------------------------------------------------------------- #
    def get(self, job_id: str) -> ThemisJob:
        self.initialize()
        with self._reading() as db:
            row = db.execute("SELECT * FROM themis_jobs WHERE job_id = ?", (job_id,)).fetchone()
        if row is None:
            raise KeyError(f"unknown Themis job: {job_id}")
        return _job(row)

    def execution_record(self, job_id: str) -> JobExecution:
        """Return the server-side record a worker needs, including the scope path."""
        self.initialize()
        with self._reading() as db:
            row = db.execute("SELECT * FROM themis_jobs WHERE job_id = ?", (job_id,)).fetchone()
        if row is None:
            raise KeyError(f"unknown Themis job: {job_id}")
        return JobExecution(
            job_id=row["job_id"],
            scanner=row["scanner"],
            target=row["target"],
            target_kind=row["target_kind"],
            scope_path=Path(row["scope_path"]),
            manifest_sha256=row["manifest_sha256"],
            authorized=bool(row["authorized"]),
            attempts=int(row["attempts"]),
            max_attempts=int(row["max_attempts"]),
            engine_profile=row["engine_profile"],
            timeout_seconds=row["timeout_seconds"],
        )

    def list(self, *, limit: int = 100, state: JobState | None = None) -> JobRecords:
        self.initialize()
        if not 1 <= limit <= 1_000:
            raise ValueError("job list limit must be between 1 and 1000")
        query = "SELECT * FROM themis_jobs"
        params: tuple[object, ...]
        if state is None:
            params = (limit,)
        else:
            query += " WHERE state = ?"
            params = (state.value, limit)
        query += " ORDER BY created_at DESC LIMIT ?"
        with self._reading() as db:
            return [_job(row) for row in db.execute(query, params).fetchall()]

    def with_key_prefix(self, prefix: str, *, limit: int) -> JobRecords:
        """The latest jobs whose idempotency key starts with ``prefix``, newest first."""
        self.initialize()
        with self._reading() as db:
            rows = db.execute(
                "SELECT * FROM themis_jobs WHERE substr(idempotency_key, 1, ?) = ? "
                "AND idempotency_key >= ? ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (len(prefix), prefix, prefix, limit),
            ).fetchall()
        return [_job(row) for row in rows]

    def counts_by_state(self) -> dict[str, int]:
        """Return exact all-row job totals by state using a database aggregate."""
        self.initialize()
        counts = {state.value: 0 for state in JobState}
        with self._reading() as db:
            rows = db.execute(
                "SELECT state, COUNT(*) AS total FROM themis_jobs GROUP BY state"
            ).fetchall()
        for row in rows:
            counts[str(row["state"])] = int(row["total"])
        return counts

    def expired_lease_count(self) -> int:
        """Count running jobs whose lease has expired, **without** recovering them (read-only).

        The read-only complement of :meth:`recover_expired_leases`: it reports how many jobs are
        orphaned (a worker stopped renewing the lease) so a health view can surface the condition
        before anyone decides to requeue them.
        """
        self.initialize()
        with self._reading() as db:
            row = db.execute(
                """SELECT COUNT(*) AS total FROM themis_jobs
                WHERE state = ? AND lease_expires_at IS NOT NULL AND lease_expires_at < ?""",
                (JobState.RUNNING.value, _now()),
            ).fetchone()
        return int(row["total"])

    def health(self) -> EngineHealth:
        """Return a read-only operational snapshot of the execution engine (ARCH-3/API-3)."""
        counts = self.counts_by_state()
        active = counts.get(JobState.QUEUED.value, 0) + counts.get(JobState.RUNNING.value, 0)
        return EngineHealth(
            by_state=counts,
            active=active,
            expired_leases=self.expired_lease_count(),
            queue_limit=self.max_queued_jobs,
        )

    # -- leases ------------------------------------------------------------- #
    def claim_next(
        self, worker_id: str | None = None, *, max_concurrent_jobs: int | None = None
    ) -> ThemisJob | None:
        """Lease the oldest due job without exceeding the shared running-job cap."""
        owner = _validated_worker_id(worker_id)
        limit = _validated_concurrency_limit(max_concurrent_jobs)
        self.recover_expired_leases()
        timestamp = _now()
        with self._transaction(immediate=True) as db:
            if limit is not None:
                running = int(
                    db.execute(
                        "SELECT COUNT(*) FROM themis_jobs WHERE state = ?",
                        (JobState.RUNNING.value,),
                    ).fetchone()[0]
                )
                if running >= limit:
                    return None
            row = db.execute(
                """SELECT job_id FROM themis_jobs
                WHERE state = ? AND cancel_requested = 0 AND available_at <= ?
                ORDER BY available_at ASC, created_at ASC LIMIT 1""",
                (JobState.QUEUED.value, timestamp),
            ).fetchone()
            if row is None:
                return None
            changed = db.execute(
                """UPDATE themis_jobs
                SET state = ?, worker_id = ?, attempts = attempts + 1,
                    lease_expires_at = ?, heartbeat_at = ?, checkpoint = ?,
                    started_at = COALESCE(started_at, ?), updated_at = ?
                WHERE job_id = ? AND state = ?""",
                (
                    JobState.RUNNING.value,
                    owner,
                    _at(self.lease_seconds),
                    timestamp,
                    JobCheckpoint.CHECKING.value,
                    timestamp,
                    timestamp,
                    row["job_id"],
                    JobState.QUEUED.value,
                ),
            ).rowcount
        return self.get(row["job_id"]) if changed == 1 else None

    def heartbeat(self, job_id: str, worker_id: str) -> ThemisJob:
        """Extend the lease of a job this worker still owns."""
        timestamp = _now()
        with self._transaction() as db:
            changed = db.execute(
                """UPDATE themis_jobs SET lease_expires_at = ?, heartbeat_at = ?, updated_at = ?
                WHERE job_id = ? AND state = ? AND worker_id = ?""",
                (
                    _at(self.lease_seconds),
                    timestamp,
                    timestamp,
                    job_id,
                    JobState.RUNNING.value,
                    worker_id,
                ),
            ).rowcount
        if changed != 1:
            raise LeaseLostError(f"job {job_id} is no longer leased by worker {worker_id}")
        return self.get(job_id)

    def record_scanning(self, job_id: str, worker_id: str) -> None:
        """Record that the scan is about to start, or refuse if the lease is gone.

        A worker that stalled during the checks and lost its job stops here, before the
        target hears from it, instead of scanning alongside the new owner.
        """
        timestamp = _now()
        with self._transaction(immediate=True) as db:
            changed = db.execute(
                """UPDATE themis_jobs SET checkpoint = ?, lease_expires_at = ?, heartbeat_at = ?,
                updated_at = ? WHERE job_id = ? AND state = ? AND worker_id = ?""",
                (
                    JobCheckpoint.SCANNING.value,
                    _at(self.lease_seconds),
                    timestamp,
                    timestamp,
                    job_id,
                    JobState.RUNNING.value,
                    worker_id,
                ),
            ).rowcount
        if changed != 1:
            raise LeaseLostError(f"job {job_id} is no longer leased by worker {worker_id}")

    def recover_expired_leases(self) -> JobRecords:
        """Requeue (or fail) running jobs whose worker stopped renewing its lease.

        An attempt interrupted before the scan started is given back, up to the absolute
        attempt limit, because the target never heard from it.
        """
        self.initialize()
        timestamp = _now()
        with self._transaction(immediate=True) as db:
            rows = db.execute(
                """SELECT job_id, worker_id, attempts, max_attempts, checkpoint FROM themis_jobs
                WHERE state = ? AND lease_expires_at IS NOT NULL AND lease_expires_at < ?""",
                (JobState.RUNNING.value, timestamp),
            ).fetchall()
            recovered: list[str] = []
            for row in rows:
                reason = (
                    f"lease expired: worker {row['worker_id']} stopped reporting after "
                    f"attempt {row['attempts']}"
                )
                allowed = int(row["max_attempts"])
                if row["checkpoint"] == JobCheckpoint.CHECKING.value:
                    reason += ", before the scan started"
                    if allowed < MAX_ATTEMPTS_LIMIT:
                        allowed += 1
                        db.execute(
                            "UPDATE themis_jobs SET max_attempts = ? WHERE job_id = ?",
                            (allowed, row["job_id"]),
                        )
                if int(row["attempts"]) < allowed:
                    self._requeue_row(db, row["job_id"], int(row["attempts"]), reason)
                else:
                    db.execute(
                        """UPDATE themis_jobs SET state = ?, error = ?, worker_id = NULL,
                        lease_expires_at = NULL, finished_at = ?, updated_at = ?
                        WHERE job_id = ?""",
                        (JobState.FAILED.value, reason, timestamp, timestamp, row["job_id"]),
                    )
                recovered.append(row["job_id"])
        return [self.get(job_id) for job_id in recovered]

    # -- transitions -------------------------------------------------------- #
    def cancel(self, job_id: str) -> ThemisJob:
        """Record operator cancellation intent; running work stops cooperatively."""
        job = self.get(job_id)
        if job.state in TERMINAL_STATES:
            return job
        timestamp = _now()
        with self._transaction() as db:
            if job.state is JobState.QUEUED:
                db.execute(
                    """UPDATE themis_jobs SET state = ?, cancel_requested = 1,
                    finished_at = ?, updated_at = ? WHERE job_id = ?""",
                    (JobState.CANCELLED.value, timestamp, timestamp, job_id),
                )
            else:
                db.execute(
                    "UPDATE themis_jobs SET cancel_requested = 1, updated_at = ? WHERE job_id = ?",
                    (timestamp, job_id),
                )
        return self.get(job_id)

    def cancellation_requested(self, job_id: str) -> bool:
        with self._reading() as db:
            row = db.execute(
                "SELECT cancel_requested FROM themis_jobs WHERE job_id = ?", (job_id,)
            ).fetchone()
        return bool(row and row["cancel_requested"])

    def finish(self, job_id: str, *, worker_id: str, result: dict[str, object]) -> ThemisJob:
        return self.complete(job_id, worker_id=worker_id, state=JobState.SUCCEEDED, result=result)

    def fail(self, job_id: str, *, worker_id: str, error: str) -> ThemisJob:
        return self.complete(job_id, worker_id=worker_id, state=JobState.FAILED, error=error)

    def mark_cancelled(self, job_id: str, *, worker_id: str) -> ThemisJob:
        return self.complete(job_id, worker_id=worker_id, state=JobState.CANCELLED)

    def complete(
        self,
        job_id: str,
        *,
        worker_id: str,
        state: JobState,
        result: dict[str, object] | None = None,
        error: str | None = None,
    ) -> ThemisJob:
        """Finish a leased job, requeueing it instead when a retry is allowed."""
        if state not in TERMINAL_STATES:
            raise ValueError(f"{state} is not a terminal job state")
        record = self.execution_record(job_id)
        redacted = redact_error(error) if error is not None else None
        if state in RETRYABLE_STATES and record.attempts < record.max_attempts:
            return self._retry(job_id, worker_id, record.attempts, redacted)
        timestamp = _now()
        with self._transaction() as db:
            changed = db.execute(
                """UPDATE themis_jobs SET state = ?, result_json = ?, error = ?,
                worker_id = NULL, lease_expires_at = NULL, finished_at = ?, updated_at = ?
                WHERE job_id = ? AND state = ? AND worker_id = ?""",
                (
                    state.value,
                    json.dumps(result, sort_keys=True) if result is not None else None,
                    redacted,
                    timestamp,
                    timestamp,
                    job_id,
                    JobState.RUNNING.value,
                    worker_id,
                ),
            ).rowcount
        if changed != 1:
            raise LeaseLostError(f"job {job_id} is not running under worker {worker_id}")
        return self.get(job_id)

    def _retry(self, job_id: str, worker_id: str, attempts: int, error: str | None) -> ThemisJob:
        with self._transaction() as db:
            changed = self._requeue_row(db, job_id, attempts, error, worker_id=worker_id)
        if changed != 1:
            raise LeaseLostError(f"job {job_id} is not running under worker {worker_id}")
        return self.get(job_id)

    def _requeue_row(
        self,
        db: sqlite3.Connection,
        job_id: str,
        attempts: int,
        error: str | None,
        *,
        worker_id: str | None = None,
    ) -> int:
        timestamp = _now()
        query = """UPDATE themis_jobs SET state = ?, error = ?, worker_id = NULL,
            lease_expires_at = NULL, available_at = ?, updated_at = ?
            WHERE job_id = ? AND state = ?"""
        params = [
            JobState.QUEUED.value,
            error,
            _at(self.backoff_for(attempts)),
            timestamp,
            job_id,
            JobState.RUNNING.value,
        ]
        if worker_id is not None:
            query += " AND worker_id = ?"
            params.append(worker_id)
        return int(db.execute(query, params).rowcount)

    def backoff_for(self, attempts: int) -> float:
        """Return the exponential backoff, capped, with up to 25% jitter.

        Jitter keeps a fleet of workers from retrying a shared dependency in
        lockstep. ``secrets`` is used simply because it is the randomness source
        already imported here; nothing about this value is a secret.
        """
        exponent = max(0, min(attempts - 1, 16))
        base = min(self.backoff_seconds * float(2**exponent), self.max_backoff_seconds)
        if base <= 0:
            return 0.0
        return base + base * 0.25 * (secrets.randbelow(1_000) / 1_000.0)

    def prune(
        self, *, older_than_days: int, dry_run: bool = False, now: datetime | None = None
    ) -> tuple[int, tuple[str, ...]]:
        """Delete finished jobs older than the retention window.

        Only terminal jobs are removed: queued and running work is never pruned
        out from under a worker, however old it is. Deletion runs with
        ``secure_delete`` on and is followed by a VACUUM, so the removed
        targets, errors and results do not linger in the database file.
        """
        if not 0 <= older_than_days <= 3_650:
            raise ValueError("older_than_days must be between 0 and 3650")
        self.initialize()
        cutoff = ((now or datetime.now(UTC)) - timedelta(days=older_than_days)).isoformat()
        query = (
            "SELECT job_id FROM themis_jobs WHERE state NOT IN (?, ?) "
            "AND COALESCE(finished_at, updated_at) < ?"
        )
        parameters = (JobState.QUEUED.value, JobState.RUNNING.value, cutoff)
        with self._reading() as db:
            doomed = [row["job_id"] for row in db.execute(query, parameters).fetchall()]
        if dry_run or not doomed:
            return len(doomed), tuple(doomed)
        with self._transaction(immediate=True) as db:
            db.executemany(
                "DELETE FROM themis_jobs WHERE job_id = ?", [(job_id,) for job_id in doomed]
            )
        # VACUUM cannot run inside a transaction; it rebuilds the file so the
        # freed pages are released rather than kept for reuse. Truncating the
        # write-ahead log afterwards drops the pre-deletion page images that
        # would otherwise stay readable in the -wal file.
        vacuum = self._connect()
        try:
            vacuum.execute("VACUUM")
            vacuum.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            vacuum.close()
        return len(doomed), tuple(doomed)

    # -- connections -------------------------------------------------------- #
    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        db.execute("PRAGMA busy_timeout = 10000")
        # WAL lets a reader (status, list) run while a worker holds a write
        # transaction; FULL keeps a committed transition on disk before the
        # caller is told it happened.
        self._enter_wal_mode(db)
        db.execute("PRAGMA synchronous = FULL")
        # Deleted rows carry targets, errors and results. secure_delete zeroes
        # the freed pages instead of leaving that content in the file.
        db.execute("PRAGMA secure_delete = ON")
        return db

    def _enter_wal_mode(self, db: sqlite3.Connection) -> None:
        """Switch to WAL, waiting out the cold-start lock storm instead of failing.

        ``PRAGMA journal_mode = WAL`` takes a brief exclusive lock to change the
        mode and does **not** honour ``busy_timeout``. When several fresh
        processes open a brand-new database at once (the ``QA-4`` cold-start case)
        one can get ``SQLITE_BUSY`` and lose its write. Retry within a bounded
        budget with jittered backoff: the first opener switches the file — a
        persistent change — after which the pragma is an immediate no-op for every
        other connection, so the retries converge quickly. Only genuine, sustained
        contention past the budget still raises, never a wrong journal mode.
        """
        deadline = time.monotonic() + self._WAL_SWITCH_BUDGET_SECONDS
        delay = 0.005
        while True:
            try:
                row = db.execute("PRAGMA journal_mode = WAL").fetchone()
            except sqlite3.OperationalError:
                row = None
            if row is not None and str(row[0]).lower() == "wal":
                return
            if time.monotonic() >= deadline:
                raise sqlite3.OperationalError(
                    "could not switch the Themis job database to WAL journal mode "
                    "under concurrent cold-start access"
                )
            time.sleep(delay + secrets.randbelow(5) / 1000.0)
            delay = min(delay * 2, 0.1)

    @contextmanager
    def _reading(self) -> Iterator[sqlite3.Connection]:
        """Run one read and always close the handle.

        ``with sqlite3.connect(...)`` manages a *transaction*, not the
        connection: using it alone leaks the handle, and in WAL mode a leaked
        reader also keeps the write-ahead log from ever being checkpointed away.
        """
        db = self._connect()
        try:
            yield db
        finally:
            db.close()

    @contextmanager
    def _transaction(self, *, immediate: bool = False) -> Iterator[sqlite3.Connection]:
        """Run one write transaction, committing on success and closing always."""
        db = self._connect()
        try:
            if immediate:
                db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def _validate_path(self) -> None:
        if self.path.is_symlink() or (self.path.exists() and not self.path.is_file()):
            raise OSError("Themis job database must be a regular non-symlink file")


_MANIFEST_COLUMN = (
    "TEXT CHECK (manifest_sha256 IS NULL OR "
    "(length(manifest_sha256) = 64 AND manifest_sha256 NOT GLOB '*[^0-9a-f]*'))"
)

#: Version 4 (API-3, TOOLS-4.3): how the engine runs, and how far the attempt got.
_V4_COLUMNS = (
    ("engine_profile", "TEXT"),
    ("timeout_seconds", "INTEGER"),
    ("checkpoint", "TEXT CHECK (checkpoint IS NULL OR checkpoint IN ('checking', 'scanning'))"),
)

_CREATE_JOBS_V4 = f"""
CREATE TABLE themis_jobs (
    job_id TEXT PRIMARY KEY,
    idempotency_key TEXT,
    manifest_sha256 {_MANIFEST_COLUMN},
    scanner TEXT NOT NULL,
    target TEXT NOT NULL,
    target_kind TEXT NOT NULL,
    scope_path TEXT NOT NULL,
    authorized INTEGER NOT NULL CHECK (authorized IN (0, 1)),
    state TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 1,
    available_at TEXT NOT NULL,
    worker_id TEXT,
    lease_expires_at TEXT,
    heartbeat_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT,
    result_json TEXT,
    error TEXT,
    cancel_requested INTEGER NOT NULL DEFAULT 0
        CHECK (cancel_requested IN (0, 1)),
    {", ".join(" ".join(column) for column in _V4_COLUMNS)}
)
"""

_INDEXES_V2_STATEMENTS = (
    "CREATE INDEX IF NOT EXISTS idx_themis_jobs_state_created ON themis_jobs(state, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_themis_jobs_claim ON themis_jobs(state, available_at)",
    """CREATE UNIQUE INDEX IF NOT EXISTS idx_themis_jobs_idempotency
       ON themis_jobs(idempotency_key) WHERE idempotency_key IS NOT NULL""",
)

#: Version 5 (VAL-1): recurring scans, kept beside the jobs they create.
_CREATE_SCHEDULES_V5 = """
CREATE TABLE IF NOT EXISTS themis_schedules (
    schedule_id TEXT PRIMARY KEY,
    scope_path TEXT NOT NULL,
    document_json TEXT NOT NULL,
    last_run INTEGER
)
"""

_TABLES = frozenset({"themis_jobs", "themis_schedules"})

_SCHEDULE_COLUMNS = frozenset({"schedule_id", "scope_path", "document_json", "last_run"})

_SCHEMA_V4_STATEMENTS = (_CREATE_JOBS_V4, *_INDEXES_V2_STATEMENTS)

_JOB_COLUMNS = frozenset(
    {
        "job_id",
        "idempotency_key",
        "manifest_sha256",
        "scanner",
        "target",
        "target_kind",
        "scope_path",
        "authorized",
        "state",
        "attempts",
        "max_attempts",
        "available_at",
        "worker_id",
        "lease_expires_at",
        "heartbeat_at",
        "created_at",
        "updated_at",
        "started_at",
        "finished_at",
        "result_json",
        "error",
        "cancel_requested",
        *(name for name, _ in _V4_COLUMNS),
    }
)


def is_native_layout(tables: set[str]) -> bool:
    """Whether these tables are an empty, older or current native database."""
    return not tables or {"themis_jobs"} <= tables <= _TABLES


def _same_file(first: Path, second: Path) -> bool:
    """Return whether two existing paths identify the same file."""
    if not first.exists() or not second.exists():
        return False
    return first.samefile(second)


def _open_verified_job_database(
    path: Path,
) -> tuple[sqlite3.Connection, ThemisBackupInfo]:
    """Open one current jobs database read-only and verify its physical file."""
    if path.is_symlink() or not path.is_file():
        raise JobStoreError("Themis backup must be an existing regular non-symlink file")
    resolved = path.resolve()
    try:
        connection = sqlite3.connect(resolved.as_uri() + "?mode=ro", uri=True)
    except sqlite3.Error as exc:
        raise JobStoreError("Themis backup is not a readable SQLite database") from exc
    try:
        version = int(connection.execute("PRAGMA user_version").fetchone()[0])
        if version != SCHEMA_VERSION:
            raise SchemaVersionError(
                f"Themis backup schema must be {SCHEMA_VERSION}, found {version}"
            )
        tables = {
            str(row[0])
            for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")
            if not str(row[0]).startswith("sqlite_")
        }
        if tables != _TABLES:
            raise JobStoreError("Themis backup has an unexpected table layout")
        columns = {str(row[1]) for row in connection.execute("PRAGMA table_info(themis_jobs)")}
        if columns != _JOB_COLUMNS:
            raise JobStoreError("Themis backup has an unexpected job schema")
        columns = {str(row[1]) for row in connection.execute("PRAGMA table_info(themis_schedules)")}
        if columns != _SCHEDULE_COLUMNS:
            raise JobStoreError("Themis backup has an unexpected schedule schema")
        integrity = connection.execute("PRAGMA integrity_check").fetchall()
        if integrity != [("ok",)]:
            raise JobStoreError("Themis backup failed SQLite integrity_check")
        if connection.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise JobStoreError("Themis backup failed SQLite foreign_key_check")
        job_count = int(connection.execute("SELECT COUNT(*) FROM themis_jobs").fetchone()[0])
        size_bytes = resolved.stat().st_size
        with resolved.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        return (
            connection,
            ThemisBackupInfo(
                schema_version=version,
                job_count=job_count,
                size_bytes=size_bytes,
                sha256=digest,
            ),
        )
    except sqlite3.Error as exc:
        connection.close()
        raise JobStoreError("Themis backup is corrupt or has an invalid schema") from exc
    except BaseException:
        connection.close()
        raise


def _execute_schema_statements(db: sqlite3.Connection, statements: tuple[str, ...]) -> None:
    """Execute DDL without the implicit commit performed by ``executescript``."""
    for statement in statements:
        db.execute(statement)


#: An absolute path in an error message tells a caller how the server is laid
#: out. Matches POSIX and Windows roots but never the ``//host/path`` part of a
#: URL, which ``redact_url`` has already handled.
_ABSOLUTE_PATH = re.compile(r"(?<![\w:/\\])(?:[A-Za-z]:)?[/\\](?:[\w.\-]+[/\\])+[\w.\-]*")


def redact_error(text: str) -> str:
    """Return persisted error text without secrets or server filesystem layout."""
    value = _ABSOLUTE_PATH.sub(_replace_path, redact_text(text))
    return value[:2_000]


def _replace_path(match: re.Match[str]) -> str:
    raw = match.group(0).rstrip("/\\")
    name = re.split(r"[/\\]", raw)[-1]
    return f"[path]/{name}" if name else "[path]"


def _validated_worker_id(worker_id: str | None) -> str:
    if worker_id is None:
        return generate_worker_id()
    if not WORKER_ID_PATTERN.fullmatch(worker_id):
        raise ValueError(
            "worker_id must be 1-64 characters of letters, digits, '_', '.', ':' or '-'"
        )
    return worker_id


@dataclass
class _JobCancellation(Cancellation):
    """Cooperative cancellation: operator intent, or a lease this worker lost."""

    store: ThemisJobStore
    job_id: str
    lease_lost: threading.Event = field(default_factory=threading.Event)
    shutdown: Cancellation = field(default_factory=NeverCancelled)

    def is_cancelled(self) -> bool:
        return (
            self.shutdown.is_cancelled()
            or self.lease_lost.is_set()
            or self.store.cancellation_requested(self.job_id)
        )


class _Heartbeat:
    """Renew a lease in the background for as long as a job is being executed."""

    def __init__(
        self,
        store: ThemisJobStore,
        job_id: str,
        worker_id: str,
        cancellation: _JobCancellation,
        interval: float,
    ) -> None:
        self._store = store
        self._job_id = job_id
        self._worker_id = worker_id
        self._cancellation = cancellation
        self._interval = max(0.05, interval)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="themis-heartbeat", daemon=True)

    def __enter__(self) -> _Heartbeat:
        self._thread.start()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self._stop.set()
        self._thread.join(timeout=5.0)

    def _run(self) -> None:
        while not self._stop.wait(self._interval):
            try:
                self._store.heartbeat(self._job_id, self._worker_id)
            except LeaseLostError:
                # Another worker owns this job now. Stop the local execution
                # instead of racing it to the same terminal transition.
                self._cancellation.lease_lost.set()
                return
            except (sqlite3.Error, OSError, JobStoreError):
                # A transient database problem must not kill the scan; the
                # lease simply expires if it keeps failing.
                continue


@dataclass(frozen=True)
class ThemisWorker:
    """Claim and execute one durable job through the canonical application service."""

    store: ThemisJobStore
    application: ThemisApplicationService = field(default_factory=ThemisApplicationService)
    live_scans: bool | None = None
    worker_id: str = field(default_factory=generate_worker_id)
    heartbeat_seconds: float = DEFAULT_HEARTBEAT_SECONDS
    observability: Observability = field(default_factory=Observability)
    manifest_authorizer: ManifestAuthorizer | None = None
    max_concurrent_jobs: int = 1
    clock: Callable[[], datetime] = field(default=_utcnow, repr=False)
    #: Fail-closed engine preflight (TOOLS-4.1); None uses the real host inspection.
    engine_preflight: EnginePreflight | None = None
    #: Signed run evidence (TOOLS-4.5): when both are set, every executed attempt writes an
    #: immutable ``olympus.engine-run-evidence`` manifest at the canonical per-attempt path.
    evidence_dir: Path | None = None
    evidence_signer: Signer | None = None
    #: Public worker entry points enable this for live execution. Keeping the
    #: policy explicit lets offline/in-process test harnesses run synthetic
    #: unmanifested adapters without pretending they produced real evidence.
    require_signed_evidence: bool = False

    def __post_init__(self) -> None:
        _validated_worker_id(self.worker_id)
        _validated_concurrency_limit(self.max_concurrent_jobs)
        if (self.evidence_dir is None) != (self.evidence_signer is None):
            raise ValueError("evidence_dir and evidence_signer must be configured together")
        if self.evidence_dir is not None and self.evidence_dir.is_symlink():
            raise ValueError("evidence_dir must not be a symlink")

    def run_next(
        self,
        *,
        audit_path: Path | None = None,
        cancellation: Cancellation | None = None,
    ) -> ThemisJob | None:
        """Claim one job, execute it under a renewed lease, and record its outcome."""
        shutdown = cancellation or NeverCancelled()
        if shutdown.is_cancelled():
            return None
        job = self.store.claim_next(self.worker_id, max_concurrent_jobs=self.max_concurrent_jobs)
        if job is None:
            return None
        started_at = time.monotonic()
        correlation = Correlation(job_id=job.job_id)
        with self.observability.span("themis.job", correlation):
            if shutdown.is_cancelled() or self.store.cancellation_requested(job.job_id):
                settled = self._settle(job.job_id, JobState.CANCELLED)
                return self._observed(job.scanner, settled, started_at)
            record = self.store.execution_record(job.job_id)
            job_cancellation = _JobCancellation(self.store, job.job_id, shutdown=shutdown)
            # Set when the preflight tolerated a missing *optional* engine: the run proceeds
            # degraded and its outcome is persisted ``partial`` (exit 5), never clean.
            degraded_reason: str | None = None
            try:
                execute_live = live_enabled() if self.live_scans is None else self.live_scans
                if execute_live and record.manifest_sha256 is None:
                    from olympus.engagements.manifest import ManifestAuthorizationError

                    authorization_error = ManifestAuthorizationError(
                        "live worker execution requires a signed manifest bound to the job"
                    )
                    self._audit_manifest_authorization(
                        record,
                        audit_path,
                        outcome="refused",
                        error_type=type(authorization_error).__name__,
                    )
                    raise authorization_error
                if record.manifest_sha256 is not None:
                    try:
                        if self.manifest_authorizer is None:
                            from olympus.engagements.manifest import ManifestAuthorizationError

                            raise ManifestAuthorizationError(
                                "signed manifest bound to job cannot be revalidated by this worker"
                            )
                        # Revalidate against the signed manifest's risk ceiling too:
                        # an intrusive scanner runs only under a manifest that
                        # explicitly permits that class (SEC-G).
                        scanner_profile = activity_profile(record.scanner)
                        self.manifest_authorizer.authorize(
                            manifest_sha256=record.manifest_sha256,
                            target=record.target,
                            technique=record.scanner,
                            now=self.clock(),
                            risk=scanner_profile.risk if scanner_profile is not None else None,
                        )
                    except BaseException as exc:
                        self._audit_manifest_authorization(
                            record,
                            audit_path,
                            outcome="refused",
                            error_type=type(exc).__name__,
                        )
                        raise
                    self._audit_manifest_authorization(
                        record,
                        audit_path,
                        outcome="authorized",
                    )
                if execute_live:
                    # Fail-closed engine preflight (TOOLS-4.1): a live job must not reach the
                    # target when a required engine is missing/unusable. Runs after manifest
                    # authorization and before any resolution or network I/O.
                    degraded_reason = self._enforce_engine_preflight(record, audit_path)
                    if self.require_signed_evidence and (
                        self.evidence_dir is None or self.evidence_signer is None
                    ):
                        self._audit_evidence_requirement(record, audit_path)
                        raise EvidenceError(
                            "live worker execution requires immutable signed evidence; "
                            "configure evidence_dir and OLYMPUS_EVIDENCE_SIGNING_KEY_FILE"
                        )
                # Signed run evidence (TOOLS-4.5): the engine emits it, not the interface, so a
                # job executed by the worker is as provable as one from ``themis run --evidence``.
                evidence_path = (
                    attempt_evidence_path(self.evidence_dir, record.job_id, record.attempts)
                    if self.evidence_dir is not None and self.evidence_signer is not None
                    else None
                )
                with _Heartbeat(
                    self.store, job.job_id, self.worker_id, job_cancellation, self.heartbeat_seconds
                ):
                    self.store.record_scanning(job.job_id, self.worker_id)
                    result = self.application.run(
                        ThemisRunRequest(
                            scanner=record.scanner,
                            target=record.target,
                            target_kind=record.target_kind,
                            scope_path=record.scope_path,
                            authorized=record.authorized,
                            live_enabled=execute_live,
                            job_id=record.job_id,
                            manifest_sha256=record.manifest_sha256,
                            audit_path=audit_path,
                            cancellation=job_cancellation,
                            timeout_seconds=record.timeout_seconds,
                            engine_profile=record.engine_profile,
                            evidence_path=evidence_path,
                            evidence_signer=self.evidence_signer if evidence_path else None,
                        )
                    )
            except BaseException as exc:
                settled = (
                    self._settle(job.job_id, JobState.CANCELLED)
                    if shutdown.is_cancelled()
                    else self._record_exception(job.job_id, exc)
                )
                return self._observed(job.scanner, settled, started_at)
            if job_cancellation.is_cancelled():
                settled = self._settle(job.job_id, JobState.CANCELLED)
                return self._observed(job.scanner, settled, started_at)
            state, error = classify_result(result)
            if (
                degraded_reason is not None
                and state is JobState.SUCCEEDED
                and result.state is ExecutionState.LIVE
            ):
                # The scan completed, but a missing optional engine means coverage is
                # incomplete: downgrade to a persisted partial result (exit 5), never a
                # clean success, carrying the degraded reason the audit already recorded.
                result = replace(result, partial=True, partial_reason=degraded_reason)
                state, error = JobState.PARTIAL, degraded_reason
            settled = self._settle(job.job_id, state, result=result.to_dict(), error=error)
            return self._observed(job.scanner, settled, started_at)

    def _engine_preflight_verdict(self, scanner: str) -> PreflightVerdict:
        """Resolve the fail-closed engine verdict, via the injected port or the real host."""
        if self.engine_preflight is not None:
            return self.engine_preflight(scanner)
        from olympus.engines.host import system_environment
        from olympus.engines.preflight import preflight_for_scanner

        return preflight_for_scanner(system_environment(), scanner)

    @staticmethod
    def _audit_evidence_requirement(record: JobExecution, audit_path: Path | None) -> None:
        """Record the explicit integrity refusal without copying key material."""
        if audit_path is None:
            return
        append_structured_audit(
            audit_path,
            StructuredAuditRecord(
                timestamp=datetime.now(UTC).isoformat(),
                execution_id=record.job_id,
                action="themis.signed-evidence",
                outcome="refused",
                target=record.target,
                metadata={
                    "job_id": record.job_id,
                    "scanner": record.scanner,
                    "reason": "signer-not-configured",
                },
            ),
        )

    def _enforce_engine_preflight(
        self, record: JobExecution, audit_path: Path | None
    ) -> str | None:
        """Gate a live job on the shared fail-closed engine verdict (TOOLS-4.1).

        A verdict with **blocking** engines refuses the job (``FAILED``, exit 8): the scan
        never launches and the audit records the refusal. A verdict that is only
        **degraded** — an *optional* engine tolerated as missing — lets the job proceed,
        records a ``degraded`` audit motivation, and returns the reason so the outcome is
        persisted ``partial`` (exit 5) instead of a clean success. A clean verdict (no gap)
        returns ``None`` and the run proceeds normally.
        """
        verdict = self._engine_preflight_verdict(record.scanner)
        if verdict.ok:
            return None
        outcome = "refused" if verdict.blocking else "degraded"
        if audit_path is not None:
            metadata = {"job_id": record.job_id, **verdict.audit_metadata()}
            append_structured_audit(
                audit_path,
                StructuredAuditRecord(
                    timestamp=datetime.now(UTC).isoformat(),
                    execution_id=record.job_id,
                    action="themis.engine-preflight",
                    outcome=outcome,
                    target=record.target,
                    metadata=metadata,
                ),
            )
        if verdict.blocking:
            blocking = ", ".join(
                f"{status.name} ({status.state.value})" for status in verdict.blocking
            )
            raise EnginePreflightError(f"required engine not ready: {blocking}")
        degraded = ", ".join(f"{status.name} ({status.state.value})" for status in verdict.degraded)
        return f"optional engine unavailable, coverage reduced: {degraded}"

    @staticmethod
    def _audit_manifest_authorization(
        record: JobExecution,
        audit_path: Path | None,
        *,
        outcome: str,
        error_type: str | None = None,
    ) -> None:
        """Record manifest revalidation without copying the signed document."""
        if audit_path is None:
            return
        metadata: dict[str, object] = {
            "job_id": record.job_id,
            "scanner": record.scanner,
        }
        if record.manifest_sha256 is not None:
            metadata["manifest_sha256"] = record.manifest_sha256
        if error_type is not None:
            metadata["error_type"] = error_type
        append_structured_audit(
            audit_path,
            StructuredAuditRecord(
                timestamp=datetime.now(UTC).isoformat(),
                execution_id=record.job_id,
                action="themis.manifest-authorization",
                outcome=outcome,
                target=record.target,
                metadata=metadata,
            ),
        )

    def _observed(self, scanner: str, job: ThemisJob, started_at: float) -> ThemisJob:
        self.observability.job_finished(
            "themis", scanner, job.state.value, time.monotonic() - started_at
        )
        return job

    def _record_exception(self, job_id: str, exc: BaseException) -> ThemisJob:
        if self.store.cancellation_requested(job_id) or isinstance(exc, CancellationRequested):
            return self._settle(job_id, JobState.CANCELLED)
        return self._settle(job_id, classify_exception(exc), error=f"{type(exc).__name__}: {exc}")

    def _settle(
        self,
        job_id: str,
        state: JobState,
        *,
        result: dict[str, object] | None = None,
        error: str | None = None,
    ) -> ThemisJob:
        """Record the outcome, unless this worker no longer owns the job.

        Losing a lease mid-scan means another worker has taken the job over.
        Overwriting its state from here would undo that recovery, so the job is
        reported exactly as its current owner left it.
        """
        try:
            return self.store.complete(
                job_id, worker_id=self.worker_id, state=state, result=result, error=error
            )
        except LeaseLostError:
            return self.store.get(job_id)


def classify_result(result: ScanResult) -> tuple[JobState, str | None]:
    """Map one scan outcome onto a job state that means exactly one thing."""
    if result.state is ExecutionState.LIVE and result.partial:
        return JobState.PARTIAL, result.partial_reason
    if result.state in {ExecutionState.LIVE, ExecutionState.SIMULATION}:
        return JobState.SUCCEEDED, None
    if result.state in {ExecutionState.UNAVAILABLE, ExecutionState.DISABLED}:
        return JobState.PARTIAL, result.error
    termination = result.termination
    if termination is not None and termination.cause is TerminationCause.TIMEOUT:
        return JobState.TIMED_OUT, result.error
    return JobState.FAILED, result.error


def classify_exception(exc: BaseException) -> JobState:
    """Map a worker exception onto a job state, keeping policy refusals distinct."""
    from olympus.core.execution import AuthorizationRequiredError
    from olympus.engagements.manifest import (
        ManifestAuthorizationError,
        ManifestVerificationError,
    )
    from olympus.engagements.store import EngagementStoreError
    from olympus.themis.base import NotAuthorizedError
    from olympus.themis.scope import OutOfScopeError, SsrfBlockedError, TargetValidationError

    if isinstance(
        exc,
        NotAuthorizedError
        | AuthorizationRequiredError
        | OutOfScopeError
        | SsrfBlockedError
        | TargetValidationError
        | ManifestAuthorizationError
        | ManifestVerificationError
        | EngagementStoreError,
    ):
        return JobState.POLICY_DENIED
    if isinstance(exc, TimeoutError):
        return JobState.TIMED_OUT
    return JobState.FAILED


def _job(row: sqlite3.Row) -> ThemisJob:
    return ThemisJob(
        job_id=row["job_id"],
        idempotency_key=row["idempotency_key"],
        manifest_sha256=row["manifest_sha256"],
        scanner=row["scanner"],
        # The stored target is what a scanner is run against; the published one
        # never carries a credential someone put in a URL query.
        target=redact_url(row["target"]),
        target_kind=row["target_kind"],
        scope_name=Path(row["scope_path"]).name or "scope",
        state=row["state"],
        authorized=bool(row["authorized"]),
        attempts=int(row["attempts"]),
        max_attempts=int(row["max_attempts"]),
        engine_profile=row["engine_profile"],
        timeout_seconds=row["timeout_seconds"],
        checkpoint=row["checkpoint"],
        worker_id=row["worker_id"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
        available_at=row["available_at"],
        started_at=row["started_at"],
        finished_at=row["finished_at"],
        lease_expires_at=row["lease_expires_at"],
        heartbeat_at=row["heartbeat_at"],
        result=json.loads(row["result_json"]) if row["result_json"] else None,
        error=row["error"],
    )
