"""Scans that repeat, run by the same Execution Engine as any other job (``VAL-1``).

A schedule is built from jobs somebody already authorized and submitted: it repeats their
exact target, scope, engines and signed manifest, and cannot widen any of them. It holds no
execution logic. When a run is due, the worker submits ordinary jobs, which then pass the
same scope, manifest, preflight and evidence checks as the first time.

Safe defaults:

* every schedule has an end;
* a run missed while no worker was active is skipped after :data:`MAX_DELAY`, and missed runs
  are never made up for one after the other;
* a run does not start while the previous one is still queued or running;
* a refusal by a policy (an expired or revoked manifest, a changed scope) pauses the schedule.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal, Self
from uuid import uuid4

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

from olympus.core.i18n import msg
from olympus.core.models import Asset, Finding, OlympusModel
from olympus.themis.jobs import (
    ACTIVE_STATES,
    JobState,
    QueueFullError,
    ThemisJob,
    ThemisJobStore,
)
from olympus.vulcan.comparative import ComparativeReport, build_comparative_report

#: How late a run may still start. Later than this, it could fall outside the hours agreed.
MAX_DELAY = timedelta(hours=6)
MAX_STEPS = 10
MAX_EVERY_HOURS = 24 * 366
MAX_DURATION = timedelta(days=366)
MAX_SCHEDULES = 200
#: Runs compared with each other; older ones stay in the job list.
COMPARED_RUNS = 20


class ScheduleStep(BaseModel):
    """One engine of a run, configured as in the job it was taken from."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    scanner: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,63}$")
    engine_profile: str | None = Field(default=None, pattern=r"^[a-z0-9][a-z0-9-]{0,31}$")
    timeout_seconds: int | None = Field(default=None, ge=1, le=3_600)


class ScanSchedule(OlympusModel):
    """A versioned, bounded recurrence of one authorized assessment."""

    schema_name: Literal["olympus.scan-schedule"] = "olympus.scan-schedule"
    schema_version: Literal["1.0.0"] = "1.0.0"
    schedule_id: str = Field(pattern=r"^SCHED-[A-F0-9]{32}$")
    name: str = Field(min_length=1, max_length=80, pattern=r"^[^\x00-\x1f\x7f]+$")
    target: str = Field(min_length=1, max_length=2_048)
    target_kind: Literal["host", "domain", "url"]
    scope_name: str = Field(min_length=1, max_length=255)
    manifest_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    steps: tuple[ScheduleStep, ...] = Field(min_length=1, max_length=MAX_STEPS)
    max_attempts: int = Field(default=1, ge=1, le=10)
    every_hours: int = Field(ge=1, le=MAX_EVERY_HOURS)
    starts_at: AwareDatetime
    ends_at: AwareDatetime
    created_at: AwareDatetime
    enabled: bool = True
    paused_reason: str | None = Field(default=None, max_length=200)

    @model_validator(mode="after")
    def _bounded(self) -> Self:
        if self.ends_at <= self.starts_at:
            raise ValueError("a schedule must end after it starts")
        if self.ends_at - self.starts_at > MAX_DURATION:
            raise ValueError("a schedule may last at most one year; create a new one to continue")
        return self

    def run_at(self, number: int) -> datetime:
        return self.starts_at + timedelta(hours=self.every_hours * number)

    def due_run(self, now: datetime) -> int | None:
        """The number of the run that may start now, or ``None``."""
        if not self.enabled or not self.starts_at <= now < self.ends_at:
            return None
        number = (now - self.starts_at) // timedelta(hours=self.every_hours)
        return number if now - self.run_at(number) <= MAX_DELAY else None

    def next_run(self, now: datetime) -> datetime | None:
        """When the next run is planned, or ``None`` when paused or ended."""
        if not self.enabled:
            return None
        if now < self.starts_at:
            return self.starts_at
        number = (now - self.starts_at) // timedelta(hours=self.every_hours) + 1
        moment = self.run_at(number)
        return moment if moment < self.ends_at else None


class ScanScheduleList(OlympusModel):
    schema_name: Literal["olympus.scan-schedule-list"] = "olympus.scan-schedule-list"
    schema_version: Literal["1.0.0"] = "1.0.0"
    count: int = Field(ge=0)
    schedules: list[ScanSchedule]


class ScheduleRun(BaseModel):
    """The jobs of one run."""

    model_config = ConfigDict(extra="forbid")

    number: int = Field(ge=0)
    planned_at: AwareDatetime
    jobs: list[ThemisJob]

    @property
    def complete(self) -> bool:
        """Whether every engine covered everything, so that absence means something."""
        return all(job.state is JobState.SUCCEEDED for job in self.jobs)


class ScheduleStore:
    """Schedules kept beside the jobs they create, in the same database and backup."""

    def __init__(self, jobs: ThemisJobStore) -> None:
        self.jobs = jobs

    def create(
        self,
        job_ids: Sequence[str],
        *,
        name: str,
        every_hours: int,
        ends_at: datetime,
        starts_at: datetime | None = None,
        now: datetime | None = None,
    ) -> ScanSchedule:
        """Repeat the given jobs, which must share target, scope and manifest."""
        moment = now or datetime.now(UTC)
        if not job_ids or len(set(job_ids)) != len(job_ids):
            raise ValueError(msg("choose one or more different jobs to repeat"))
        if len(job_ids) > MAX_STEPS:
            raise ValueError(msg("a schedule repeats at most %(limit)s jobs", limit=MAX_STEPS))
        jobs = [self.jobs.get(job_id) for job_id in job_ids]
        records = [self.jobs.execution_record(job_id) for job_id in job_ids]
        if any(not job.authorized for job in jobs):
            raise ValueError(msg("only an authorized job can be repeated"))
        same = {
            (item.target, item.target_kind, item.scope_path, job.manifest_sha256)
            for item, job in zip(records, jobs, strict=True)
        }
        if len(same) != 1:
            raise ValueError(msg("the jobs must have the same target, scope and signed manifest"))
        first = jobs[0]
        start = starts_at or moment + timedelta(hours=every_hours)
        if start < moment - timedelta(minutes=5):
            raise ValueError(msg("a schedule cannot start in the past"))
        schedule = ScanSchedule(
            schedule_id=f"SCHED-{uuid4().hex.upper()}",
            name=name.strip(),
            target=first.target,
            target_kind=first.target_kind,
            scope_name=first.scope_name,
            manifest_sha256=first.manifest_sha256,
            steps=tuple(
                ScheduleStep(
                    scanner=job.scanner,
                    engine_profile=job.engine_profile,
                    timeout_seconds=job.timeout_seconds,
                )
                for job in jobs
            ),
            max_attempts=max(job.max_attempts for job in jobs),
            every_hours=every_hours,
            starts_at=start,
            ends_at=ends_at,
            created_at=moment,
        )
        with self.jobs._transaction(immediate=True) as db:
            if db.execute("SELECT COUNT(*) FROM themis_schedules").fetchone()[0] >= MAX_SCHEDULES:
                raise ValueError(
                    msg("at most %(limit)s schedules can be kept; delete one", limit=MAX_SCHEDULES)
                )
            db.execute(
                "INSERT INTO themis_schedules (schedule_id, scope_path, document_json) "
                "VALUES (?, ?, ?)",
                (schedule.schedule_id, str(records[0].scope_path), schedule.model_dump_json()),
            )
        return schedule

    def _rows(self) -> list[sqlite3.Row]:
        self.jobs.initialize()
        with self.jobs._reading() as db:
            return db.execute("SELECT * FROM themis_schedules ORDER BY rowid").fetchall()

    def all(self) -> ScanScheduleList:
        found = [ScanSchedule.model_validate_json(row["document_json"]) for row in self._rows()]
        return ScanScheduleList(count=len(found), schedules=found)

    def get(self, schedule_id: str) -> ScanSchedule:
        for row in self._rows():
            if row["schedule_id"] == schedule_id:
                return ScanSchedule.model_validate_json(row["document_json"])
        raise KeyError(f"unknown schedule: {schedule_id}")

    def set_enabled(
        self, schedule_id: str, enabled: bool, *, reason: str | None = None
    ) -> ScanSchedule:
        """Pause or resume. Resuming never starts a run that was missed long ago."""
        changed = self.get(schedule_id).model_copy(
            update={"enabled": enabled, "paused_reason": None if enabled else reason}
        )
        with self.jobs._transaction(immediate=True) as db:
            db.execute(
                "UPDATE themis_schedules SET document_json = ? WHERE schedule_id = ?",
                (changed.model_dump_json(), schedule_id),
            )
        return changed

    def delete(self, schedule_id: str) -> None:
        """Forget the schedule. Its jobs and their evidence stay."""
        with self.jobs._transaction(immediate=True) as db:
            if not db.execute(
                "DELETE FROM themis_schedules WHERE schedule_id = ?", (schedule_id,)
            ).rowcount:
                raise KeyError(f"unknown schedule: {schedule_id}")

    def runs(self, schedule: ScanSchedule, *, limit: int = COMPARED_RUNS) -> list[ScheduleRun]:
        """The latest runs, oldest first."""
        jobs: dict[int, list[ThemisJob]] = {}
        for job in self.jobs.with_key_prefix(
            f"{schedule.schedule_id}:", limit=(limit + 1) * len(schedule.steps)
        ):
            jobs.setdefault(int(str(job.idempotency_key).split(":")[1]), []).append(job)
        return [
            ScheduleRun(
                number=number,
                planned_at=schedule.run_at(number),
                jobs=sorted(jobs[number], key=lambda job: str(job.idempotency_key)),
            )
            for number in sorted(jobs)[-limit:]
        ]

    def submit_due(self, now: datetime | None = None) -> list[ThemisJob]:
        """Submit the jobs of every run that is due. Safe with several workers at once."""
        moment = now or datetime.now(UTC)
        created: list[ThemisJob] = []
        for row in self._rows():
            schedule = ScanSchedule.model_validate_json(row["document_json"])
            number = schedule.due_run(moment)
            if number is None or (row["last_run"] is not None and row["last_run"] >= number):
                continue
            previous = next(
                (run for run in reversed(self.runs(schedule, limit=2)) if run.number < number),
                None,
            )
            if previous is not None:
                states = {job.state for job in previous.jobs}
                if JobState.POLICY_DENIED in states:
                    self.set_enabled(schedule.schedule_id, False, reason=PAUSED_BY_POLICY)
                    continue
                if states & ACTIVE_STATES:
                    continue
            try:
                for index, step in enumerate(schedule.steps):
                    created.append(
                        self.jobs.submit(
                            scanner=step.scanner,
                            target=schedule.target,
                            target_kind=schedule.target_kind,
                            scope_path=Path(row["scope_path"]),
                            authorized=True,
                            manifest_sha256=schedule.manifest_sha256,
                            # The key makes a run unique, whichever worker gets here first.
                            idempotency_key=f"{schedule.schedule_id}:{number}:{index}",
                            max_attempts=schedule.max_attempts,
                            engine_profile=step.engine_profile,
                            timeout_seconds=step.timeout_seconds,
                        )
                    )
            except QueueFullError:
                # The jobs already submitted keep their keys; the rest follow at the next poll.
                continue
            except ValueError:
                self.set_enabled(schedule.schedule_id, False, reason=PAUSED_BY_CHANGE)
                continue
            with self.jobs._transaction(immediate=True) as db:
                db.execute(
                    "UPDATE themis_schedules SET last_run = ? "
                    "WHERE schedule_id = ? AND COALESCE(last_run, -1) < ?",
                    (number, schedule.schedule_id, number),
                )
        return created


PAUSED_BY_POLICY = msg(
    "The last run was refused by an authorization or scope check. Renew the authorization and "
    "create a new schedule."
)
PAUSED_BY_CHANGE = msg(
    "An engine or its settings are no longer accepted. Create a new schedule from a new job."
)


def run_results(run: ScheduleRun) -> tuple[list[Asset], list[Finding]]:
    """What every engine of a run recorded."""
    assets: list[Asset] = []
    findings: list[Finding] = []
    for job in run.jobs:
        result = job.result or {}
        recorded_assets, recorded = result.get("assets", []), result.get("findings", [])
        if not isinstance(recorded_assets, list) or not isinstance(recorded, list):
            raise ValueError(f"the recorded result of {job.job_id} has an unexpected shape")
        assets += [Asset.model_validate(item) for item in recorded_assets]
        findings += [Finding.model_validate(item) for item in recorded]
    return assets, findings


def compare_runs(schedule: ScanSchedule, runs: Sequence[ScheduleRun]) -> ComparativeReport | None:
    """What changed over the complete runs, or ``None`` with fewer than two.

    A run with partial coverage is left out: a finding it did not see is not a resolved one.
    """
    complete = [run for run in runs if run.complete and len(run.jobs) == len(schedule.steps)]
    if len(complete) < 2:
        return None
    results = [run_results(run) for run in complete]
    return build_comparative_report(
        snapshots=[
            (f"{run.planned_at:%Y-%m-%d %H:%M} UTC", findings)
            for run, (_, findings) in zip(complete, results, strict=True)
        ],
        asset_baseline=results[-2][0],
        asset_current=results[-1][0],
    )
