"""Recurring scans: due runs, safe defaults, comparison and the three interfaces (``VAL-1``)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from olympus.cli import app as cli
from olympus.core.enums import Severity, Source
from olympus.core.models import Finding
from olympus.themis.api import ApiSettings, create_app
from olympus.themis.identity import SCOPES
from olympus.themis.jobs import JobState, ThemisJob, ThemisJobStore
from olympus.themis.schedules import ScheduleStore, compare_runs
from olympus.themis.web import create_web_app

NOW = datetime(2026, 12, 1, 8, 0, tzinfo=UTC)
DAY = timedelta(days=1)
API_KEY = "s" * 32
runner = CliRunner()


def _scope(tmp_path: Path) -> Path:
    path = tmp_path / "scope.json"
    path.write_text(
        json.dumps(
            {
                "schema_name": "olympus.themis-scope",
                "schema_version": "1.0.0",
                "allowed_hosts": ["127.0.0.1"],
                "allowed_cidrs": ["127.0.0.0/8"],
            }
        ),
        encoding="utf-8",
    )
    return path


def _job(store: ThemisJobStore, scope: Path, scanner: str = "nmap", **extra: Any) -> str:
    return store.submit(
        scanner=scanner,
        target=extra.pop("target", "127.0.0.1"),
        target_kind="host",
        scope_path=scope,
        authorized=True,
        **extra,
    ).job_id


def _finish(
    store: ThemisJobStore,
    job: ThemisJob,
    titles: tuple[str, ...] = (),
    state: JobState = JobState.SUCCEEDED,
) -> None:
    """Record what a worker would; the comparison reads only the stored result."""
    findings = [
        Finding(
            title=title, severity=Severity.MEDIUM, source=Source.THEMIS, asset_id="AST-1"
        ).model_dump(mode="json")
        for title in titles
    ]
    with store._transaction() as db:
        db.execute(
            "UPDATE themis_jobs SET state = ?, result_json = ? WHERE job_id = ?",
            (state.value, json.dumps({"findings": findings, "assets": []}), job.job_id),
        )


@pytest.fixture
def store(tmp_path: Path) -> ThemisJobStore:
    found = ThemisJobStore(tmp_path / "jobs.sqlite3")
    found.initialize()
    return found


@pytest.fixture
def scope(tmp_path: Path) -> Path:
    return _scope(tmp_path)


def _daily(store: ThemisJobStore, job_ids: list[str], days: int = 10) -> Any:
    return ScheduleStore(store).create(
        job_ids, name="Daily", every_hours=24, starts_at=NOW, ends_at=NOW + DAY * days, now=NOW
    )


def test_a_due_run_is_queued_once_with_the_settings_of_its_jobs(
    store: ThemisJobStore, scope: Path
) -> None:
    digest = "a" * 64
    first = _job(store, scope, manifest_sha256=digest, max_attempts=2)
    second = _job(store, scope, "nuclei", manifest_sha256=digest, engine_profile="quick")
    schedule = _daily(store, [first, second])
    schedules = ScheduleStore(store)

    created = schedules.submit_due(NOW + timedelta(minutes=1))
    assert [(job.scanner, job.engine_profile) for job in created] == [
        ("nmap", None),
        ("nuclei", "quick"),
    ]
    assert {job.manifest_sha256 for job in created} == {digest}
    # Another worker, or the same one at the next poll, finds nothing to do.
    assert ScheduleStore(ThemisJobStore(store.path)).submit_due(NOW + timedelta(minutes=2)) == []
    assert [run.number for run in schedules.runs(schedule)] == [0]


def test_a_pruned_run_is_not_queued_again(store: ThemisJobStore, scope: Path) -> None:
    schedule = _daily(store, [_job(store, scope)])
    schedules = ScheduleStore(store)
    (job,) = schedules.submit_due(NOW)
    _finish(store, job)
    with store._transaction() as db:
        db.execute("DELETE FROM themis_jobs WHERE job_id = ?", (job.job_id,))
    assert schedules.submit_due(NOW + timedelta(hours=1)) == []
    assert schedules.runs(schedule) == []


def test_missed_runs_are_skipped_and_never_made_up(store: ThemisJobStore, scope: Path) -> None:
    _daily(store, [_job(store, scope)])
    schedules = ScheduleStore(store)
    # No worker for three days: at noon the run of 08:00 may still start, the others are gone.
    (job,) = schedules.submit_due(NOW + DAY * 3 + timedelta(hours=4))
    assert str(job.idempotency_key).endswith(":3:0")
    _finish(store, job)
    # At 20:00 the run is twelve hours late: outside what the operator planned.
    assert schedules.submit_due(NOW + DAY * 4 + timedelta(hours=12)) == []


def test_nothing_is_queued_before_after_or_while_paused(store: ThemisJobStore, scope: Path) -> None:
    schedule = _daily(store, [_job(store, scope)], days=2)
    schedules = ScheduleStore(store)
    assert schedules.submit_due(NOW - timedelta(seconds=1)) == []
    assert schedules.submit_due(NOW + DAY * 2) == []
    schedules.set_enabled(schedule.schedule_id, False)
    assert schedules.submit_due(NOW) == []
    schedules.set_enabled(schedule.schedule_id, True)
    assert len(schedules.submit_due(NOW)) == 1


def test_a_run_waits_for_the_previous_one(store: ThemisJobStore, scope: Path) -> None:
    _daily(store, [_job(store, scope)])
    schedules = ScheduleStore(store)
    (job,) = schedules.submit_due(NOW)
    assert schedules.submit_due(NOW + DAY) == []
    _finish(store, job)
    assert len(schedules.submit_due(NOW + DAY + timedelta(minutes=5))) == 1


def test_a_refused_run_pauses_the_schedule(store: ThemisJobStore, scope: Path) -> None:
    schedule = _daily(store, [_job(store, scope)])
    schedules = ScheduleStore(store)
    (job,) = schedules.submit_due(NOW)
    _finish(store, job, state=JobState.POLICY_DENIED)
    assert schedules.submit_due(NOW + DAY) == []
    paused = schedules.get(schedule.schedule_id)
    assert not paused.enabled and "authorization" in str(paused.paused_reason)
    assert paused.next_run(NOW + DAY) is None


def test_a_full_queue_postpones_the_rest_of_the_run(tmp_path: Path, scope: Path) -> None:
    store = ThemisJobStore(tmp_path / "small.sqlite3", max_queued_jobs=2)
    jobs = [_job(store, scope), _job(store, scope, "nuclei")]
    _daily(store, jobs)
    schedules = ScheduleStore(store)
    assert schedules.submit_due(NOW) == []
    for job_id in jobs:
        _finish(store, store.get(job_id))
    assert len(schedules.submit_due(NOW + timedelta(minutes=1))) == 2


def test_jobs_of_different_authorizations_cannot_be_mixed(
    store: ThemisJobStore, scope: Path
) -> None:
    schedules = ScheduleStore(store)
    first = _job(store, scope, manifest_sha256="a" * 64)
    other = _job(store, scope, manifest_sha256="b" * 64)
    elsewhere = _job(store, scope, manifest_sha256="a" * 64, target="127.0.0.2")
    for second in (other, elsewhere):
        with pytest.raises(ValueError, match="same target, scope and signed manifest"):
            _daily(store, [first, second])
    with pytest.raises(ValueError, match="different jobs"):
        _daily(store, [first, first])
    with pytest.raises(ValueError, match="one year"):
        _daily(store, [first], days=400)
    with pytest.raises(ValueError, match="past"):
        schedules.create(
            [first],
            name="x",
            every_hours=24,
            starts_at=NOW - DAY,
            ends_at=NOW + DAY,
            now=NOW,
        )


def test_three_runs_are_compared_and_a_partial_one_is_left_out(
    store: ThemisJobStore, scope: Path
) -> None:
    schedule = _daily(store, [_job(store, scope)])
    schedules = ScheduleStore(store)
    seen = [("Old", "Back"), ("Old",), ("Old", "Back", "Fresh")]
    for day, titles in enumerate(seen):
        (job,) = schedules.submit_due(NOW + DAY * day)
        _finish(store, job, titles)
        if day == 0:
            assert compare_runs(schedule, schedules.runs(schedule)) is None
    report = compare_runs(schedule, schedules.runs(schedule))
    assert report is not None and report.has_regression
    assert [item.title for item in report.lifecycle.new] == ["Fresh"]
    assert [item.current.title for item in report.lifecycle.reappeared] == ["Back"]
    assert [item.current.title for item in report.lifecycle.persistent] == ["Old"]

    # A run that could not see everything must not turn the rest into "resolved".
    (job,) = schedules.submit_due(NOW + DAY * 3)
    _finish(store, job, (), JobState.PARTIAL)
    again = compare_runs(schedule, schedules.runs(schedule))
    assert again is not None and again.lifecycle.summary() == report.lifecycle.summary()


def test_schedules_are_part_of_the_backup(
    store: ThemisJobStore, scope: Path, tmp_path: Path
) -> None:
    schedule = _daily(store, [_job(store, scope)])
    store.backup(tmp_path / "copy.sqlite3")
    ThemisJobStore.restore_backup(tmp_path / "copy.sqlite3", tmp_path / "restored.sqlite3")
    restored = ScheduleStore(ThemisJobStore(tmp_path / "restored.sqlite3"))
    assert restored.get(schedule.schedule_id) == schedule


def test_cli_creates_pauses_compares_and_deletes(
    store: ThemisJobStore, scope: Path, tmp_path: Path
) -> None:
    base = ["themis", "schedules"]
    database = ["--database", str(store.path)]
    job_id = _job(store, scope)
    until = (datetime.now(UTC) + DAY * 30).date().isoformat()
    add = [*base, "add", "--job", job_id, "--name", "Weekly", "--every-hours", "168"]
    refused = runner.invoke(cli, [*add, "--until", until, *database])
    assert refused.exit_code == 4
    created = runner.invoke(cli, [*add, "--until", until, "--i-am-authorized", *database])
    assert created.exit_code == 0, created.output
    schedule_id = json.loads(created.stdout)["schedule_id"]
    assert json.loads(runner.invoke(cli, [*base, "list", *database]).stdout)["count"] == 1
    paused = runner.invoke(cli, [*base, "pause", schedule_id, *database])
    assert json.loads(paused.stdout)["enabled"] is False
    resumed = runner.invoke(cli, [*base, "resume", schedule_id, *database])
    assert json.loads(resumed.stdout)["enabled"] is True
    assert runner.invoke(cli, [*base, "changes", schedule_id, *database]).exit_code == 5

    schedules = ScheduleStore(store)
    schedule = schedules.get(schedule_id)
    for number, titles in enumerate([("Old",), ("Old", "Fresh")]):
        (job,) = schedules.submit_due(schedule.run_at(number))
        _finish(store, job, titles)
    target = tmp_path / "changes.json"
    changes = [*base, "changes", schedule_id, "--format", "json", "-o", str(target), *database]
    assert runner.invoke(cli, changes).exit_code == 1
    assert json.loads(target.read_text())["summary"]["findings"]["new"] == 1
    shown = runner.invoke(cli, [*base, "changes", schedule_id, *database])
    assert shown.exit_code == 1 and "Fresh" in shown.stdout

    assert runner.invoke(cli, [*base, "delete", schedule_id, *database]).exit_code == 0
    assert runner.invoke(cli, [*base, "delete", schedule_id, *database]).exit_code == 2


def test_the_worker_command_queues_and_runs_a_due_schedule(
    store: ThemisJobStore, scope: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job_id = _job(store, scope)
    _finish(store, store.get(job_id))
    now = datetime.now(UTC)
    schedule = ScheduleStore(store).create(
        [job_id], name="Now", every_hours=1, starts_at=now, ends_at=now + DAY
    )
    monkeypatch.delenv("THEMIS_ENABLE_LIVE_SCANS", raising=False)
    result = runner.invoke(
        cli, ["themis", "workers", "--once", "--database", str(store.path), "--audit", ""]
    )
    # Live scanning is off: the job ran through the ordinary worker and says it did not scan.
    assert result.exit_code == 5, result.output
    (run,) = ScheduleStore(store).runs(schedule)
    assert run.jobs[0].attempts == 1, result.output
    assert run.jobs[0].state is not JobState.QUEUED


def _settings(tmp_path: Path, store: ThemisJobStore, **extra: Any) -> ApiSettings:
    scopes = tmp_path / "scopes"
    scopes.mkdir(exist_ok=True)
    return ApiSettings(
        database=store.path,
        scope_directory=scopes,
        api_key=API_KEY,
        api_key_scopes=extra.pop("scopes", SCOPES),
        **extra,
    )


def test_api_offers_the_same_operations(tmp_path: Path, store: ThemisJobStore, scope: Path) -> None:
    client = TestClient(create_app(_settings(tmp_path, store)))
    client.headers["X-Olympus-API-Key"] = API_KEY
    body = {
        "job_ids": [_job(store, scope)],
        "name": "Weekly",
        "every_hours": 168,
        "ends_at": (datetime.now(UTC) + DAY * 30).isoformat(),
        "authorized": True,
    }
    assert client.post("/api/v1/schedules", json={**body, "authorized": False}).status_code == 403
    missing = {**body, "job_ids": ["THEMIS-" + "0" * 32]}
    assert client.post("/api/v1/schedules", json=missing).status_code == 404
    too_long = {**body, "ends_at": (datetime.now(UTC) + DAY * 900).isoformat()}
    assert client.post("/api/v1/schedules", json=too_long).status_code == 422
    created = client.post("/api/v1/schedules", json=body)
    assert created.status_code == 201, created.text
    url = f"/api/v1/schedules/{created.json()['schedule_id']}"
    assert client.get("/api/v1/schedules").json()["count"] == 1
    assert client.post(f"{url}/pause").json()["enabled"] is False
    assert client.post(f"{url}/resume").json()["enabled"] is True
    assert client.delete(url).status_code == 204
    assert client.get(url).status_code == 404


def _web(tmp_path: Path, store: ThemisJobStore, **extra: Any) -> tuple[TestClient, str]:
    client = TestClient(
        create_web_app(_settings(tmp_path, store, **extra)),
        base_url="https://testserver",
        follow_redirects=False,
    )
    assert client.post("/login", data={"api_key": API_KEY}).status_code == 303
    page = client.get("/schedules").text
    return client, page.partition('name="csrf_token" value="')[2].partition('"')[0]


def test_web_creates_a_schedule_and_shows_what_changed(
    tmp_path: Path, store: ThemisJobStore, scope: Path
) -> None:
    job_id = _job(store, scope)
    client, csrf = _web(tmp_path, store)
    assert f"/schedules?job={job_id}" not in client.get("/jobs").text
    form = client.get("/schedules", params={"job": job_id}).text
    assert f'value="{job_id}"' in form and "checked" in form
    data = {
        "csrf_token": csrf,
        "job_id": job_id,
        "name": "<b>Weekly</b>",
        "every_hours": "24",
        "ends_on": (datetime.now(UTC) + DAY * 30).date().isoformat(),
        "authorized": "on",
    }
    assert client.post("/schedules", data={**data, "csrf_token": "x"}).status_code == 403
    assert client.post("/schedules", data={**data, "authorized": ""}).status_code == 400
    assert client.post("/schedules", data={**data, "ends_on": "soon"}).status_code == 422
    assert client.post("/schedules", data={**data, "ends_on": "2020-01-01"}).status_code == 422
    assert client.post("/schedules", data={**data, "job_id": "gone"}).status_code == 404
    created = client.post("/schedules", data=data)
    assert created.status_code == 303, created.text
    url = created.headers["location"]
    assert "<b>Weekly" not in client.get(url).text

    schedules = ScheduleStore(store)
    schedule = schedules.get(url.rsplit("/", 1)[1])
    for number, titles in enumerate([("Old",), ("Fresh",)]):
        (job,) = schedules.submit_due(schedule.run_at(number))
        _finish(store, job, titles)
    page = client.get(url).text
    assert "The latest run is worse" in page and "Fresh" in page and "Resolved (1)" in page

    assert client.post(f"{url}/pause", data={"csrf_token": csrf}).status_code == 303
    assert "Paused" in client.get(url).text
    assert client.post(f"{url}/resume", data={"csrf_token": csrf}).status_code == 303
    assert client.post(f"{url}/delete", data={"csrf_token": csrf}).status_code == 303
    assert client.get(url).status_code == 404


def test_web_permissions_are_checked_on_the_server(
    tmp_path: Path, store: ThemisJobStore, scope: Path
) -> None:
    schedule = _daily(store, [_job(store, scope)])
    client, _ = _web(tmp_path, store, scopes=("jobs:read",))
    page = client.get("/schedules").text
    assert "Create schedule" not in page
    url = f"/schedules/{schedule.schedule_id}"
    detail = client.get(url).text
    assert "cannot read findings" in detail and "Delete schedule" not in detail
    for action in ("pause", "resume", "delete"):
        assert client.post(f"{url}/{action}", data={"csrf_token": "x"}).status_code == 403
