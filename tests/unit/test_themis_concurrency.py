from __future__ import annotations

import sqlite3
import stat
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

import pytest

from olympus.themis.concurrency import RequestConcurrencyGate
from olympus.themis.jobs import ThemisJobStore


@pytest.mark.parametrize("invalid", (0, 4_097, True))
def test_gate_rejects_invalid_limits(tmp_path: Path, invalid: int) -> None:
    with pytest.raises(ValueError, match="between 1 and 4096"):
        RequestConcurrencyGate(tmp_path / "jobs.sqlite3", invalid)


def test_independent_gate_instances_share_one_control_plane_limit(tmp_path: Path) -> None:
    database = tmp_path / "jobs.sqlite3"
    first = RequestConcurrencyGate(database, 1, token_factory=lambda: "first")
    second = RequestConcurrencyGate(database, 1, token_factory=lambda: "second")

    lease = first.try_acquire()
    assert lease is not None
    assert second.try_acquire() is None

    first.release(lease)
    next_lease = second.try_acquire()
    assert next_lease is not None
    second.release(next_lease)


def test_separate_interpreters_share_one_control_plane_limit(tmp_path: Path) -> None:
    database = tmp_path / "jobs.sqlite3"
    script = (
        "import sys; from pathlib import Path; "
        "from olympus.themis.concurrency import RequestConcurrencyGate; "
        "gate=RequestConcurrencyGate(Path(sys.argv[1]), 1); lease=gate.try_acquire(); "
        "assert lease is not None; print('ready', flush=True); "
        "sys.stdin.readline(); gate.release(lease)"
    )
    process = subprocess.Popen(
        [sys.executable, "-c", script, str(database)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    assert process.stdout is not None and process.stdin is not None
    try:
        assert process.stdout.readline().strip() == "ready"
        peer = RequestConcurrencyGate(database, 1)
        assert peer.try_acquire() is None
        process.stdin.write("release\n")
        process.stdin.flush()
        assert process.wait(timeout=10) == 0
        assert peer.try_acquire() is not None
    finally:
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=10)
        process.stdin.close()
        process.stdout.close()


def test_expired_crash_lease_is_recovered_and_live_lease_can_be_renewed(
    tmp_path: Path,
) -> None:
    now = [1_000.0]
    tokens = iter(("abandoned", "replacement"))
    gate = RequestConcurrencyGate(
        tmp_path / "jobs.sqlite3",
        1,
        lease_seconds=3.0,
        clock=lambda: now[0],
        token_factory=lambda: next(tokens),
    )

    abandoned = gate.try_acquire()
    assert abandoned is not None
    now[0] += 2.0
    assert gate.renew(abandoned)
    now[0] += 2.0
    assert gate.try_acquire() is None
    now[0] += 2.0

    recovered = gate.try_acquire()
    assert recovered is not None and recovered != abandoned
    assert not gate.renew(abandoned)


def test_gate_refuses_limit_change_while_a_shared_lease_is_active(tmp_path: Path) -> None:
    database = tmp_path / "jobs.sqlite3"
    gate = RequestConcurrencyGate(database, 1)
    lease = gate.try_acquire()
    assert lease is not None

    with pytest.raises(ValueError, match="cannot change"):
        RequestConcurrencyGate(database, 2)

    gate.release(lease)
    changed = RequestConcurrencyGate(database, 2)
    assert changed.try_acquire() is not None


def test_gate_fails_closed_instead_of_waiting_for_a_locked_store(tmp_path: Path) -> None:
    gate = RequestConcurrencyGate(tmp_path / "jobs.sqlite3", 1)
    with closing(sqlite3.connect(gate.path, isolation_level=None)) as writer, writer:
        writer.execute("BEGIN IMMEDIATE")
        assert gate.try_acquire() is None


def test_servers_started_together_on_a_new_store_all_start(tmp_path: Path) -> None:
    for attempt in range(8):
        store = tmp_path / f"jobs-{attempt}.sqlite3"
        with ThreadPoolExecutor(max_workers=8) as pool:
            gates = list(pool.map(lambda _, path=store: RequestConcurrencyGate(path, 4), range(8)))
        assert len(gates) == 8


def test_release_waits_for_a_temporary_store_lock(tmp_path: Path) -> None:
    gate = RequestConcurrencyGate(tmp_path / "jobs.sqlite3", 1)
    lease = gate.try_acquire()
    assert lease is not None

    with closing(sqlite3.connect(gate.path, isolation_level=None)) as writer, writer:
        writer.execute("BEGIN IMMEDIATE")
        with ThreadPoolExecutor(max_workers=1) as pool:
            released = pool.submit(gate.release, lease)
            time.sleep(0.05)
            writer.commit()
            released.result(timeout=2)

    replacement = gate.try_acquire()
    assert replacement is not None
    gate.release(replacement)


@pytest.mark.posix_only
def test_gate_sidecar_is_private_and_rejects_symlinks(tmp_path: Path) -> None:
    database = tmp_path / "jobs.sqlite3"
    gate = RequestConcurrencyGate(database, 1)
    assert stat.S_IMODE(gate.path.stat().st_mode) == 0o600

    linked_database = tmp_path / "linked.sqlite3"
    linked_sidecar = linked_database.with_name(f"{linked_database.name}.requests")
    linked_sidecar.symlink_to(gate.path)
    with pytest.raises(ValueError, match="must not be a symlink"):
        RequestConcurrencyGate(linked_database, 1)


def test_try_acquire_waits_out_a_transient_lock_instead_of_reporting_overload(
    tmp_path: Path,
) -> None:
    # Regression: a momentary writer lock on the sidecar (an overlapping
    # release/renew) must not be misread as capacity overload. With a zero
    # busy-timeout try_acquire raised "database is locked" and returned None (a
    # spurious 503); it now waits the bounded budget and acquires the free slot.
    import threading

    gate = RequestConcurrencyGate(tmp_path / "jobs.sqlite3", 4)
    locked = threading.Event()

    def _hold_then_release() -> None:
        # The connection stays confined to this thread (sqlite3's requirement).
        holder = sqlite3.connect(gate.path, isolation_level=None)
        holder.execute("PRAGMA busy_timeout = 0")
        holder.execute("BEGIN IMMEDIATE")  # take the single SQLite writer lock
        locked.set()
        time.sleep(0.3)  # well under ACQUIRE_TIMEOUT_SECONDS
        holder.execute("COMMIT")
        holder.close()

    worker = threading.Thread(target=_hold_then_release)
    worker.start()
    try:
        assert locked.wait(2.0)  # ensure the lock is held before we try
        lease = gate.try_acquire()  # must wait out the lock, not return None
    finally:
        worker.join()

    assert lease is not None  # capacity was free; the lock was only transient
    gate.release(lease)


def test_enter_wal_mode_switches_a_fresh_database(tmp_path: Path) -> None:
    database = tmp_path / "jobs.sqlite3"
    store = ThemisJobStore(database)
    connection = sqlite3.connect(database)
    try:
        store._enter_wal_mode(connection)
        mode = connection.execute("PRAGMA journal_mode").fetchone()[0]
    finally:
        connection.close()
    assert str(mode).lower() == "wal"


def test_enter_wal_mode_gives_up_with_a_clear_error_under_a_held_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # QA-4 core: switching journal mode is impossible while another connection is
    # open, and the switch does not honour busy_timeout. A sustained contender
    # must make the bounded retry give up with an explicit error, never leave the
    # connection silently in a rollback (non-WAL) journal mode.
    database = tmp_path / "jobs.sqlite3"
    holder = sqlite3.connect(database, isolation_level=None)
    holder.execute("CREATE TABLE t(x)")
    holder.execute("BEGIN EXCLUSIVE")
    monkeypatch.setattr(ThemisJobStore, "_WAL_SWITCH_BUDGET_SECONDS", 0.1)
    store = ThemisJobStore(database)
    victim = sqlite3.connect(database)
    victim.execute("PRAGMA busy_timeout = 0")
    try:
        with pytest.raises(sqlite3.OperationalError, match="WAL journal mode"):
            store._enter_wal_mode(victim)
    finally:
        victim.close()
        holder.close()


def test_enter_wal_mode_recovers_when_a_transient_contender_clears(tmp_path: Path) -> None:
    # The cold-start storm is transient: once the first opener switches the file
    # (or every contender closes), the retry must converge and switch to WAL.
    database = tmp_path / "jobs.sqlite3"
    holder = sqlite3.connect(database, isolation_level=None, check_same_thread=False)
    holder.execute("CREATE TABLE t(x)")
    holder.execute("BEGIN EXCLUSIVE")
    released = threading.Event()

    def _release_soon() -> None:
        time.sleep(0.1)
        holder.execute("COMMIT")
        holder.close()
        released.set()

    worker = threading.Thread(target=_release_soon)
    worker.start()
    store = ThemisJobStore(database)
    victim = sqlite3.connect(database)
    try:
        store._enter_wal_mode(victim)  # retries while contended, succeeds once clear
        mode = victim.execute("PRAGMA journal_mode").fetchone()[0]
    finally:
        worker.join()
        victim.close()
    assert released.is_set()
    assert str(mode).lower() == "wal"
