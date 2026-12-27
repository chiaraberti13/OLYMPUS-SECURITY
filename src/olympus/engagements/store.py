"""SQLite-backed storage for engagements.

One table, one document per engagement, validated on the way in and out against
the versioned ``olympus.engagement`` contract. The database file is owner-only
(0600) because an engagement records the authorized perimeter of real testing.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import sqlite3
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from olympus.core.contracts import validate_contract_header
from olympus.core.migrations import closed_on_failure, initialize_sqlite_schema
from olympus.core.models import Engagement
from olympus.core.risk import RiskClass
from olympus.engagements.manifest import EngagementManifest, SignedEngagementManifest

#: Guard against an oversized stored document exhausting memory on load.
MAX_DOCUMENT_BYTES = 1_000_000

#: The canonical engagement database filename inside a storage directory, shared
#: by every interface (CLI, API, Web) so they all read the same engagements.
ENGAGEMENTS_DB_NAME = "engagements.db"
SCHEMA_VERSION = 1

_SCHEMA = """
CREATE TABLE IF NOT EXISTS engagements (
    engagement_id TEXT PRIMARY KEY,
    document TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS manifest_revocations (
    identifier TEXT PRIMARY KEY,
    revoked_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS signed_manifests (
    manifest_sha256 TEXT PRIMARY KEY,
    document TEXT NOT NULL,
    stored_at TEXT NOT NULL
);
"""


class EngagementStoreError(ValueError):
    """Raised when a stored engagement document is invalid or oversized."""


@dataclass(frozen=True)
class EngagementBackupInfo:
    """Verification facts for one engagements SQLite snapshot."""

    schema_version: int
    engagement_count: int
    manifest_revocation_count: int
    signed_manifest_count: int
    size_bytes: int
    sha256: str


class SqliteEngagementStore:
    """A small, durable engagement repository shared by every interface."""

    def __init__(self, path: Path) -> None:
        self._path = path
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise OSError("engagement database must be a regular non-symlink file")
        path.parent.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):  # pragma: no cover - platform dependent
            path.parent.chmod(0o700)
        first_time = not path.exists()
        self._conn = sqlite3.connect(str(path))
        if first_time:
            with contextlib.suppress(OSError):  # pragma: no cover - platform dependent
                path.chmod(0o600)
        self._conn.row_factory = sqlite3.Row
        with closed_on_failure(self._conn):
            self._conn.execute("PRAGMA journal_mode = WAL")
            self._conn.execute("PRAGMA busy_timeout = 5000")
            initialize_sqlite_schema(self._conn, _SCHEMA, current_version=SCHEMA_VERSION)

    def close(self) -> None:
        """Close the underlying connection."""
        self._conn.close()

    def backup(self, destination: Path) -> EngagementBackupInfo:
        """Atomically publish a verified snapshot of this database only.

        The online backup API includes committed WAL state. This is a
        per-store artifact; it does not coordinate with jobs, findings, audit,
        identity files, evidence or other Olympus stores.
        """
        source_path = self._path
        if source_path.is_symlink() or not source_path.is_file():
            raise OSError("engagement database must be an existing regular file")
        if destination.is_symlink():
            raise OSError("backup destination must not be a symlink")
        resolved_source = source_path.resolve()
        resolved_destination = destination.resolve()
        if resolved_destination == resolved_source or _same_file(
            resolved_source, resolved_destination
        ):
            raise ValueError("backup destination must differ from the live database")

        temporary: Path | None = None
        try:
            destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            descriptor, name = tempfile.mkstemp(
                prefix=f".{destination.name}.", suffix=".tmp", dir=destination.parent
            )
            os.close(descriptor)
            temporary = Path(name)
            target = sqlite3.connect(temporary)
            try:
                self._conn.backup(target)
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

    @staticmethod
    def verify_backup(backup: Path) -> EngagementBackupInfo:
        """Verify schema, SQLite integrity and fingerprint for one snapshot."""
        connection, info = _open_verified_engagement_database(backup)
        connection.close()
        return info

    @staticmethod
    def restore_backup(backup: Path, destination: Path) -> EngagementBackupInfo:
        """Restore a verified snapshot to an absent path without overwriting."""
        source, info = _open_verified_engagement_database(backup)
        temporary: Path | None = None
        try:
            if destination.is_symlink():
                raise OSError("restore destination must not be a symlink")
            resolved_destination = destination.resolve()
            if resolved_destination == backup.resolve() or _same_file(backup, destination):
                raise ValueError("restore destination must differ from the backup")
            sidecars = tuple(
                Path(f"{destination}{suffix}") for suffix in ("-wal", "-shm", "-journal")
            )
            if destination.exists() or any(path.exists() or path.is_symlink() for path in sidecars):
                raise FileExistsError("restore destination and SQLite sidecars must be absent")
            destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            descriptor, name = tempfile.mkstemp(
                prefix=f".{destination.name}.", suffix=".restore", dir=destination.parent
            )
            os.close(descriptor)
            temporary = Path(name)
            target = sqlite3.connect(temporary)
            try:
                source.backup(target)
                target.execute("PRAGMA journal_mode = DELETE")
            finally:
                target.close()
            temporary.chmod(0o600)
            info = SqliteEngagementStore.verify_backup(temporary)
            os.link(temporary, destination)
            temporary.unlink()
            return info
        except BaseException:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
            raise
        finally:
            source.close()

    def save(self, engagement: Engagement) -> str:
        """Insert or replace ``engagement`` and return its id."""
        with self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO engagements"
                "(engagement_id, document, created_at, updated_at) VALUES (?, ?, ?, ?)",
                (
                    engagement.engagement_id,
                    engagement.canonical_json(),
                    engagement.created_at.isoformat(),
                    engagement.updated_at.isoformat(),
                ),
            )
        return engagement.engagement_id

    def create(self, engagement: Engagement) -> str:
        """Insert a *new* engagement, refusing to overwrite an existing id.

        Unlike :meth:`save` (``INSERT OR REPLACE``, used for updates and import),
        this is fail-closed: if ``engagement.engagement_id`` already exists it
        raises :class:`EngagementStoreError` instead of silently replacing the
        stored engagement. That matters because :func:`olympus.core.ids.new_id`
        restarts its counter per process, so two separate ``engagement create``
        invocations would otherwise both mint ``ENG-<year>-00001`` and the second
        would destroy the first. Callers should allocate the id with
        :meth:`next_engagement_id`; this method is the last line of defence.
        """
        try:
            with self._conn:
                self._conn.execute(
                    "INSERT INTO engagements"
                    "(engagement_id, document, created_at, updated_at) VALUES (?, ?, ?, ?)",
                    (
                        engagement.engagement_id,
                        engagement.canonical_json(),
                        engagement.created_at.isoformat(),
                        engagement.updated_at.isoformat(),
                    ),
                )
        except sqlite3.IntegrityError as exc:
            raise EngagementStoreError(
                f"engagement_id already exists: {engagement.engagement_id!r}"
            ) from exc
        return engagement.engagement_id

    def create_next(
        self, engagement: Engagement, *, year: int | None = None, attempts: int = 8
    ) -> Engagement:
        """Allocate a collision-free id and insert the engagement atomically.

        The id allocation (a ``SELECT`` of the current maximum) and the ``INSERT``
        run in the **same transaction**, and the ``engagement_id`` primary key plus
        a bounded retry make the pair safe under concurrent writers: two callers
        racing for the same sequence number cannot both succeed — the loser hits
        the UNIQUE constraint, recomputes against the now-committed row and takes
        the next id — so each gets a distinct id with neither a lost record nor a
        surfaced duplicate error. Returns the stored engagement with its id set.

        This supersedes calling :meth:`next_engagement_id` and :meth:`create`
        separately, where the gap between the read and the write is a race window.
        """
        target_year = engagement.created_at.year if year is None else year
        for _ in range(attempts):
            candidate = engagement.model_copy(
                update={"engagement_id": self.next_engagement_id(target_year)}
            )
            try:
                with self._conn:
                    self._conn.execute(
                        "INSERT INTO engagements"
                        "(engagement_id, document, created_at, updated_at) VALUES (?, ?, ?, ?)",
                        (
                            candidate.engagement_id,
                            candidate.canonical_json(),
                            candidate.created_at.isoformat(),
                            candidate.updated_at.isoformat(),
                        ),
                    )
            except sqlite3.IntegrityError:
                continue  # another writer took this id; recompute and retry
            return candidate
        raise EngagementStoreError(
            f"could not allocate a unique engagement id after {attempts} attempts"
        )

    def next_engagement_id(self, year: int) -> str:
        """Allocate the next collision-free ``ENG-<year>-NNNNN`` id from stored state.

        The shared :func:`olympus.core.ids.new_id` generator restarts at ``1`` in
        every process, so a short-lived caller (a CLI invocation) would regenerate
        ids that already exist. This derives the next sequence number from the
        canonical ids actually persisted for ``year`` (``ENG-YYYY-NNNNN``), so it
        is unique regardless of process lifetime. The format matches ``new_id``
        (prefix ``ENG``, zero-padded to five digits).
        """
        prefix = f"ENG-{year}-"
        rows = self._conn.execute(
            "SELECT engagement_id FROM engagements WHERE engagement_id LIKE ?",
            (prefix + "%",),
        ).fetchall()
        highest = 0
        for row in rows:
            suffix = str(row["engagement_id"])[len(prefix) :]
            if suffix.isdigit():
                highest = max(highest, int(suffix))
        return f"{prefix}{highest + 1:05d}"

    def get(self, engagement_id: str) -> Engagement | None:
        """Return the stored engagement, or ``None`` if it does not exist."""
        row = self._conn.execute(
            "SELECT document FROM engagements WHERE engagement_id = ?", (engagement_id,)
        ).fetchone()
        if row is None:
            return None
        return self._load(row["document"])

    def require(self, engagement_id: str) -> Engagement:
        """Return the stored engagement, or raise if it does not exist.

        Producers that must associate work with an engagement (Athena, Themis)
        resolve it through this helper so an unknown ``engagement_id`` fails loudly
        at the source rather than silently stamping objects with a dangling id.
        """
        engagement = self.get(engagement_id)
        if engagement is None:
            raise EngagementStoreError(f"unknown engagement_id: {engagement_id!r}")
        return engagement

    def list(self) -> list[Engagement]:
        """Return every stored engagement, most recently created first."""
        rows = self._conn.execute(
            "SELECT document FROM engagements ORDER BY created_at DESC, engagement_id"
        ).fetchall()
        return [self._load(row["document"]) for row in rows]

    def revoke_manifest(
        self, signed_manifest: SignedEngagementManifest, *, trusted_public_key_pem: str
    ) -> frozenset[str]:
        """Persist revocation identifiers only after verifying the signed manifest."""
        signed_manifest.verify_signature(trusted_public_key_pem=trusted_public_key_pem)
        identifiers = frozenset(
            {signed_manifest.manifest_sha256, signed_manifest.manifest.manifest_id}
        )
        revoked_at = datetime.now(UTC).isoformat()
        with self._conn:
            self._conn.executemany(
                "INSERT OR IGNORE INTO manifest_revocations (identifier, revoked_at) VALUES (?, ?)",
                ((identifier, revoked_at) for identifier in identifiers),
            )
        return identifiers

    def revoked_manifest_identifiers(self) -> frozenset[str]:
        """Return the durable revocation set for ``SignedEngagementManifest.authorize``."""
        rows = self._conn.execute("SELECT identifier FROM manifest_revocations").fetchall()
        return frozenset(str(row["identifier"]) for row in rows)

    def authorize_manifest(
        self,
        signed_manifest: SignedEngagementManifest,
        *,
        trusted_public_key_pem: str,
        target: str,
        technique: str,
        now: datetime,
        risk: RiskClass | None = None,
    ) -> EngagementManifest:
        """Authorize against this store's persistent revocation register."""
        return signed_manifest.authorize(
            trusted_public_key_pem=trusted_public_key_pem,
            target=target,
            technique=technique,
            now=now,
            revoked=self.revoked_manifest_identifiers(),
            risk=risk,
        )

    def authorize_and_save_manifest(
        self,
        signed_manifest: SignedEngagementManifest,
        *,
        trusted_public_key_pem: str,
        target: str,
        technique: str,
        now: datetime,
        risk: RiskClass | None = None,
    ) -> EngagementManifest:
        """Authorize and retain the signed document for worker-time revalidation."""
        manifest = self.authorize_manifest(
            signed_manifest,
            trusted_public_key_pem=trusted_public_key_pem,
            target=target,
            technique=technique,
            now=now,
            risk=risk,
        )
        document = json.dumps(
            signed_manifest.model_dump(mode="json"), sort_keys=True, separators=(",", ":")
        )
        if len(document.encode("utf-8")) > MAX_DOCUMENT_BYTES:
            raise EngagementStoreError("signed manifest document exceeds the size limit")
        with self._conn:
            self._conn.execute(
                """INSERT INTO signed_manifests
                (manifest_sha256, document, stored_at) VALUES (?, ?, ?)
                ON CONFLICT(manifest_sha256) DO UPDATE SET
                    document = excluded.document, stored_at = excluded.stored_at""",
                (signed_manifest.manifest_sha256, document, datetime.now(UTC).isoformat()),
            )
        return manifest

    def authorize_stored_manifest(
        self,
        manifest_sha256: str,
        *,
        trusted_public_key_pem: str,
        target: str,
        technique: str,
        now: datetime,
        risk: RiskClass | None = None,
    ) -> EngagementManifest:
        """Reload and reauthorize a queued job's exact signed manifest."""
        row = self._conn.execute(
            "SELECT document FROM signed_manifests WHERE manifest_sha256 = ?",
            (manifest_sha256,),
        ).fetchone()
        if row is None:
            raise EngagementStoreError("signed manifest bound to job is not available")
        document = str(row["document"])
        if len(document.encode("utf-8")) > MAX_DOCUMENT_BYTES:
            raise EngagementStoreError("stored signed manifest document exceeds the size limit")
        try:
            signed_manifest = SignedEngagementManifest.model_validate_json(document)
        except ValueError as exc:
            raise EngagementStoreError("stored signed manifest document is invalid") from exc
        if signed_manifest.manifest_sha256 != manifest_sha256:
            raise EngagementStoreError("stored signed manifest digest does not match its key")
        return self.authorize_manifest(
            signed_manifest,
            trusted_public_key_pem=trusted_public_key_pem,
            target=target,
            technique=technique,
            now=now,
            risk=risk,
        )

    @staticmethod
    def _load(document: str) -> Engagement:
        if len(document.encode("utf-8")) > MAX_DOCUMENT_BYTES:
            raise EngagementStoreError("stored engagement document exceeds the size limit")
        try:
            raw = json.loads(document)
        except json.JSONDecodeError as exc:
            raise EngagementStoreError(f"invalid engagement JSON: {exc.msg}") from exc
        try:
            raw = validate_contract_header(raw, schema_name="olympus.engagement")
            return Engagement.model_validate(raw)
        except ValueError as exc:
            raise EngagementStoreError(str(exc)) from exc


class StoredManifestAuthorizer:
    """Short-lived SQLite adapter used by workers before scanner execution."""

    def __init__(self, database: Path, *, trusted_public_key_pem: str) -> None:
        if not trusted_public_key_pem.strip():
            raise ValueError("trusted manifest public key must not be empty")
        self._database = database
        self._trusted_public_key_pem = trusted_public_key_pem

    def authorize(
        self,
        *,
        manifest_sha256: str,
        target: str,
        technique: str,
        now: datetime,
        risk: RiskClass | None = None,
    ) -> None:
        """Recheck signature, digest, revocation, scope, time and risk from durable state."""
        store = SqliteEngagementStore(self._database)
        try:
            store.authorize_stored_manifest(
                manifest_sha256,
                trusted_public_key_pem=self._trusted_public_key_pem,
                target=target,
                technique=technique,
                now=now,
                risk=risk,
            )
        finally:
            store.close()


def _same_file(source: Path, destination: Path) -> bool:
    try:
        return source.samefile(destination)
    except FileNotFoundError:
        return False


def _open_verified_engagement_database(
    path: Path,
) -> tuple[sqlite3.Connection, EngagementBackupInfo]:
    if path.is_symlink() or not path.is_file():
        raise OSError("engagement backup must be a regular non-symlink file")
    sidecars = tuple(Path(f"{path}{suffix}") for suffix in ("-wal", "-shm", "-journal"))
    if any(sidecar.exists() or sidecar.is_symlink() for sidecar in sidecars):
        raise EngagementStoreError("engagement backup must be a self-contained SQLite file")
    connection = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
    try:
        version = int(connection.execute("PRAGMA user_version").fetchone()[0])
        if version != SCHEMA_VERSION:
            raise EngagementStoreError(f"unsupported engagement backup schema version: {version}")
        expected = {
            "engagements": ("engagement_id", "document", "created_at", "updated_at"),
            "manifest_revocations": ("identifier", "revoked_at"),
            "signed_manifests": ("manifest_sha256", "document", "stored_at"),
        }
        table_names = {
            str(row[0])
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            )
        }
        if table_names != set(expected):
            raise EngagementStoreError("engagement backup schema does not match this release")
        actual = {
            table: tuple(
                str(column[1]) for column in connection.execute(f'PRAGMA table_info("{table}")')
            )
            for table in expected
        }
        if actual != expected:
            raise EngagementStoreError("engagement backup schema does not match this release")
        integrity = connection.execute("PRAGMA integrity_check").fetchone()
        if integrity is None or integrity[0] != "ok":
            raise EngagementStoreError("engagement backup failed SQLite integrity_check")
        if connection.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise EngagementStoreError("engagement backup contains foreign-key violations")
        counts = (
            int(connection.execute("SELECT count(*) FROM engagements").fetchone()[0]),
            int(connection.execute("SELECT count(*) FROM manifest_revocations").fetchone()[0]),
            int(connection.execute("SELECT count(*) FROM signed_manifests").fetchone()[0]),
        )
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        info = EngagementBackupInfo(
            schema_version=version,
            engagement_count=counts[0],
            manifest_revocation_count=counts[1],
            signed_manifest_count=counts[2],
            size_bytes=path.stat().st_size,
            sha256=digest.hexdigest(),
        )
        return connection, info
    except BaseException:
        connection.close()
        raise
