"""Verified import of the retired VAP database."""

from __future__ import annotations

import json
from pathlib import Path

import typer

from olympus.core.exit_codes import ExitCode
from olympus.core.i18n import say

app = typer.Typer(add_completion=False)


@app.command("legacy-snapshot")
def themis_legacy_snapshot(
    source: str = typer.Option(..., "--source", help="Read-only archived VAP SQLite database."),
    backup: str = typer.Option(..., "--backup", help="Create-only consistent SQLite backup."),
    output: str = typer.Option(..., "--output", "-o", help="Create-only migration manifest."),
) -> None:
    """Inventory a legacy VAP database without creating executable jobs."""
    import sqlite3

    from olympus.core.fileio import UnsafeWriteTarget
    from olympus.themis.legacy_vap import create_legacy_vap_snapshot

    try:
        snapshot = create_legacy_vap_snapshot(
            Path(source), backup=Path(backup), manifest=Path(output)
        )
    except (OSError, sqlite3.Error, UnsafeWriteTarget, ValueError) as exc:
        typer.echo(say("olympus: legacy snapshot refused: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    decisions: dict[str, int] = {}
    for scan in snapshot.scans:
        decisions[scan.conversion_decision] = decisions.get(scan.conversion_decision, 0) + 1
    typer.echo(
        json.dumps(
            {
                "schema_name": snapshot.schema_name,
                "schema_version": snapshot.schema_version,
                "source_sha256": snapshot.source_sha256,
                "backup_sha256": snapshot.backup_sha256,
                "scan_count": snapshot.scan_count,
                "conversion_decisions": decisions,
                "excluded_tables": [table.name for table in snapshot.excluded_tables],
            },
            indent=2,
            sort_keys=True,
        )
    )


@app.command("legacy-verify")
def themis_legacy_verify(
    source: str = typer.Option(..., "--source", help="Archived VAP SQLite database."),
    backup: str = typer.Option(..., "--backup", help="Snapshot SQLite backup."),
    manifest: str = typer.Option(..., "--manifest", "-m", help="Snapshot manifest."),
) -> None:
    """Verify all legacy snapshot artifacts without modifying or importing them."""
    import sqlite3

    from olympus.themis.legacy_vap import verify_legacy_vap_snapshot

    try:
        snapshot = verify_legacy_vap_snapshot(
            Path(source), backup=Path(backup), manifest=Path(manifest)
        )
    except (OSError, sqlite3.Error, ValueError) as exc:
        typer.echo(say("olympus: legacy snapshot verification refused: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    typer.echo(
        json.dumps(
            {
                "schema_name": snapshot.schema_name,
                "schema_version": snapshot.schema_version,
                "verified": True,
                "source_sha256": snapshot.source_sha256,
                "backup_sha256": snapshot.backup_sha256,
                "scan_count": snapshot.scan_count,
            },
            indent=2,
            sort_keys=True,
        )
    )


@app.command("legacy-plan")
def themis_legacy_plan(
    source: str = typer.Option(..., "--source", help="Archived VAP SQLite database."),
    backup: str = typer.Option(..., "--backup", help="Verified snapshot SQLite backup."),
    manifest: str = typer.Option(..., "--manifest", "-m", help="Verified snapshot manifest."),
    output: str = typer.Option(..., "--output", "-o", help="Create-only review plan."),
) -> None:
    """Plan a reviewed legacy conversion without creating executable jobs."""
    import sqlite3

    from olympus.themis.legacy_vap import create_legacy_vap_conversion_plan
    from olympus.themis.registry import implemented

    try:
        plan = create_legacy_vap_conversion_plan(
            Path(source),
            backup=Path(backup),
            manifest=Path(manifest),
            output=Path(output),
            native_scanners=frozenset(implemented()),
        )
    except (OSError, sqlite3.Error, ValueError) as exc:
        typer.echo(say("olympus: legacy conversion plan refused: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    dispositions: dict[str, int] = {}
    for entry in plan.entries:
        dispositions[entry.disposition] = dispositions.get(entry.disposition, 0) + 1
    typer.echo(
        json.dumps(
            {
                "schema_name": plan.schema_name,
                "schema_version": plan.schema_version,
                "entry_count": plan.entry_count,
                "dispositions": dispositions,
                "executable_jobs_created": plan.executable_jobs_created,
                "authorization_inherited": plan.authorization_inherited,
            },
            indent=2,
            sort_keys=True,
        )
    )


@app.command("legacy-approve")
def themis_legacy_approve(
    source: str = typer.Option(..., "--source", help="Archived VAP SQLite database."),
    backup: str = typer.Option(..., "--backup", help="Verified snapshot SQLite backup."),
    manifest: str = typer.Option(..., "--manifest", "-m", help="Verified snapshot manifest."),
    plan: str = typer.Option(..., "--plan", help="Verified create-only conversion plan."),
    signed_manifest: str = typer.Option(
        ..., "--signed-manifest", help="Current signed engagement manifest."
    ),
    manifest_public_key: str = typer.Option(
        ..., "--manifest-public-key", help="Pinned Ed25519 approver public key."
    ),
    migration_key: list[str] = typer.Option(
        ..., "--migration-key", help="Reviewed terminal record to approve; repeat as needed."
    ),
    revoked: list[str] | None = typer.Option(
        None, "--revoked", help="Revoked manifest identifier; repeat as needed."
    ),
    output: str = typer.Option(..., "--output", "-o", help="Create-only approval receipt."),
) -> None:
    """Approve selected legacy records for later historical import; create no jobs."""
    import sqlite3

    from olympus.engagements.manifest import (
        ManifestAuthorizationError,
        ManifestVerificationError,
    )
    from olympus.themis.legacy_vap import approve_legacy_vap_import
    from olympus.themis.registry import implemented

    try:
        approval = approve_legacy_vap_import(
            Path(source),
            backup=Path(backup),
            manifest=Path(manifest),
            plan_path=Path(plan),
            signed_manifest_path=Path(signed_manifest),
            trusted_public_key_path=Path(manifest_public_key),
            output=Path(output),
            migration_keys=migration_key,
            native_scanners=frozenset(implemented()),
            revoked=revoked or (),
        )
    except (ManifestAuthorizationError, ManifestVerificationError) as exc:
        typer.echo(say("olympus: legacy import approval refused: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.NOT_AUTHORIZED) from exc
    except (OSError, sqlite3.Error, ValueError) as exc:
        typer.echo(say("olympus: legacy import approval invalid: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    typer.echo(
        json.dumps(
            {
                "schema_name": approval.schema_name,
                "schema_version": approval.schema_version,
                "engagement_id": approval.engagement_id,
                "signed_manifest_sha256": approval.signed_manifest_sha256,
                "approved_count": approval.approved_count,
                "historical_execution_authorized": approval.historical_execution_authorized,
                "executable_jobs_created": approval.executable_jobs_created,
            },
            indent=2,
            sort_keys=True,
        )
    )


@app.command("legacy-import")
def themis_legacy_import(
    source: str = typer.Option(..., "--source", help="Archived VAP SQLite database."),
    backup: str = typer.Option(..., "--backup", help="Verified snapshot SQLite backup."),
    manifest: str = typer.Option(..., "--manifest", "-m", help="Verified snapshot manifest."),
    plan: str = typer.Option(..., "--plan", help="Verified conversion plan."),
    approval: str = typer.Option(..., "--approval", help="Signed-scope import approval receipt."),
    signed_manifest: str = typer.Option(
        ..., "--signed-manifest", help="Current signed engagement manifest."
    ),
    manifest_public_key: str = typer.Option(
        ..., "--manifest-public-key", help="Pinned Ed25519 approver public key."
    ),
    database: str = typer.Option(
        ".olympus/themis-jobs.sqlite3", "--database", "-d", help="Native Themis job database."
    ),
    revoked: list[str] | None = typer.Option(
        None, "--revoked", help="Revoked manifest identifier; repeat as needed."
    ),
    output: str = typer.Option(..., "--output", "-o", help="Create-only import receipt."),
) -> None:
    """Import approved terminal history; never queue or execute a scanner."""
    import sqlite3

    from olympus.engagements.manifest import (
        ManifestAuthorizationError,
        ManifestVerificationError,
    )
    from olympus.themis.jobs import JobStoreError
    from olympus.themis.legacy_vap import import_legacy_vap_history
    from olympus.themis.registry import implemented

    try:
        receipt = import_legacy_vap_history(
            Path(source),
            backup=Path(backup),
            manifest=Path(manifest),
            plan_path=Path(plan),
            approval_path=Path(approval),
            signed_manifest_path=Path(signed_manifest),
            trusted_public_key_path=Path(manifest_public_key),
            database=Path(database),
            output=Path(output),
            native_scanners=frozenset(implemented()),
            revoked=revoked or (),
        )
    except (ManifestAuthorizationError, ManifestVerificationError) as exc:
        typer.echo(say("olympus: legacy historical import refused: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.NOT_AUTHORIZED) from exc
    except (OSError, sqlite3.Error, ValueError, JobStoreError) as exc:
        typer.echo(say("olympus: legacy historical import invalid: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    typer.echo(
        json.dumps(
            {
                "schema_name": receipt.schema_name,
                "schema_version": receipt.schema_version,
                "engagement_id": receipt.engagement_id,
                "signed_manifest_sha256": receipt.signed_manifest_sha256,
                "imported_count": receipt.imported_count,
                "historical_execution_authorized": receipt.historical_execution_authorized,
                "executable_jobs_created": receipt.executable_jobs_created,
            },
            indent=2,
            sort_keys=True,
        )
    )
