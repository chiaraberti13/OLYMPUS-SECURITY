"""API identities: creation, rotation, expiry, revocation and backup."""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING

import typer

from olympus.core.exit_codes import ExitCode
from olympus.core.i18n import say
from olympus.core.paths import state_file_path
from olympus.integrations.themis_cli.common import DEFAULT_THEMIS_AUDIT_LOG

if TYPE_CHECKING:
    from olympus.themis.identity import IdentityRegister


app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="API identities: scoped credentials with rotation, expiry and revocation.",
)


#: Credential hashes are deployment state, not a report: they follow the
#: state directory rather than the working directory.
DEFAULT_IDENTITY_REGISTER = str(state_file_path("themis-api-identities.json"))


def _identity_register(path: str, *, create: bool = False) -> IdentityRegister:
    from pathlib import Path

    from olympus.themis.identity import IdentityRegister, load_register

    location = Path(path)
    if not location.exists():
        if create:
            return IdentityRegister()
        typer.echo(
            say("olympus: identity register not found: %(location)s", location=location), err=True
        )
        raise typer.Exit(code=ExitCode.USAGE)
    return load_register(location)


def _audit_identity_change(
    audit_path: str,
    *,
    action: str,
    identity_id: str,
    metadata: dict[str, object] | None = None,
) -> None:
    """Audit credential administration by identity, never by credential value."""
    from datetime import UTC, datetime
    from pathlib import Path
    from uuid import uuid4

    from olympus.core.execution import StructuredAuditRecord, append_structured_audit

    append_structured_audit(
        Path(audit_path),
        StructuredAuditRecord(
            timestamp=datetime.now(UTC).isoformat(),
            execution_id=f"identity-{uuid4().hex}",
            action=f"themis.identity.{action}",
            outcome="requested",
            target=identity_id,
            metadata={"identity": identity_id, **(metadata or {})},
        ),
    )


@app.command("init")
def themis_identities_init(
    register_path: str = typer.Option(DEFAULT_IDENTITY_REGISTER, "--file", "-f"),
) -> None:
    """Create an empty identity register (owner-only)."""
    from pathlib import Path

    from olympus.themis.identity import IdentityRegister, save_register

    location = Path(register_path)
    if location.exists():
        typer.echo(
            say("olympus: identity register already exists: %(location)s", location=location),
            err=True,
        )
        raise typer.Exit(code=ExitCode.USAGE)
    save_register(location, IdentityRegister())
    typer.echo(json.dumps({"register": str(location), "identities": 0}, indent=2))


@app.command("backup")
def themis_identities_backup(
    destination: str = typer.Option(..., "--destination", help="New snapshot path."),
    register_path: str = typer.Option(DEFAULT_IDENTITY_REGISTER, "--file", "-f"),
) -> None:
    """Snapshot the identity register (credential hashes) create-only, owner-only."""
    from dataclasses import asdict

    from olympus.themis.identity import IdentityError, backup_register

    try:
        info = backup_register(Path(register_path), Path(destination))
    except (IdentityError, OSError) as exc:
        typer.echo(say("olympus: identity backup refused: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    typer.echo(json.dumps({"snapshot": destination, **asdict(info)}, indent=2))


@app.command("verify-backup")
def themis_identities_verify_backup(
    backup: str = typer.Option(..., "--backup", help="Identity snapshot to validate."),
) -> None:
    """Verify an identity snapshot's contract, scopes and fingerprint."""
    from dataclasses import asdict

    from olympus.themis.identity import IdentityError, verify_register_backup

    try:
        info = verify_register_backup(Path(backup))
    except (IdentityError, OSError, ValueError) as exc:
        typer.echo(say("olympus: identity backup invalid: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    typer.echo(json.dumps({"verified": True, **asdict(info)}, indent=2))


@app.command("restore")
def themis_identities_restore(
    backup: str = typer.Option(..., "--backup", help="Verified identity snapshot."),
    destination: str = typer.Option(..., "--destination", help="New, absent register path."),
) -> None:
    """Restore a snapshot to a new path; stop services before switching config."""
    from dataclasses import asdict

    from olympus.themis.identity import IdentityError, restore_register_backup

    try:
        info = restore_register_backup(Path(backup), Path(destination))
    except (IdentityError, OSError, ValueError) as exc:
        typer.echo(say("olympus: identity restore refused: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    typer.echo(
        json.dumps(
            {
                "restored_to": destination,
                "services_must_be_stopped_before_switching_config": True,
                **asdict(info),
            },
            indent=2,
        )
    )


@app.command("add")
def themis_identities_add(
    identity_id: str = typer.Argument(..., help="Identity name, e.g. 'ops-console'."),
    scopes: str = typer.Option(
        "jobs:read", "--scopes", help="Comma-separated scopes granted to this identity."
    ),
    rate_limit: int = typer.Option(120, "--rate-limit", min=1, max=100_000),
    expires_in_days: int = typer.Option(
        90,
        "--expires-in-days",
        min=1,
        max=3_650,
        help="Mandatory lifetime of the newly issued credential.",
    ),
    register_path: str = typer.Option(DEFAULT_IDENTITY_REGISTER, "--file", "-f"),
    audit_path: str = typer.Option(DEFAULT_THEMIS_AUDIT_LOG, "--audit"),
) -> None:
    """Add one scoped identity and print its secret exactly once."""
    from pathlib import Path

    from olympus.themis.identity import IdentityError, add_identity, save_register

    register = _identity_register(register_path, create=True)
    try:
        updated, secret = add_identity(
            register,
            identity_id=identity_id,
            scopes=[item.strip() for item in scopes.split(",") if item.strip()],
            rate_limit_per_minute=rate_limit,
            expires_in_days=expires_in_days,
        )
    except IdentityError as exc:
        typer.echo(say("olympus: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    identity = updated.find(identity_id)
    _audit_identity_change(
        audit_path,
        action="created",
        identity_id=identity_id,
        metadata={
            "not_after": identity.not_after.isoformat()
            if identity and identity.not_after
            else None,
            "scopes": sorted(identity.scopes) if identity else [],
        },
    )
    save_register(Path(register_path), updated)
    _emit_secret(identity_id, secret, "created")


@app.command("rotate")
def themis_identities_rotate(
    identity_id: str = typer.Argument(...),
    overlap_seconds: int = typer.Option(
        300,
        "--overlap-seconds",
        min=0,
        max=3_600,
        help="How long the previous secret keeps working; 0 revokes it immediately.",
    ),
    expires_in_days: int = typer.Option(
        90,
        "--expires-in-days",
        min=1,
        max=3_650,
        help="Mandatory lifetime of the replacement credential.",
    ),
    register_path: str = typer.Option(DEFAULT_IDENTITY_REGISTER, "--file", "-f"),
    audit_path: str = typer.Option(DEFAULT_THEMIS_AUDIT_LOG, "--audit"),
) -> None:
    """Issue a new secret, keeping the old one valid for a bounded overlap."""
    from pathlib import Path

    from olympus.themis.identity import IdentityError, rotate_identity, save_register

    try:
        updated, secret = rotate_identity(
            _identity_register(register_path),
            identity_id,
            overlap_seconds=overlap_seconds,
            expires_in_days=expires_in_days,
        )
    except IdentityError as exc:
        typer.echo(say("olympus: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    identity = updated.find(identity_id)
    _audit_identity_change(
        audit_path,
        action="rotated",
        identity_id=identity_id,
        metadata={
            "overlap_seconds": overlap_seconds,
            "not_after": identity.not_after.isoformat()
            if identity and identity.not_after
            else None,
        },
    )
    save_register(Path(register_path), updated)
    _emit_secret(identity_id, secret, "rotated")


@app.command("revoke")
def themis_identities_revoke(
    identity_id: str = typer.Argument(...),
    register_path: str = typer.Option(DEFAULT_IDENTITY_REGISTER, "--file", "-f"),
    audit_path: str = typer.Option(DEFAULT_THEMIS_AUDIT_LOG, "--audit"),
) -> None:
    """Revoke an identity immediately, including any secret still rotating."""
    from pathlib import Path

    from olympus.themis.identity import IdentityError, revoke_identity, save_register

    try:
        updated = revoke_identity(
            _identity_register(register_path),
            identity_id,
        )
    except IdentityError as exc:
        typer.echo(say("olympus: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    _audit_identity_change(audit_path, action="revoked", identity_id=identity_id)
    save_register(Path(register_path), updated)
    typer.echo(json.dumps({"identity_id": identity_id, "revoked": True}, indent=2))


@app.command("list")
def themis_identities_list(
    register_path: str = typer.Option(DEFAULT_IDENTITY_REGISTER, "--file", "-f"),
) -> None:
    """List identities, their scopes and status. Secrets are never stored."""
    register = _identity_register(register_path)
    identities = register.public_view()
    typer.echo(
        json.dumps({"count": len(identities), "identities": identities}, indent=2, sort_keys=True)
    )


def _emit_secret(identity_id: str, secret: str, action: str) -> None:
    """Print a credential once; only its SHA-256 is written to the register."""
    typer.echo(
        json.dumps(
            {
                "identity_id": identity_id,
                "action": action,
                "secret": secret,
                "notice": "store this secret now: only its hash is kept on disk",
            },
            indent=2,
        )
    )
