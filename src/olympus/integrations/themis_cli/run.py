"""One authorized scan from the command line."""

from __future__ import annotations

import json
from pathlib import Path

import typer

from olympus.core.coverage import RunStatus, classify_run_status, exit_code_for
from olympus.core.execution import safe_terminal_text
from olympus.core.exit_codes import ExitCode
from olympus.core.i18n import say
from olympus.integrations.themis_cli.common import DEFAULT_THEMIS_AUDIT_LOG

app = typer.Typer(add_completion=False)


def _authorize_direct_live_run(
    *,
    signed_manifest_path: Path,
    trusted_public_key_path: Path,
    engagement_storage: Path,
    scanner: str,
    target: str,
    audit_path: Path | None,
) -> tuple[str, str]:
    """Authorize and retain provenance for a direct live scanner invocation."""
    import sqlite3
    from datetime import UTC, datetime
    from uuid import uuid4

    from olympus.core.execution import StructuredAuditRecord, append_structured_audit
    from olympus.core.fileio import read_regular_text
    from olympus.engagements.manifest import SignedEngagementManifest
    from olympus.engagements.store import (
        ENGAGEMENTS_DB_NAME,
        MAX_DOCUMENT_BYTES,
        SqliteEngagementStore,
    )

    job_id = f"THEMIS-{uuid4().hex.upper()}"
    digest: str | None = None
    store: SqliteEngagementStore | None = None
    try:
        signed = SignedEngagementManifest.model_validate_json(
            read_regular_text(
                signed_manifest_path,
                max_bytes=MAX_DOCUMENT_BYTES,
                label="signed engagement manifest",
            )
        )
        digest = signed.manifest_sha256
        trusted_public_key = read_regular_text(
            trusted_public_key_path,
            max_bytes=64 * 1024,
            label="manifest public key",
        )
        store = SqliteEngagementStore(engagement_storage / ENGAGEMENTS_DB_NAME)
        store.authorize_and_save_manifest(
            signed,
            trusted_public_key_pem=trusted_public_key,
            target=target,
            technique=scanner,
            now=datetime.now(UTC),
        )
    except (OSError, sqlite3.Error, ValueError) as exc:
        if audit_path is not None:
            metadata: dict[str, object] = {
                "job_id": job_id,
                "scanner": scanner,
                "error_type": type(exc).__name__,
            }
            if digest is not None:
                metadata["manifest_sha256"] = digest
            append_structured_audit(
                audit_path,
                StructuredAuditRecord(
                    timestamp=datetime.now(UTC).isoformat(),
                    execution_id=job_id,
                    action="themis.manifest-authorization",
                    outcome="refused",
                    target=target,
                    metadata=metadata,
                ),
            )
        raise
    finally:
        if store is not None:
            store.close()

    if digest is None:  # defensive: successful parsing always assigns the digest
        raise RuntimeError("signed-manifest authorization completed without a digest")
    if audit_path is not None:
        append_structured_audit(
            audit_path,
            StructuredAuditRecord(
                timestamp=datetime.now(UTC).isoformat(),
                execution_id=job_id,
                action="themis.manifest-authorization",
                outcome="authorized",
                target=target,
                metadata={
                    "job_id": job_id,
                    "manifest_sha256": digest,
                    "scanner": scanner,
                },
            ),
        )
    return job_id, digest


def _enforce_engine_preflight(scanner: str, *, target: str, audit_path: Path | None) -> None:
    """Fail-closed engine preflight before a direct live scan touches the network (TOOLS-4.1).

    Runs the shared, offline verdict (``olympus.engines.preflight``) for the mandatory
    engines (``nmap``/``nuclei``/``httpx``) plus the named scanner when Olympus governs it.
    If any required engine is missing, the wrong tool, a version/commit mismatch or a broken
    data pin, it writes a redacted audit record and exits with
    :data:`~olympus.core.exit_codes.ExitCode.ENGINE_MISSING` (8): the scan never launches and
    no target resolution or network I/O happens. Host inspection is injected through
    :func:`~olympus.engines.host.system_environment`, so the check performs no target I/O; an
    ungoverned scanner name adds nothing beyond the mandatory baseline rather than failing.
    """
    from datetime import UTC, datetime

    from olympus.core.execution import StructuredAuditRecord, append_structured_audit
    from olympus.engines.host import system_environment
    from olympus.engines.preflight import preflight_for_scanner

    verdict = preflight_for_scanner(system_environment(), scanner)
    if verdict.ok:
        return
    if audit_path is not None:
        append_structured_audit(
            audit_path,
            StructuredAuditRecord(
                timestamp=datetime.now(UTC).isoformat(),
                execution_id=f"preflight-{scanner}",
                action="themis.engine-preflight",
                outcome="refused",
                target=target,
                metadata=verdict.audit_metadata(),
            ),
        )
    blocking = ", ".join(f"{status.name} ({status.state.value})" for status in verdict.blocking)
    typer.echo(
        safe_terminal_text(
            say(
                "olympus: engine preflight failed, scan not launched — required engine "
                "not ready: %(blocking)s",
                blocking=blocking,
            )
        ),
        err=True,
    )
    for status in verdict.blocking:
        if status.install_command:
            typer.echo(
                safe_terminal_text(
                    say(
                        "  install %(status)s: %(install_command)s",
                        status=status.name,
                        install_command=status.install_command,
                    )
                ),
                err=True,
            )
    raise typer.Exit(code=int(ExitCode.ENGINE_MISSING))


@app.command("run")
def themis_run(
    scanner: str = typer.Argument(..., help="Scanner name (see 'olympus themis run --list')."),
    target: str = typer.Option("", "--target", help="Authorized target (host/url/domain)."),
    kind: str = typer.Option("host", "--kind", help="Target kind: host, url, or domain."),
    scope: str = typer.Option("", "--scope", help="Versioned Themis scope JSON file."),
    engine_profile: str | None = typer.Option(
        None,
        "--engine-profile",
        help="Named engine profile from its manifest, e.g. nuclei 'quick'. Default: the full run.",
    ),
    timeout: float | None = typer.Option(
        None,
        "--timeout",
        help=(
            "Per-process timeout in seconds. Default 300, or the engine's measured value "
            "when its manifest is reviewed (nuclei: 1200)."
        ),
    ),
    deadline: float | None = typer.Option(
        None, "--deadline", help="Overall scan deadline in seconds (default 600, or timeout+300)."
    ),
    max_scope_bytes: int = typer.Option(1_000_000, "--max-scope-bytes"),
    max_output_bytes: int = typer.Option(5_000_000, "--max-output-bytes"),
    max_findings: int = typer.Option(10_000, "--max-findings"),
    output: str = typer.Option("", "--output", help="Optional private versioned result JSON."),
    audit: str = typer.Option(
        DEFAULT_THEMIS_AUDIT_LOG, "--audit", help="Redacted structured audit log."
    ),
    signed_manifest: str = typer.Option(
        "",
        "--signed-manifest",
        help="Signed engagement manifest required for direct live execution.",
    ),
    manifest_public_key: str = typer.Option(
        "",
        "--manifest-public-key",
        help="Pinned Ed25519 approver public key required for direct live execution.",
    ),
    engagement_storage: str = typer.Option(
        "",
        "--engagement-storage",
        help="Directory holding the durable signed-manifest and revocation store.",
    ),
    lab_policy: str = typer.Option(
        "",
        "--lab-policy",
        help="Explicit signed policy file for a direct live scan limited to declared lab CIDRs.",
    ),
    evidence: str = typer.Option(
        "",
        "--evidence",
        help=(
            "Write a signed evidence manifest for this run (and PATH.sig). Needs "
            "OLYMPUS_EVIDENCE_SIGNING_KEY_FILE to name an Ed25519 private key; without it "
            "the run is refused before it starts."
        ),
    ),
    i_am_authorized: bool = typer.Option(
        False, "--i-am-authorized", help="Confirm documented authorization for a real scan."
    ),
    simulate: bool = typer.Option(
        False, "--simulate", help="Explicitly produce ILLUSTRATIVE output (never a real scan)."
    ),
    list_scanners: bool = typer.Option(
        False, "--list", help="List scanners with a native execution adapter and exit."
    ),
) -> None:
    """Run a real scanner with explicit execution states (never implicit simulation).

    States: live / unavailable / failed / disabled / simulation. Simulation is
    only ever produced with --simulate; a missing
    binary yields 'unavailable', and live-disabled yields 'disabled' — never
    fabricated findings.
    """
    import sqlite3
    from pathlib import Path

    from olympus.core.execution import AuthorizationRequiredError, CancellationRequested
    from olympus.engines.evidence import EvidenceError
    from olympus.themis import config as themis_config
    from olympus.themis.application import (
        ThemisApplicationService,
        ThemisRunRequest,
        ThemisScopeError,
    )
    from olympus.themis.config import ThemisConfigError
    from olympus.themis.registry import UnknownScannerError, implemented
    from olympus.themis.sandbox import SandboxError
    from olympus.themis.scope import (
        OutOfScopeError,
        SsrfBlockedError,
        TargetResolutionError,
        TargetValidationError,
    )

    if list_scanners:
        typer.echo(json.dumps({"implemented": implemented()}, indent=2, sort_keys=True))
        return
    if not target:
        typer.echo(say("olympus: --target is required (or use --list)"), err=True)
        raise typer.Exit(code=ExitCode.USAGE)
    if not scope:
        typer.echo(say("olympus: --scope is required for every real or simulated target"), err=True)
        raise typer.Exit(code=ExitCode.USAGE)
    try:
        live_scans = themis_config.live_enabled()
    except ThemisConfigError as exc:
        typer.echo(say("olympus: Themis execution error: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.FAILED) from exc

    evidence_signer = None
    if evidence:
        from olympus.engines.evidence import signer_from_environment

        try:
            evidence_signer = signer_from_environment()
        except EvidenceError as exc:
            typer.echo(safe_terminal_text(say("olympus: %(exc)s", exc=exc)), err=True)
            raise typer.Exit(code=ExitCode.USAGE) from exc

    job_id: str | None = None
    manifest_sha256: str | None = None
    lab_policy_sha256: str | None = None
    lab_activation_signature: str | None = None
    lab_allowed_cidrs: tuple[str, ...] = ()
    if live_scans and not simulate:
        if not i_am_authorized:
            typer.echo(say("olympus: direct live execution requires --i-am-authorized"), err=True)
            raise typer.Exit(code=ExitCode.NOT_AUTHORIZED)
        manifest_options = bool(signed_manifest or manifest_public_key or engagement_storage)
        if lab_policy and manifest_options:
            typer.echo(
                say(
                    "olympus: --lab-policy and signed-manifest authorization are mutually exclusive"
                ),
                err=True,
            )
            raise typer.Exit(code=ExitCode.NOT_AUTHORIZED)
        if lab_policy:
            from olympus.core.policy import PolicyError
            from olympus.themis.lab import load_lab_execution_profile

            try:
                lab_profile = load_lab_execution_profile(Path(lab_policy))
            except (OSError, PolicyError, ValueError) as exc:
                typer.echo(
                    safe_terminal_text(say("olympus: lab authorization refused: %(exc)s", exc=exc)),
                    err=True,
                )
                raise typer.Exit(code=ExitCode.NOT_AUTHORIZED) from exc
            lab_policy_sha256 = lab_profile.policy_sha256
            lab_activation_signature = lab_profile.activation_signature
            lab_allowed_cidrs = lab_profile.allowed_networks
        elif not signed_manifest or not manifest_public_key or not engagement_storage:
            typer.echo(
                say(
                    "olympus: direct live execution requires --signed-manifest, "
                    "--manifest-public-key and --engagement-storage, or an explicit "
                    "--lab-policy"
                ),
                err=True,
            )
            raise typer.Exit(code=ExitCode.NOT_AUTHORIZED)
        try:
            if not lab_policy:
                job_id, manifest_sha256 = _authorize_direct_live_run(
                    signed_manifest_path=Path(signed_manifest),
                    trusted_public_key_path=Path(manifest_public_key),
                    engagement_storage=Path(engagement_storage),
                    scanner=scanner,
                    target=target,
                    audit_path=Path(audit) if audit else None,
                )
        except (OSError, sqlite3.Error, ValueError) as exc:
            typer.echo(
                safe_terminal_text(say("olympus: signed authorization refused: %(exc)s", exc=exc)),
                err=True,
            )
            raise typer.Exit(code=ExitCode.NOT_AUTHORIZED) from exc
        # Fail-closed engine preflight (TOOLS-4.1): a direct live scan must not reach the
        # target when a required engine is missing/unusable. Runs after authorization and
        # before any resolution or network I/O, so an unauthorized caller learns nothing.
        _enforce_engine_preflight(scanner, target=target, audit_path=Path(audit) if audit else None)
        if not evidence or evidence_signer is None:
            typer.echo(
                say(
                    "olympus: direct live execution requires --evidence and "
                    "OLYMPUS_EVIDENCE_SIGNING_KEY_FILE"
                ),
                err=True,
            )
            raise typer.Exit(code=ExitCode.USAGE)
    try:
        result = ThemisApplicationService().run(
            ThemisRunRequest(
                scanner=scanner,
                target=target,
                target_kind=kind,
                scope_path=Path(scope),
                authorized=i_am_authorized,
                live_enabled=live_scans,
                job_id=job_id,
                manifest_sha256=manifest_sha256,
                lab_policy_sha256=lab_policy_sha256,
                lab_activation_signature=lab_activation_signature,
                lab_allowed_cidrs=lab_allowed_cidrs,
                simulate=simulate,
                output_path=Path(output) if output else None,
                audit_path=Path(audit) if audit else None,
                timeout_seconds=timeout,
                deadline_seconds=deadline,
                engine_profile=engine_profile,
                max_scope_bytes=max_scope_bytes,
                max_output_bytes=max_output_bytes,
                max_findings=max_findings,
                evidence_path=Path(evidence) if evidence else None,
                evidence_signer=evidence_signer,
            )
        )
    except (OutOfScopeError, SsrfBlockedError) as exc:
        typer.echo(say("olympus: blocked, out of scope: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.OUT_OF_SCOPE) from exc
    except (TargetResolutionError, TargetValidationError) as exc:
        typer.echo(say("olympus: invalid target: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    except AuthorizationRequiredError as exc:
        typer.echo(say("olympus: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.NOT_AUTHORIZED) from exc
    except UnknownScannerError as exc:
        typer.echo(say("olympus: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    except CancellationRequested as exc:
        typer.echo(say("olympus: Themis execution cancelled: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.CANCELLED) from exc
    except SandboxError as exc:
        typer.echo(say("olympus: scanner isolation refused: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.FAILED) from exc
    except ThemisScopeError as exc:
        typer.echo(safe_terminal_text(say("olympus: %(exc)s", exc=exc)), err=True)
        typer.echo(
            say("olympus: create a valid file with: olympus scope init themis --allow <host>"),
            err=True,
        )
        raise typer.Exit(code=ExitCode.USAGE) from exc
    except (EvidenceError, ThemisConfigError, OSError, TimeoutError, ValueError) as exc:
        typer.echo(say("olympus: Themis execution error: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.FAILED) from exc

    typer.echo(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    raise typer.Exit(code=_scan_exit_code(result))


def _scan_exit_code(result: object) -> ExitCode:
    from olympus.themis.states import ExecutionState

    state = getattr(result, "state", None)
    findings = getattr(result, "findings", [])
    if state in {ExecutionState.FAILED, ExecutionState.UNAVAILABLE}:
        return exit_code_for(RunStatus.FAILED)
    if state is ExecutionState.DISABLED:
        return ExitCode.NOT_AUTHORIZED
    if state is ExecutionState.LIVE:
        if getattr(result, "partial", False):
            return exit_code_for(RunStatus.PARTIAL)
        return exit_code_for(classify_run_status(len(findings)))
    return ExitCode.OK
