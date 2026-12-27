"""The Themis API and web servers, and the database migration."""

from __future__ import annotations

import json
from pathlib import Path

import typer

from olympus.core.exit_codes import ExitCode
from olympus.core.i18n import say
from olympus.integrations.themis_cli.common import DEFAULT_THEMIS_AUDIT_LOG, read_api_key

app = typer.Typer(add_completion=False)


@app.command("api")
def themis_api(
    database: str = typer.Option(".olympus/themis-jobs.sqlite3", "--database", "-d"),
    scope_directory: str = typer.Option(".olympus/scopes", "--scope-directory"),
    host: str = typer.Option("127.0.0.1", "--host"),
    port: int = typer.Option(8443, "--port", min=1, max=65_535),
    max_concurrent_requests: int = typer.Option(64, "--max-concurrent-requests", min=1, max=4_096),
    api_key_env: str = typer.Option("OLYMPUS_THEMIS_API_KEY", "--api-key-env"),
    api_key_scopes: str = typer.Option(
        "capabilities:read",
        "--api-key-scopes",
        help="Comma-separated permissions for the shared API key (default: capabilities:read).",
    ),
    identities: str = typer.Option(
        "", "--identities", help="Identity register with scoped, revocable credentials."
    ),
    oidc_issuer: str = typer.Option("", "--oidc-issuer", help="Pinned HTTPS OIDC issuer."),
    oidc_audience: str = typer.Option("", "--oidc-audience", help="Required OIDC audience."),
    oidc_jwks: str = typer.Option(
        "", "--oidc-jwks", help="Pinned local JWKS file; discovery is disabled."
    ),
    audit: str = typer.Option(
        DEFAULT_THEMIS_AUDIT_LOG, "--audit", help="Redacted per-request audit log."
    ),
    engagement_storage: str = typer.Option(
        "",
        "--engagement-storage",
        help="Directory holding the shared engagements database; enables the "
        "engagement read endpoints and engagement-derived scope enforcement.",
    ),
    apollo_rules: str = typer.Option(
        "",
        "--apollo-rules",
        help="Server-owned Apollo rule directory; enables versioned rule-list and "
        "offline evaluation API endpoints.",
    ),
    manifest_public_key: str = typer.Option(
        "",
        "--manifest-public-key",
        help="Pinned Ed25519 approver public key; requires --engagement-storage and "
        "signed manifests on API job submissions.",
    ),
    evidence_directory: str = typer.Option(
        "",
        "--evidence-directory",
        help="Worker evidence directory exposed read-only through verified job evidence endpoints.",
    ),
    evidence_public_key: str = typer.Option(
        "",
        "--evidence-public-key",
        help="Pinned Ed25519 public key for --evidence-directory; never a private key.",
    ),
    minerva_custody_public_key: str = typer.Option(
        "",
        "--minerva-custody-public-key",
        help="File holding a hex-encoded Ed25519 custody verification public key "
        "(not a secret); enables Minerva ledger signature verification over the API.",
    ),
    cors_allow_origin: list[str] = typer.Option(
        [],
        "--cors-allow-origin",
        help="Exact browser Origin (scheme://host[:port]) allowed to call the API "
        "cross-origin; repeatable. Empty (default) emits no CORS headers; the "
        "wildcard '*' is rejected.",
    ),
    ssl_certfile: str = typer.Option("", "--ssl-certfile"),
    ssl_keyfile: str = typer.Option("", "--ssl-keyfile"),
) -> None:
    """Serve the authenticated native Themis API.

    Non-loopback binds require both a TLS certificate and key. Credentials come
    from an identity register or a single environment variable, never from the
    command line.
    """
    import ipaddress

    from olympus.core.fileio import read_regular_text
    from olympus.engagements.store import ENGAGEMENTS_DB_NAME

    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host.lower() == "localhost"
    if not loopback and not (ssl_certfile and ssl_keyfile):
        typer.echo(
            say("olympus: non-loopback Themis API binds require TLS certificate and key"),
            err=True,
        )
        raise typer.Exit(code=ExitCode.USAGE)
    api_key = read_api_key(api_key_env)
    if not api_key and not identities:
        typer.echo(
            say(
                "olympus: set %(api_key_env)s or pass --identities with a credential register",
                api_key_env=api_key_env,
            ),
            err=True,
        )
        raise typer.Exit(code=ExitCode.USAGE)

    try:
        import uvicorn

        from olympus.themis.api import ApiSettings, create_app

        application = create_app(
            ApiSettings(
                database=Path(database),
                scope_directory=Path(scope_directory),
                api_key=api_key,
                api_key_scopes=tuple(
                    scope.strip() for scope in api_key_scopes.split(",") if scope.strip()
                ),
                identities_path=Path(identities) if identities else None,
                oidc_issuer=oidc_issuer or None,
                oidc_audience=oidc_audience or None,
                oidc_jwks_path=Path(oidc_jwks) if oidc_jwks else None,
                audit_path=Path(audit) if audit else None,
                engagements_database=(
                    Path(engagement_storage) / ENGAGEMENTS_DB_NAME if engagement_storage else None
                ),
                apollo_rules_directory=Path(apollo_rules) if apollo_rules else None,
                trusted_manifest_public_key_pem=(
                    read_regular_text(
                        Path(manifest_public_key),
                        max_bytes=64 * 1024,
                        label="manifest public key",
                    )
                    if manifest_public_key
                    else None
                ),
                evidence_directory=Path(evidence_directory) if evidence_directory else None,
                evidence_public_key_pem=(
                    read_regular_text(
                        Path(evidence_public_key),
                        max_bytes=16 * 1024,
                        label="evidence verification public key",
                    )
                    if evidence_public_key
                    else None
                ),
                minerva_custody_public_key_hex=(
                    read_regular_text(
                        Path(minerva_custody_public_key),
                        max_bytes=1024,
                        label="custody verification public key",
                    ).strip()
                    if minerva_custody_public_key
                    else None
                ),
                max_concurrent_requests=max_concurrent_requests,
                cors_allowed_origins=tuple(
                    origin.strip() for origin in cors_allow_origin if origin.strip()
                ),
            )
        )
    except (ImportError, OSError, ValueError) as exc:
        typer.echo(
            say(
                'olympus: native API unavailable: %(exc)s; install with pip install -e ".[api]"',
                exc=exc,
            ),
            err=True,
        )
        raise typer.Exit(code=ExitCode.USAGE) from exc

    uvicorn.run(
        application,
        host=host,
        port=port,
        ssl_certfile=ssl_certfile or None,
        ssl_keyfile=ssl_keyfile or None,
        proxy_headers=False,
        server_header=False,
    )


@app.command("serve")
@app.command("web")
def themis_web(
    database: str = typer.Option(".olympus/themis-jobs.sqlite3", "--database", "-d"),
    scope_directory: str = typer.Option(".olympus/scopes", "--scope-directory"),
    host: str = typer.Option("127.0.0.1", "--host"),
    port: int = typer.Option(8600, "--port", min=1, max=65_535),
    max_concurrent_requests: int = typer.Option(64, "--max-concurrent-requests", min=1, max=4_096),
    api_key_env: str = typer.Option("OLYMPUS_THEMIS_API_KEY", "--api-key-env"),
    api_key_scopes: str = typer.Option(
        "capabilities:read",
        "--api-key-scopes",
        help="Comma-separated permissions for the shared API key (default: capabilities:read).",
    ),
    identities: str = typer.Option(
        "", "--identities", help="Identity register with scoped, revocable credentials."
    ),
    oidc_issuer: str = typer.Option("", "--oidc-issuer", help="Pinned HTTPS OIDC issuer."),
    oidc_audience: str = typer.Option("", "--oidc-audience", help="Required OIDC audience."),
    oidc_jwks: str = typer.Option(
        "", "--oidc-jwks", help="Pinned local JWKS file; discovery is disabled."
    ),
    audit: str = typer.Option(
        DEFAULT_THEMIS_AUDIT_LOG, "--audit", help="Redacted per-request audit log."
    ),
    engagement_storage: str = typer.Option(
        "",
        "--engagement-storage",
        help="Directory holding the shared engagements database; enables the "
        "engagement pages and engagement-derived scope enforcement.",
    ),
    manifest_public_key: str = typer.Option(
        "",
        "--manifest-public-key",
        help="Pinned Ed25519 approver public key; requires --engagement-storage and "
        "makes every Web job require a signed manifest.",
    ),
    evidence_directory: str = typer.Option(
        "",
        "--evidence-directory",
        help="Worker evidence directory shown read-only after pinned-key verification.",
    ),
    evidence_public_key: str = typer.Option(
        "",
        "--evidence-public-key",
        help="Pinned Ed25519 public key for --evidence-directory; never a private key.",
    ),
    findings_directory: str = typer.Option(
        "",
        "--findings-directory",
        help="Directory of core.Finding JSON bundles to review in the browser; "
        "enables the Findings pages (read-only producer artifacts).",
    ),
    findings_storage: str = typer.Option(
        "",
        "--findings-storage",
        help="Append-only SQLite finding-lifecycle store; enables recording "
        "triage decisions (status transitions) from the browser.",
    ),
    baseline_directory: str = typer.Option(
        "",
        "--baseline-directory",
        help="Directory of core.Finding JSON bundles from an earlier run; enables "
        "the Scan diff page (new/resolved/persistent vs the current findings).",
    ),
    incidents_directory: str = typer.Option(
        "",
        "--incidents-directory",
        help="Directory of core.Incident JSON documents (olympus minerva triage "
        "output); enables the dashboard incidents-by-status widget for an "
        "incidents:read identity (read-only producer artifacts).",
    ),
    apollo_rules: str = typer.Option(
        "",
        "--apollo-rules",
        help="Server-owned Apollo rule directory; enables the authenticated detection workbench.",
    ),
    minerva_custody_public_key: str = typer.Option(
        "",
        "--minerva-custody-public-key",
        help="File holding a hex-encoded Ed25519 custody verification public key "
        "(not a secret); enables Minerva ledger signature verification in the Web UI.",
    ),
    trusted_proxy: list[str] = typer.Option(
        [],
        "--trusted-proxy",
        help="IP or CIDR of a reverse proxy in front of the Web UI; repeatable. Its "
        "X-Forwarded-For then identifies who is signing in. Without it, everyone "
        "behind the proxy shares one sign-in limit.",
    ),
    ssl_certfile: str = typer.Option("", "--ssl-certfile"),
    ssl_keyfile: str = typer.Option("", "--ssl-keyfile"),
) -> None:
    """Serve the native Themis web control plane (browser UI over the same core).

    A browser-driven job is run through the identical scope gate, authorization
    check, sandbox and redacted audit trail as the CLI. Non-loopback binds
    require both a TLS certificate and key; credentials come from an identity
    register or a single environment variable, never from the command line.
    """
    import ipaddress

    from olympus.core.fileio import read_regular_text
    from olympus.engagements.store import ENGAGEMENTS_DB_NAME

    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host.lower() == "localhost"
    if not loopback and not (ssl_certfile and ssl_keyfile):
        typer.echo(
            say("olympus: non-loopback Themis web binds require TLS certificate and key"),
            err=True,
        )
        raise typer.Exit(code=ExitCode.USAGE)
    api_key = read_api_key(api_key_env)
    if not api_key and not identities:
        typer.echo(
            say(
                "olympus: set %(api_key_env)s or pass --identities with a credential register",
                api_key_env=api_key_env,
            ),
            err=True,
        )
        raise typer.Exit(code=ExitCode.USAGE)

    try:
        import uvicorn

        from olympus.themis.api import ApiSettings
        from olympus.themis.web import create_web_app

        application = create_web_app(
            ApiSettings(
                database=Path(database),
                scope_directory=Path(scope_directory),
                api_key=api_key,
                api_key_scopes=tuple(
                    scope.strip() for scope in api_key_scopes.split(",") if scope.strip()
                ),
                identities_path=Path(identities) if identities else None,
                oidc_issuer=oidc_issuer or None,
                oidc_audience=oidc_audience or None,
                oidc_jwks_path=Path(oidc_jwks) if oidc_jwks else None,
                audit_path=Path(audit) if audit else None,
                engagements_database=(
                    Path(engagement_storage) / ENGAGEMENTS_DB_NAME if engagement_storage else None
                ),
                trusted_manifest_public_key_pem=(
                    read_regular_text(
                        Path(manifest_public_key),
                        max_bytes=64 * 1024,
                        label="manifest public key",
                    )
                    if manifest_public_key
                    else None
                ),
                evidence_directory=Path(evidence_directory) if evidence_directory else None,
                evidence_public_key_pem=(
                    read_regular_text(
                        Path(evidence_public_key),
                        max_bytes=16 * 1024,
                        label="evidence verification public key",
                    )
                    if evidence_public_key
                    else None
                ),
                findings_directory=Path(findings_directory) if findings_directory else None,
                findings_database=Path(findings_storage) if findings_storage else None,
                baseline_findings_directory=(
                    Path(baseline_directory) if baseline_directory else None
                ),
                incidents_directory=(Path(incidents_directory) if incidents_directory else None),
                apollo_rules_directory=Path(apollo_rules) if apollo_rules else None,
                minerva_custody_public_key_hex=(
                    read_regular_text(
                        Path(minerva_custody_public_key),
                        max_bytes=1024,
                        label="custody verification public key",
                    ).strip()
                    if minerva_custody_public_key
                    else None
                ),
                max_concurrent_requests=max_concurrent_requests,
                trusted_proxies=tuple(trusted_proxy),
            )
        )
    except (ImportError, OSError, ValueError, RuntimeError) as exc:
        typer.echo(
            say(
                'olympus: native web unavailable: %(exc)s; install with pip install -e ".[api]"',
                exc=exc,
            ),
            err=True,
        )
        raise typer.Exit(code=ExitCode.USAGE) from exc

    uvicorn.run(
        application,
        host=host,
        port=port,
        ssl_certfile=ssl_certfile or None,
        ssl_keyfile=ssl_keyfile or None,
        proxy_headers=False,
        server_header=False,
    )


@app.command("migrate")
def themis_migrate(
    database: str = typer.Option(".olympus/themis-jobs.sqlite3", "--database", "-d"),
) -> None:
    """Create or upgrade the native SQLite job schema without losing jobs."""
    import sqlite3

    from olympus.themis.jobs import JobStoreError
    from olympus.themis.runtime import migrate_jobs

    try:
        result = migrate_jobs(database)
    except (OSError, sqlite3.Error, ValueError, JobStoreError) as exc:
        typer.echo(say("olympus: native migration refused: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    typer.echo(json.dumps(result.to_dict(), indent=2, sort_keys=True))
