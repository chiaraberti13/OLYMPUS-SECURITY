"""Dependencies, deployment information and environment diagnosis."""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path

import typer

from olympus.core.diagnostics import Check, Report, check_binary, check_python_module
from olympus.core.execution import safe_terminal_text
from olympus.core.exit_codes import ExitCode
from olympus.core.i18n import say
from olympus.integrations import scanners as scanner_registry
from olympus.integrations.themis_cli.common import emit_report, read_api_key, report_flag

app = typer.Typer(add_completion=False)


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    return True


@app.command("deps")
def themis_deps() -> None:
    """Report Themis runtime dependencies: web stack, services, and scanner binaries."""
    report = Report("themis deps")
    for module in ("fastapi", "uvicorn", "jinja2", "multipart"):
        report.add(check_python_module(module, optional=True))
    for spec in scanner_registry.REGISTRY:
        if spec.binary:
            report.add(check_binary(spec.binary, optional=True))
    emit_report(report)


@app.command("info")
def themis_info() -> None:
    """Show where Themis lives and whether its stack is importable."""
    import importlib.util

    from olympus.themis.jobs import SCHEMA_VERSION

    importable = importlib.util.find_spec("fastapi") is not None
    binaries = sum(1 for s in scanner_registry.REGISTRY if s.available())
    payload = {
        "name": "Themis (native Olympus control plane)",
        "runtime": "native",
        "vendor_required": False,
        "job_schema_version": SCHEMA_VERSION,
        "queue_backend": "sqlite",
        "scanners": len(scanner_registry.REGISTRY),
        "scanner_binaries_available": binaries,
        "web_stack_importable": importable,
        "install_hint": 'pip install "olympus-security[themis]"',
        "docker_compose": "docker-compose.yml (services: themis-migrate, themis-api, "
        "themis-app, themis-worker)",
    }
    typer.echo(json.dumps(payload, indent=2, sort_keys=True))


@app.command("scan")
def themis_scan(
    target: str = typer.Option(..., "--target", help="Authorized target to scan."),
    scanner: str = typer.Option(..., "--scanner", help="Ready specialist engine."),
    scope_id: str = typer.Option(..., "--scope-id", help="Server-registered scope identifier."),
    kind: str = typer.Option("host", "--kind", help="Target kind: host, domain or url."),
    base_url: str = typer.Option(
        "http://127.0.0.1:8443", "--url", help="Base URL of the native Themis API."
    ),
    api_key_env: str = typer.Option("OLYMPUS_THEMIS_API_KEY", "--api-key-env"),
    i_am_authorized: bool = typer.Option(False, "--i-am-authorized"),
) -> None:
    """Submit authorized work to the native Themis API."""
    import ipaddress
    import urllib.error
    import urllib.request
    from urllib.parse import urlparse

    if not i_am_authorized:
        typer.echo(say("olympus: API scan submission requires --i-am-authorized"), err=True)
        raise typer.Exit(code=ExitCode.NOT_AUTHORIZED)
    api_key = read_api_key(api_key_env)
    if not api_key:
        typer.echo(
            say(
                "olympus: required API key environment variable is not set: %(api_key_env)s",
                api_key_env=api_key_env,
            ),
            err=True,
        )
        raise typer.Exit(code=ExitCode.USAGE)
    parsed = urlparse(base_url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        typer.echo(say("olympus: Themis API URL must be an absolute HTTP(S) URL"), err=True)
        raise typer.Exit(code=ExitCode.USAGE)
    try:
        loopback = ipaddress.ip_address(parsed.hostname).is_loopback
    except ValueError:
        loopback = parsed.hostname.lower() == "localhost"
    if parsed.scheme != "https" and not loopback:
        typer.echo(say("olympus: remote Themis API connections require HTTPS"), err=True)
        raise typer.Exit(code=ExitCode.USAGE)

    body: dict[str, object] = {
        "scanner": scanner,
        "target": target,
        "target_kind": kind,
        "scope_id": scope_id,
        "authorized": True,
    }
    request = urllib.request.Request(  # noqa: S310 - scheme is operator-provided base URL
        f"{base_url.rstrip('/')}/api/v1/jobs",
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-Olympus-API-Key": api_key},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:  # noqa: S310
            payload = response.read().decode("utf-8", "replace")
            typer.echo(payload)
    except urllib.error.HTTPError as exc:
        # The server rejected the request (e.g. auth/scope/schema) — surface it.
        with exc:
            detail = exc.read().decode("utf-8", "replace")
        typer.echo(
            safe_terminal_text(
                say(
                    "olympus: Themis server returned %(code)s: %(detail)s",
                    code=exc.code,
                    detail=detail,
                )
            ),
            err=True,
        )
        raise typer.Exit(code=ExitCode.FINDINGS) from exc
    except urllib.error.URLError as exc:
        typer.echo(
            say(
                "olympus: could not reach a Themis server at %(base_url)s (%(reason)s). "
                "Start it with: olympus themis api",
                base_url=base_url,
                reason=exc.reason,
            ),
            err=True,
        )
        raise typer.Exit(code=ExitCode.FAILED) from exc


@app.command("doctor")
def themis_doctor(
    scanner: str | None = typer.Option(
        None,
        "--scanner",
        help=(
            "Diagnose one scanner (binary/version/deps, adapter, maturity, readiness), "
            "or 'all' for every catalogued engine, instead of the runtime."
        ),
    ),
) -> None:
    """Diagnose the Themis runtime, or one scanner with ``--scanner``.

    Without ``--scanner`` this reports the whole runtime (web stack, DB dir,
    Redis, config). With ``--scanner <name>`` it reports that one engine: whether
    its binary is on PATH and at what version (or, for API engines, whether the
    endpoint and secret variables are set — names only), whether Olympus owns a
    native adapter, the project's maturity for it, and live-job readiness.
    ``--scanner all`` reports every catalogued engine. Exit code ``2`` for an
    unknown scanner name.
    """
    if scanner is not None:
        from olympus.integrations import scanner_doctor

        if scanner == "all":
            reports = scanner_doctor.all_scanner_reports()
            payload = {
                "title": "themis doctor --scanner all",
                "ok": all(item.ok() for item in reports),
                "scanners": [item.to_dict() for item in reports],
            }
            typer.echo(json.dumps(payload, indent=2, sort_keys=True))
            return
        try:
            single = scanner_doctor.scanner_report(scanner)
        except KeyError:
            typer.echo(
                f"olympus: unknown scanner {scanner!r}; known: "
                + ", ".join(scanner_doctor.scanner_names()),
                err=True,
            )
            raise typer.Exit(code=int(ExitCode.USAGE)) from None
        emit_report(single)
        return

    report = Report("themis doctor")
    for module in ("fastapi", "uvicorn", "jinja2", "multipart"):
        report.add(check_python_module(module, optional=True))
    from olympus.themis.config import ThemisConfigError, live_enabled

    report.add(Check("runtime:native", True, "SQLite jobs; no vendor, Redis or Celery"))
    try:
        live = live_enabled()
        report.add(
            report_flag(
                "config:THEMIS_ENABLE_LIVE_SCANS",
                live,
                "live scans ENABLED" if live else "live scans disabled (no live traffic)",
            )
        )
    except ThemisConfigError as exc:
        report.add(Check("config:THEMIS_ENABLE_LIVE_SCANS", False, str(exc)))
    credential_set = bool(read_api_key("OLYMPUS_THEMIS_API_KEY"))
    report.add(
        report_flag(
            "config:api-credential",
            credential_set,
            "credential is set" if credential_set else "set a credential or pass --identities",
        )
    )
    binaries = sum(1 for s in scanner_registry.REGISTRY if s.available())
    report.add(
        report_flag(
            "scanners:binaries_available",
            binaries > 0,
            f"{binaries}/{len(scanner_registry.REGISTRY)} scanner binaries on PATH",
        )
    )
    report.add(sandbox_check())
    report.add(egress_check())
    emit_report(report)


def sandbox_check() -> Check:
    """Report how confined scanner processes will be (see docs/themis-sandbox.md)."""
    import os

    from olympus.themis.sandbox import SandboxError, SandboxPolicy

    try:
        policy = SandboxPolicy.from_environment()
        identity = policy.resolve_identity()
    except SandboxError as exc:
        return Check("sandbox:isolation", False, str(exc), optional=True)
    privileged_parent = os.name == "posix" and os.geteuid() == 0
    if identity is not None:
        confined, detail = True, f"scanners drop to {identity.name} (uid {identity.uid})"
    elif privileged_parent:
        confined, detail = False, "THEMIS_SANDBOX_ALLOW_ROOT is set: scanners would run as ROOT"
    else:
        confined, detail = True, "parent process is already unprivileged"
    limits = ", ".join(f"{name}={value}" for name, value in sorted(policy.describe().items()))
    return Check("sandbox:isolation", confined, f"{detail}; limits {limits}", optional=True)


def egress_check() -> Check:
    """Report how far scanner egress can reach (SEC-3; see docs/themis-sandbox.md).

    Advisory, never a gate: a closed lab confines egress to the scope-only subnet
    (no default route), while an authorized external engagement legitimately
    routes out to public in-scope hosts, so both postures are reported, not failed.
    """
    from olympus.themis.sandbox import inspect_egress

    posture = inspect_egress()
    if posture is None:
        return report_flag(
            "sandbox:egress", True, "egress posture unknown (no kernel routing table to read)"
        )
    if posture.local_only:
        detail = "no default route: scanner egress is confined to the local scope-only network"
    else:
        detail = (
            f"default route present via {posture.gateway_count} gateway(s): egress reaches "
            "beyond the local network (expected only for an authorized external engagement)"
        )
    return report_flag("sandbox:egress", True, detail)


@app.command("egress-allowlist")
def themis_egress_allowlist(
    scope_path: str = typer.Option(..., "--scope", help="Valid Themis engagement scope file."),
    ports: list[int] = typer.Option(
        ..., "--port", help="Authorized TCP destination port (repeatable)."
    ),
    resolvers: list[str] = typer.Option(
        [], "--resolver", help="DNS resolver IP that egress is allowed to reach (repeatable)."
    ),
    output: str | None = typer.Option(
        None, "--output", help="Write the ruleset to this path (0600) instead of stdout."
    ),
) -> None:
    """Compile an engagement scope into a fail-closed nftables egress ruleset (SEC-3).

    Reads the scope file, takes its in-scope IP addresses and CIDRs as the egress
    destinations (hostnames and domains need resolution and are not emitted), and
    renders an ``nft -f`` ruleset whose output chain defaults to drop. The ruleset
    is a deterministic artifact; applying it to a live engagement interface is a
    separate, authorized operator step. Exit code ``2`` for an invalid scope,
    port or resolver.
    """
    from olympus.core.fileio import atomic_write_text
    from olympus.themis.application import ThemisScopeError, load_scope
    from olympus.themis.sandbox import EgressAllowlistError, build_egress_allowlist

    try:
        scope = load_scope(Path(scope_path))
    except (ThemisScopeError, OSError, ValueError) as exc:
        typer.echo(say("olympus: scope invalid: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=int(ExitCode.USAGE)) from exc

    ip_hosts = [host for host in scope.allowed_hosts if _is_ip_literal(host)]
    skipped = len(scope.allowed_hosts) - len(ip_hosts) + len(scope.allowed_domains)
    destinations = [*scope.allowed_cidrs, *ip_hosts]

    try:
        allowlist = build_egress_allowlist(
            destinations=destinations, ports=list(ports), resolvers=list(resolvers)
        )
    except EgressAllowlistError as exc:
        typer.echo(say("olympus: egress allowlist refused: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=int(ExitCode.USAGE)) from exc

    if skipped:
        typer.echo(
            say(
                "olympus: %(count)s scope name(s) omitted; an egress filter matches "
                "addresses, not names.",
                count=skipped,
            ),
            err=True,
        )
    if allowlist.is_empty:
        typer.echo(
            say("olympus: no in-scope IP destinations; the ruleset permits no egress."),
            err=True,
        )

    ruleset = allowlist.to_nftables()
    if output is not None:
        atomic_write_text(Path(output), ruleset)
        typer.echo(say("olympus: egress ruleset written to %(path)s", path=output))
        return
    typer.echo(ruleset)
