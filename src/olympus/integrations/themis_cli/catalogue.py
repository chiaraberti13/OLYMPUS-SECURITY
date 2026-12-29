"""Scanner readiness, coverage, maturity and scan planning."""

from __future__ import annotations

import json
from pathlib import Path

import typer

from olympus.core.execution import safe_terminal_text
from olympus.core.exit_codes import ExitCode
from olympus.core.i18n import msg, say, tr
from olympus.integrations import scanners as scanner_registry
from olympus.integrations.capabilities import count_at_least, inventory_document
from olympus.integrations.maturity import LADDER, Maturity, verify_declarations

app = typer.Typer(add_completion=False)


@app.command("scanners")
def themis_scanners(
    check: bool = typer.Option(
        False, "--check", help="Also report whether each scanner's binary is available."
    ),
) -> None:
    """List the complete Themis scanner catalogue (all 27 integrations)."""
    from olympus.integrations.activity import classify

    specs = scanner_registry.REGISTRY
    if not check:
        typer.echo(
            json.dumps(
                {"count": len(specs), "scanners": scanner_registry.names()},
                indent=2,
                sort_keys=True,
            )
        )
        return
    rows = [
        {
            "name": spec.name,
            "category": spec.category,
            # Reviewed risk class (SEC-G): surfaced here so the operator sees how
            # intrusive a scanner is from the catalogue, not only in a per-scan
            # preview. An unmapped scanner defaults to ``active``, never passive.
            "risk": classify(spec).risk.value,
            "binary": spec.binary,
            "licence": spec.licence,
            "redistributable": bool(spec.redistributable),
            "redistribution": spec.redistribution,
            "in_scanner_image": spec.in_scanner_image,
            "available": spec.available(),
            "install": spec.install,
        }
        for spec in sorted(specs, key=lambda s: s.name)
    ]
    available = sum(1 for r in rows if r["available"])
    typer.echo(
        json.dumps(
            {"count": len(rows), "available_binaries": available, "scanners": rows},
            indent=2,
            sort_keys=True,
        )
    )


@app.command("matrix")
def themis_matrix(
    check: bool = typer.Option(
        False,
        "--check",
        help="Exit non-zero if docs/scanner-matrix.md differs from the generated output.",
    ),
    write: bool = typer.Option(
        False,
        "--write",
        help="Rewrite docs/scanner-matrix.md in place instead of printing it.",
    ),
) -> None:
    """Render the scanner matrix from the registry, or check/rewrite the doc.

    The catalogue, its licences, the derived native-adapter and live-verified
    columns, and the totals are all generated from
    ``olympus.integrations.scanners`` and the maturity ledger, so the document
    can never drift from the code. ``--check`` is the CI gate: it exits ``2``
    when the committed ``docs/scanner-matrix.md`` no longer matches.
    """
    from pathlib import Path

    from olympus.integrations import matrix

    rendered = matrix.render()
    doc_path = Path(__file__).resolve().parents[4] / "docs" / "scanner-matrix.md"

    if check:
        try:
            current = doc_path.read_text(encoding="utf-8")
        except OSError as exc:
            typer.echo(
                say("olympus: cannot read %(doc_path)s: %(exc)s", doc_path=doc_path, exc=exc),
                err=True,
            )
            raise typer.Exit(code=int(ExitCode.USAGE)) from exc
        if current != rendered:
            typer.echo(
                say(
                    "olympus: docs/scanner-matrix.md is stale; run 'olympus themis matrix --write'"
                ),
                err=True,
            )
            raise typer.Exit(code=int(ExitCode.USAGE))
        typer.echo(say("olympus: scanner matrix is up to date"), err=True)
        return

    if write:
        doc_path.write_text(rendered, encoding="utf-8")
        typer.echo(say("olympus: wrote %(doc_path)s", doc_path=doc_path), err=True)
        return

    typer.echo(rendered, nl=False)


def _replace_generated_section(document: str, section: str) -> str:
    """Return ``document`` with the maturity-status markers' content set to ``section``.

    The markers must appear exactly once each and in order; anything else is a
    doc-authoring error rather than drift, so it is reported as a usage failure.
    """
    from olympus.integrations.maturity import STATUS_BLOCK_BEGIN, STATUS_BLOCK_END

    begin = document.count(STATUS_BLOCK_BEGIN)
    end = document.count(STATUS_BLOCK_END)
    if begin != 1 or end != 1:
        raise ValueError(
            msg("docs/scanner-maturity.md must contain exactly one maturity-status marker pair")
        )
    start_index = document.index(STATUS_BLOCK_BEGIN)
    end_index = document.index(STATUS_BLOCK_END) + len(STATUS_BLOCK_END)
    if end_index < start_index:
        raise ValueError(msg("maturity-status END marker precedes its START marker"))
    return document[:start_index] + section + document[end_index:]


@app.command("maturity")
def themis_maturity(
    check: bool = typer.Option(
        False,
        "--check",
        help="Exit non-zero if the maturity status block in docs/scanner-maturity.md "
        "differs from the generated output.",
    ),
    write: bool = typer.Option(
        False,
        "--write",
        help="Rewrite the generated maturity status block in docs/scanner-maturity.md in place.",
    ),
) -> None:
    """Render the maturity status block from the ledger, or check/rewrite the doc.

    The per-stage counts and the scanner names at each stage are generated from
    ``olympus.integrations.maturity`` (the registry plus the declared ledger), so
    the "Lo stato oggi" table in ``docs/scanner-maturity.md`` can never drift from
    the code — exactly as ``olympus themis matrix`` keeps ``docs/scanner-matrix.md``
    honest. ``--check`` is the CI gate: it exits ``2`` when the committed block no
    longer matches. The surrounding prose is hand-written and left untouched.
    """
    from pathlib import Path

    from olympus.integrations.maturity import render_status_section

    section = render_status_section()
    doc_path = Path(__file__).resolve().parents[4] / "docs" / "scanner-maturity.md"

    # --check / --write operate on the committed doc, so they only make sense in
    # a repository checkout. Default mode renders the block from the ledger alone
    # and never touches the file, so it works on a plain installed package too.
    if check or write:
        try:
            current = doc_path.read_text(encoding="utf-8")
        except OSError as exc:
            typer.echo(
                say("olympus: cannot read %(doc_path)s: %(exc)s", doc_path=doc_path, exc=exc),
                err=True,
            )
            raise typer.Exit(code=int(ExitCode.USAGE)) from exc
        try:
            updated = _replace_generated_section(current, section)
        except ValueError as exc:
            typer.echo(say("olympus: %(exc)s", exc=exc), err=True)
            raise typer.Exit(code=int(ExitCode.USAGE)) from exc
        if check:
            if current != updated:
                typer.echo(
                    say(
                        "olympus: docs/scanner-maturity.md status block is stale; run 'olympus "
                        "themis maturity --write'"
                    ),
                    err=True,
                )
                raise typer.Exit(code=int(ExitCode.USAGE))
            typer.echo(say("olympus: scanner maturity status block is up to date"), err=True)
            return
        doc_path.write_text(updated, encoding="utf-8")
        typer.echo(say("olympus: wrote %(doc_path)s", doc_path=doc_path), err=True)
        return

    typer.echo(section)


@app.command("capabilities")
def themis_capabilities(
    strict: bool = typer.Option(
        False,
        "--strict",
        help="Exit non-zero when no scanner integration is ready for a live job.",
    ),
    min_maturity: str | None = typer.Option(
        None,
        "--min-maturity",
        help=(
            "Exit non-zero unless at least --count integrations reach this stage: "
            + " | ".join(stage.value for stage in LADDER)
        ),
    ),
    count: int = typer.Option(
        1,
        "--count",
        min=1,
        help="How many integrations must reach --min-maturity.",
    ),
) -> None:
    """Report what Themis can actually execute, and how far each engine is proven.

    Unlike ``scanners``, which is a product catalogue, this command distinguishes
    registered adapters, installed engines, configured APIs and live readiness —
    and reports each integration's **maturity**, so the catalogue never promises
    more than it executes. It never contacts a target.

    ``--min-maturity`` turns that into a CI gate: it fails the build when the
    project claims less validation than a release requires.
    """
    document = inventory_document()
    typer.echo(json.dumps(document, indent=2, sort_keys=True))

    # A drifted ledger is a reporting bug, not a readiness result: say so on
    # stderr and fail with a usage code rather than a readiness one.
    drift = verify_declarations()
    if drift:
        for problem in drift:
            typer.echo(
                say("olympus: maturity declaration drift: %(problem)s", problem=problem), err=True
            )
        raise typer.Exit(code=int(ExitCode.USAGE))

    if min_maturity is not None:
        try:
            minimum = Maturity(min_maturity)
        except ValueError as exc:
            typer.echo(
                f"olympus: unknown maturity stage {min_maturity!r}; expected one of "
                + ", ".join(stage.value for stage in LADDER),
                err=True,
            )
            raise typer.Exit(code=int(ExitCode.USAGE)) from exc
        reached = count_at_least(minimum)
        if reached < count:
            typer.echo(
                say(
                    "olympus: %(reached)s integration(s) reach %(minimum)s, %(count)s required",
                    reached=reached,
                    minimum=minimum.value,
                    count=count,
                ),
                err=True,
            )
            raise typer.Exit(code=int(ExitCode.NOT_AUTHORIZED))

    if strict and document["ready"] == 0:
        raise typer.Exit(code=int(ExitCode.NOT_AUTHORIZED))


@app.command("preview")
def themis_preview(
    scanner: str = typer.Argument(..., help="Scanner to preview, e.g. nmap, nuclei, sqlmap."),
    target: str = typer.Option(..., "--target", help="The target the scanner would run against."),
    kind: str = typer.Option("host", "--kind", help="Target kind: host, domain or url."),
    scope: str = typer.Option(..., "--scope", help="Themis scope file authorizing the target."),
    simulate: bool = typer.Option(
        False, "--simulate", help="Preview a simulated run (no live traffic, no authorization)."
    ),
    i_am_authorized: bool = typer.Option(
        False, "--i-am-authorized", help="Reflect that live authorization would be asserted."
    ),
    require_engine: bool = typer.Option(
        False,
        "--require-engine",
        help="Exit 8 (engine missing) if the scanner's engine is not ready — binary, "
        "version/commit and pinned data (e.g. nuclei templates) all checked — so automation "
        "can gate a scan on readiness. Runs the engine's version probe. Off by default: a "
        "plain preview launches nothing.",
    ),
    engine_profile: str | None = typer.Option(
        None,
        "--engine-profile",
        help="Named engine profile from its manifest, e.g. nuclei 'quick'. Default: the full run.",
    ),
    timeout: float | None = typer.Option(
        None,
        "--timeout",
        min=0.05,
        max=3_600,
        help="Per-process timeout. Omit it to preview the reviewed engine default.",
    ),
    deadline: float | None = typer.Option(
        None,
        "--deadline",
        min=0.05,
        max=7_200,
        help="Overall deadline. Omit it to preview the shared derived deadline.",
    ),
    output: str | None = typer.Option(
        None, "--output", "-o", help="Where a result would be written."
    ),
    audit: str | None = typer.Option(
        None, "--audit", help="Where the redacted audit entry would go."
    ),
    output_format: str = typer.Option(
        "table", "--format", help="Output format: table (human) or json (machine)."
    ),
) -> None:
    """Show the safety preview of a single planned scan. Runs nothing, offline.

    This answers "what exactly am I about to do?" before a scan is queued or
    executed: the normalized target, whether it matches the authorized scope,
    how intrusive the scanner is, which authorization is in force, the resource
    budget, where output would be written and which external tool would launch.
    The scope check is static and performs no DNS resolution; a hostname cleared
    by name is reported as still re-checked against its resolved address at run
    time (ROADMAP ``UX-B``). No scanner is launched and no target is contacted.
    """
    from olympus.core.output import OutputFormat
    from olympus.themis.application import ThemisRunRequest, load_scope
    from olympus.themis.config import live_enabled
    from olympus.themis.preview import preview_run

    if kind not in {"host", "domain", "url"}:
        typer.echo(say("olympus: --kind must be host, domain or url"), err=True)
        raise typer.Exit(code=int(ExitCode.USAGE))
    try:
        fmt = OutputFormat(output_format)
    except ValueError as exc:
        typer.echo(say("olympus: --format must be table or json"), err=True)
        raise typer.Exit(code=int(ExitCode.USAGE)) from exc
    try:
        loaded_scope = load_scope(Path(scope))
    except (OSError, ValueError) as exc:
        typer.echo(safe_terminal_text(say("olympus: invalid scope: %(exc)s", exc=exc)), err=True)
        raise typer.Exit(code=int(ExitCode.USAGE)) from exc

    try:
        request = ThemisRunRequest(
            scanner=scanner,
            target=target,
            target_kind=kind,
            scope_path=Path(scope),
            authorized=i_am_authorized,
            live_enabled=live_enabled(),
            simulate=simulate,
            timeout_seconds=timeout,
            deadline_seconds=deadline,
            engine_profile=engine_profile,
            output_path=Path(output) if output else None,
            audit_path=Path(audit) if audit else None,
        )
    except ValueError as exc:
        typer.echo(safe_terminal_text(say("olympus: %(exc)s", exc=exc)), err=True)
        raise typer.Exit(code=int(ExitCode.USAGE)) from exc

    preview = preview_run(request, loaded_scope)

    # Engine readiness. By default this is a PATH lookup only — no process is launched, so
    # a plain preview still "runs nothing". With --require-engine it is the FULL check
    # (binary, right tool, version/commit against the pin and pinned data dependencies —
    # e.g. nuclei's templates), scoped to this one scanner, which may run the engine's own
    # --version probe; that is why it is behind the explicit flag. ``engine_ready`` is None
    # for an engine Olympus does not govern with a manifest or an api/commercial engine.
    from olympus.engines.loader import ManifestError, install_hint, manifest_for
    from olympus.themis.runner import which

    engine_ready: bool | None = None
    engine_install: str | None = None
    engine_detail: str | None = None
    try:
        manifest = manifest_for(scanner)
    except (ManifestError, OSError):
        manifest = None

    if require_engine:
        from olympus.engines.doctor import EngineState
        from olympus.engines.host import system_environment
        from olympus.engines.preflight import scanner_readiness

        status = scanner_readiness(system_environment(), scanner)
        if status is not None and status.state is not EngineState.REQUIRES_PRODUCT:
            engine_ready = status.ok
            engine_detail = status.detail or None
            engine_install = status.install_command
    elif manifest is not None and manifest.engine.presence_probe:
        engine_ready = which(manifest.engine.presence_probe[0]) is not None
        if not engine_ready:
            engine_install = install_hint(scanner)

    if fmt is OutputFormat.JSON:
        payload = preview.to_dict()
        payload["engine_ready"] = engine_ready
        if engine_install is not None:
            payload["engine_install"] = engine_install
        typer.echo(json.dumps(payload, indent=2, sort_keys=True))
    else:
        # Target-derived fields are terminal-sanitized so a hostile hostname
        # cannot forge lines or inject escape sequences (ROADMAP ``SEC-H``).
        lines = list(preview.lines())
        if engine_ready is not None:
            label = msg("ready") if engine_ready else msg("NOT ready")
            line = say("Engine:         %(label)s", label=label)
            if engine_install:
                line += say(" (install: %(command)s)", command=engine_install)
            lines.append(line)
        typer.echo("\n".join(safe_terminal_text(line) for line in lines))

    # A scope verdict that would block the run is an honest, non-error outcome,
    # but the exit code distinguishes it so a caller can branch without parsing
    # text (same discipline as smart-scan's out-of-scope exit).
    if preview.blocks_launch:
        raise typer.Exit(code=int(ExitCode.OUT_OF_SCOPE))
    # Opt-in fail-closed gate for automation: an in-scope plan whose engine is not ready
    # cannot run, so --require-engine turns that into exit 8 instead of a silent later
    # UNAVAILABLE. Off by default, so a plain preview keeps describing without failing.
    if require_engine and engine_ready is False:
        typer.echo(
            safe_terminal_text(
                say("olympus: %(scanner)s engine is not ready", scanner=scanner)
                + (f": {engine_detail}" if engine_detail else "")
                + (say("; install: %(command)s", command=engine_install) if engine_install else "")
            ),
            err=True,
        )
        raise typer.Exit(code=int(ExitCode.ENGINE_MISSING))


def _format_smart_scan_table(plan: object) -> str:
    """Render a Smart Scan plan as a human-readable, terminal-safe summary.

    Target and other target-derived text pass through :func:`safe_terminal_text`
    so a hostile hostname cannot forge lines or inject escape sequences into the
    operator's terminal (ROADMAP ``SEC-H``).
    """
    from olympus.integrations.smartscan import OBJECTIVE_SUMMARY, SmartScanPlan

    assert isinstance(plan, SmartScanPlan)  # noqa: S101 - internal invariant, not input validation
    lines: list[str] = []
    lines.append(say("Smart Scan proposal (%(objective)s)", objective=plan.objective.value))
    lines.append(tr(OBJECTIVE_SUMMARY[plan.objective]))
    lines.append(
        say(
            "  target:      %(target)s (%(target_kind)s)",
            target=safe_terminal_text(plan.target),
            target_kind=plan.target_kind,
        )
    )
    lines.append(say("  engagement:  %(engagement)s", engagement=plan.engagement_id or "—"))
    lines.append(say("  risk ceiling:%(max_risk)s", max_risk=f"{plan.max_risk.value:>9}"))
    lines.append(say("  digest:      %(digest)s", digest=plan.digest))
    lines.append(
        say(
            "  authorization required: %(answer)s",
            answer=msg("yes") if plan.requires_authorization else msg("no"),
        )
    )
    if not plan.in_scope:
        lines.append("")
        lines.append(say("  The target is outside the engagement's scope; nothing is proposed."))
        return "\n".join(lines)
    lines.append("")
    if plan.stages:
        lines.append(say("Proposed pipeline (nothing runs until you launch each step):"))
        for stage in plan.stages:
            flag = "AUTH" if stage.needs_authorization else "    "
            lines.append(
                f"  {stage.order}. [{flag}] {stage.scanner:<12} "
                f"{stage.risk.value:<9} {safe_terminal_text(tr(stage.rationale))}"
            )
    else:
        lines.append(say("No stage can run on this host for this objective."))
    if plan.excluded:
        lines.append("")
        lines.append(say("Not proposed:"))
        for dropped in plan.excluded:
            lines.append(f"  - {dropped.activity.value}: {safe_terminal_text(tr(dropped.reason))}")
    return "\n".join(lines)


@app.command("smart-scan")
def themis_smart_scan(
    objective: str = typer.Option(
        ...,
        "--objective",
        help=(
            "What to achieve: recon | web-app | network | full. Each expands to a "
            "reviewed, ordered pipeline of native activities."
        ),
    ),
    target: str = typer.Option(..., "--target", help="The target to plan against."),
    target_kind: str = typer.Option(
        "host", "--target-kind", help="Target kind: host, domain or url."
    ),
    max_risk: str = typer.Option(
        "active",
        "--max-risk",
        help=(
            "Risk ceiling: passive | active | intrusive. A scanner louder than the "
            "ceiling is dropped with a reason; intrusive is never planned unless "
            "selected here explicitly."
        ),
    ),
    engagement_storage: str | None = typer.Option(
        None,
        "--engagement-storage",
        help="Directory holding the shared engagements database; enables engagement "
        "scope enforcement on the proposal.",
    ),
    engagement: str | None = typer.Option(
        None,
        "--engagement",
        help="Engagement id (ENG-YYYY-NNNNN); the target must fall inside its scope "
        "or the plan proposes nothing.",
    ),
    output_format: str = typer.Option(
        "table", "--format", help="Output format: table (human) or json (machine)."
    ),
) -> None:
    """Propose a deterministic, scope- and policy-aware scan pipeline. Runs nothing.

    Smart Scan turns an objective and a target into an ordered pipeline the
    operator reads **before** anything executes. It only proposes: no scanner is
    launched and no target is contacted here. Execution stays on the audited
    path (``olympus themis jobs`` / the guided web flow), so every stage still
    passes the real scope, authorization and preview gates. The proposal is
    reproducible — the same inputs always yield the same plan and digest.
    """
    from olympus.core.output import OutputFormat
    from olympus.core.risk import RiskClass
    from olympus.engagements.resolve import require_engagement
    from olympus.engagements.store import ENGAGEMENTS_DB_NAME, EngagementStoreError
    from olympus.integrations.capabilities import inventory
    from olympus.integrations.smartscan import ScanObjective, propose_pipeline

    try:
        chosen_objective = ScanObjective(objective)
    except ValueError as exc:
        typer.echo(
            f"olympus: unknown objective {objective!r}; expected one of "
            + ", ".join(item.value for item in ScanObjective),
            err=True,
        )
        raise typer.Exit(code=int(ExitCode.USAGE)) from exc
    try:
        ceiling = RiskClass(max_risk)
    except ValueError as exc:
        typer.echo(
            f"olympus: unknown risk ceiling {max_risk!r}; expected one of "
            + ", ".join(item.value for item in RiskClass),
            err=True,
        )
        raise typer.Exit(code=int(ExitCode.USAGE)) from exc
    if target_kind not in {"host", "domain", "url"}:
        typer.echo(say("olympus: --target-kind must be host, domain or url"), err=True)
        raise typer.Exit(code=int(ExitCode.USAGE))
    try:
        fmt = OutputFormat(output_format)
    except ValueError as exc:
        typer.echo(say("olympus: --format must be table or json"), err=True)
        raise typer.Exit(code=int(ExitCode.USAGE)) from exc

    resolved_engagement = None
    if engagement is not None:
        if engagement_storage is None:
            typer.echo(say("olympus: --engagement requires --engagement-storage"), err=True)
            raise typer.Exit(code=int(ExitCode.USAGE))
        database = Path(engagement_storage) / ENGAGEMENTS_DB_NAME
        try:
            resolved_engagement = require_engagement(database, engagement)
        except EngagementStoreError as exc:
            typer.echo(safe_terminal_text(say("olympus: %(exc)s", exc=exc)), err=True)
            raise typer.Exit(code=int(ExitCode.USAGE)) from exc

    ready = {item.name for item in inventory() if item.ready}
    plan = propose_pipeline(
        objective=chosen_objective,
        target=target,
        target_kind=target_kind,
        ready=ready,
        engagement=resolved_engagement,
        max_risk=ceiling,
    )

    if fmt is OutputFormat.JSON:
        typer.echo(json.dumps(plan.to_dict(), indent=2, sort_keys=True))
    else:
        typer.echo(_format_smart_scan_table(plan))

    # A plan that cannot run anything is an honest, non-error outcome, but the
    # exit code still distinguishes it so a caller can branch on it without
    # parsing text: out-of-scope targets exit OUT_OF_SCOPE, an empty-but-in-scope
    # plan exits OK (nothing to run here is not a failure of the proposal).
    if not plan.in_scope:
        raise typer.Exit(code=int(ExitCode.OUT_OF_SCOPE))
