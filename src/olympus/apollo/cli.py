"""Command-line presentation for bounded Apollo application use cases."""

from __future__ import annotations

import json
from pathlib import Path

import typer

from olympus.apollo.application import (
    DEFAULT_MAX_ALERTS,
    DEFAULT_MAX_EVALUATIONS,
    DEFAULT_MAX_EVENT_BYTES,
    DEFAULT_MAX_EVENTS,
    DEFAULT_MAX_INPUT_ERROR_DETAILS,
    DEFAULT_MAX_STREAM_BYTES,
    ApolloApplicationService,
    ApolloRunRequest,
    ApolloTestRequest,
)
from olympus.apollo.attack import build_navigator_layer, techniques_from_rules
from olympus.apollo.elastic import DEFAULT_ELASTIC_INDEX
from olympus.apollo.export import (
    export_alerts,
    export_alerts_ecs,
    export_alerts_elastic_bulk,
    export_alerts_hec,
    export_alerts_ocsf,
    export_alerts_sentinel,
)
from olympus.apollo.honeytoken import (
    HoneytokenError,
    HoneytokenRegistry,
    generate_honeytoken,
    load_registry,
    save_registry,
    scan_observations,
    triggers_to_dict,
)
from olympus.apollo.ingest import (
    IngestError,
    iter_access_log,
    iter_windows_json,
    iter_zeek_json,
)
from olympus.apollo.rules import DEFAULT_MAX_RULE_BYTES, DEFAULT_MAX_RULES
from olympus.apollo.sigma import SigmaImportError, sigma_to_rule
from olympus.core.contracts import ContractCompatibilityError
from olympus.core.coverage import RunStatus, classify_run_status, exit_code_for
from olympus.core.enums import Source
from olympus.core.execution import CancellationRequested, ExecutionPolicyError, safe_terminal_text
from olympus.core.exit_codes import ExitCode
from olympus.core.fileio import (
    atomic_text_writer,
    atomic_write_text,
    iter_regular_utf8_lines,
    read_regular_text,
)
from olympus.core.i18n import say
from olympus.core.models import Event
from olympus.core.output import OutputFormat, render
from olympus.core.paths import output_path

app = typer.Typer(help="Apollo — detection engineering and testing.", no_args_is_help=True)
DEFAULT_OUTPUT = output_path("apollo-alerts.json")
DEFAULT_RULES_DIR = Path("examples/input/apollo-ad")


def _echo_terminal(message: str, *, err: bool = False) -> None:
    """Print one-line-safe text; inputs, paths and diagnostics may be hostile."""
    typer.echo(safe_terminal_text(message), err=err)


@app.command()
def test(
    rule: Path,
    event: Path,
    output: Path = typer.Option(DEFAULT_OUTPUT, "--output"),
    ecs: Path | None = typer.Option(
        None, "--ecs", help="Also write alerts as newline-delimited ECS JSON for a SIEM."
    ),
    ocsf: Path | None = typer.Option(
        None, "--ocsf", help="Also write alerts as newline-delimited OCSF Detection Findings."
    ),
    hec: Path | None = typer.Option(
        None, "--hec", help="Also write alerts as newline-delimited Splunk HEC event envelopes."
    ),
    elastic_bulk: Path | None = typer.Option(
        None,
        "--elastic-bulk",
        help="Also write alerts as an Elasticsearch _bulk request body (ECS documents).",
    ),
    elastic_index: str = typer.Option(
        DEFAULT_ELASTIC_INDEX, "--elastic-index", help="Index/data-stream for --elastic-bulk."
    ),
    sentinel: Path | None = typer.Option(
        None, "--sentinel", help="Also write alerts as Azure Monitor DCR JSON array (offline)."
    ),
    max_rule_bytes: int = typer.Option(DEFAULT_MAX_RULE_BYTES, "--max-rule-bytes"),
    max_event_bytes: int = typer.Option(DEFAULT_MAX_EVENT_BYTES, "--max-event-bytes"),
    deadline: float = typer.Option(60.0, "--deadline"),
) -> None:
    """Evaluate one rule against one strict, normalized Event fixture."""
    try:
        outcome = ApolloApplicationService().test(
            ApolloTestRequest(
                rule_path=rule,
                event_path=event,
                max_rule_bytes=max_rule_bytes,
                max_event_bytes=max_event_bytes,
                deadline_seconds=deadline,
                excluded_paths=tuple(
                    p for p in (output, ecs, ocsf, hec, elastic_bulk, sentinel) if p is not None
                ),
            )
        )
        export_alerts(outcome.alerts, output)
        if ecs is not None:
            export_alerts_ecs(outcome.alerts, ecs)
        if ocsf is not None:
            export_alerts_ocsf(outcome.alerts, ocsf)
        if hec is not None:
            export_alerts_hec(outcome.alerts, hec)
        if elastic_bulk is not None:
            export_alerts_elastic_bulk(outcome.alerts, elastic_bulk, index=elastic_index)
        if sentinel is not None:
            export_alerts_sentinel(outcome.alerts, sentinel)
    except CancellationRequested as exc:
        _echo_terminal(say("apollo: evaluation cancelled: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.CANCELLED) from exc
    except (
        ContractCompatibilityError,
        ExecutionPolicyError,
        OSError,
        TimeoutError,
        ValueError,
    ) as exc:
        _echo_terminal(say("apollo: invalid input or execution limit: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    _echo_terminal(
        say(
            "apollo: %(alerts)s alert(s); output: %(output)s",
            alerts=len(outcome.alerts),
            output=output,
        )
    )


@app.command()
def run(
    rules: Path = typer.Option(DEFAULT_RULES_DIR, "--rules", help="Directory of YAML rules."),
    events: Path = typer.Option(..., "--events", help="NDJSON file: one core.Event per line."),
    output: Path = typer.Option(DEFAULT_OUTPUT, "--output", help="Alerts JSON output."),
    ecs: Path | None = typer.Option(
        None, "--ecs", help="Also write alerts as newline-delimited ECS JSON for a SIEM."
    ),
    ocsf: Path | None = typer.Option(
        None, "--ocsf", help="Also write alerts as newline-delimited OCSF Detection Findings."
    ),
    hec: Path | None = typer.Option(
        None, "--hec", help="Also write alerts as newline-delimited Splunk HEC event envelopes."
    ),
    elastic_bulk: Path | None = typer.Option(
        None,
        "--elastic-bulk",
        help="Also write alerts as an Elasticsearch _bulk request body (ECS documents).",
    ),
    elastic_index: str = typer.Option(
        DEFAULT_ELASTIC_INDEX, "--elastic-index", help="Index/data-stream for --elastic-bulk."
    ),
    sentinel: Path | None = typer.Option(
        None, "--sentinel", help="Also write alerts as Azure Monitor DCR JSON array (offline)."
    ),
    max_rules: int = typer.Option(DEFAULT_MAX_RULES, "--max-rules"),
    max_rule_bytes: int = typer.Option(DEFAULT_MAX_RULE_BYTES, "--max-rule-bytes"),
    max_event_bytes: int = typer.Option(DEFAULT_MAX_EVENT_BYTES, "--max-event-bytes"),
    max_events: int = typer.Option(DEFAULT_MAX_EVENTS, "--max-events"),
    max_stream_bytes: int = typer.Option(DEFAULT_MAX_STREAM_BYTES, "--max-stream-bytes"),
    max_evaluations: int = typer.Option(DEFAULT_MAX_EVALUATIONS, "--max-evaluations"),
    max_alerts: int = typer.Option(DEFAULT_MAX_ALERTS, "--max-alerts"),
    max_input_error_details: int = typer.Option(
        DEFAULT_MAX_INPUT_ERROR_DETAILS, "--max-input-error-details", min=0, max=10_000
    ),
    deadline: float = typer.Option(600.0, "--deadline"),
) -> None:
    """Evaluate a bounded rule set against a strict streaming NDJSON event source."""
    try:
        outcome = ApolloApplicationService().run(
            ApolloRunRequest(
                rules_path=rules,
                events_path=events,
                excluded_paths=tuple(
                    p for p in (output, ecs, ocsf, hec, elastic_bulk, sentinel) if p is not None
                ),
                max_rules=max_rules,
                max_rule_bytes=max_rule_bytes,
                max_event_bytes=max_event_bytes,
                max_events=max_events,
                max_stream_bytes=max_stream_bytes,
                max_evaluations=max_evaluations,
                max_alerts=max_alerts,
                max_input_error_details=max_input_error_details,
                deadline_seconds=deadline,
            )
        )
        export_alerts(outcome.alerts, output)
        if ecs is not None:
            export_alerts_ecs(outcome.alerts, ecs)
        if ocsf is not None:
            export_alerts_ocsf(outcome.alerts, ocsf)
        if hec is not None:
            export_alerts_hec(outcome.alerts, hec)
        if elastic_bulk is not None:
            export_alerts_elastic_bulk(outcome.alerts, elastic_bulk, index=elastic_index)
        if sentinel is not None:
            export_alerts_sentinel(outcome.alerts, sentinel)
    except CancellationRequested as exc:
        _echo_terminal(say("apollo: run cancelled: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.CANCELLED) from exc
    except (
        ContractCompatibilityError,
        ExecutionPolicyError,
        OSError,
        TimeoutError,
        ValueError,
    ) as exc:
        _echo_terminal(say("apollo: input or execution error: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc

    for error in outcome.input_errors:
        _echo_terminal(
            say(
                "apollo: malformed event on line %(line)s: %(message)s",
                line=error.line,
                message=error.message,
            ),
            err=True,
        )
    if outcome.input_error_count > len(outcome.input_errors):
        _echo_terminal(
            say(
                "apollo: suppressed %(count)s additional input error(s)",
                count=outcome.input_error_count - len(outcome.input_errors),
            ),
            err=True,
        )
    _echo_terminal(
        say(
            "apollo: %(rules)s rule(s) x %(events)s event(s) -> %(alerts)s alert(s); "
            "duplicates=%(duplicates)s; %(output)s",
            rules=len(outcome.rules),
            events=outcome.events,
            alerts=len(outcome.alerts),
            duplicates=outcome.duplicates,
            output=output,
        )
    )
    if outcome.input_error_count:
        raise typer.Exit(code=exit_code_for(RunStatus.PARTIAL))
    if outcome.alerts:
        raise typer.Exit(code=exit_code_for(classify_run_status(len(outcome.alerts))))


@app.command()
def rules(
    directory: Path = typer.Option(DEFAULT_RULES_DIR, "--rules", help="Directory of YAML rules."),
    output_format: OutputFormat = typer.Option(
        OutputFormat.TABLE, "--format", help="Render as table (human) or json (machine)."
    ),
    max_rules: int = typer.Option(DEFAULT_MAX_RULES, "--max-rules"),
    max_rule_bytes: int = typer.Option(DEFAULT_MAX_RULE_BYTES, "--max-rule-bytes"),
    deadline: float = typer.Option(60.0, "--deadline"),
) -> None:
    """Load, bound and validate a non-empty rule directory."""
    try:
        rule_set = ApolloApplicationService().list_rules(
            directory,
            max_rules=max_rules,
            max_rule_bytes=max_rule_bytes,
            deadline_seconds=deadline,
        )
    except (ContractCompatibilityError, OSError, TimeoutError, ValueError) as exc:
        _echo_terminal(say("apollo: rule error: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    records: list[dict[str, object]] = [
        {
            "rule_id": rule.rule_id,
            "event_type": rule.event_type,
            "severity": rule.severity.value,
            "mitre": ",".join(rule.mitre_attack),
            "title": rule.title,
        }
        for rule in rule_set
    ]
    columns = ["rule_id", "event_type", "severity", "mitre", "title"]
    typer.echo(
        render(
            records,
            columns,
            output_format,
            title=say("Apollo rules (%(rule_set)s)", rule_set=len(rule_set)),
        )
    )


@app.command()
def ingest(
    src_path: Path = typer.Option(
        ..., "--input", help="Telemetry source file (e.g. an HTTP access log)."
    ),
    dst: Path = typer.Option(
        ..., "--output", help="NDJSON of core.Event, ready for `apollo run --events`."
    ),
    telemetry_format: str = typer.Option(
        "access-log",
        "--format",
        help="Telemetry format. Supported: access-log, zeek-json, windows-json.",
    ),
    source: str = typer.Option(
        "manual", "--source", help="Source tag for the emitted events (an olympus source)."
    ),
    max_bytes: int = typer.Option(DEFAULT_MAX_STREAM_BYTES, "--max-bytes"),
    max_line_bytes: int = typer.Option(DEFAULT_MAX_EVENT_BYTES, "--max-line-bytes"),
    max_lines: int = typer.Option(1_000_000, "--max-lines"),
    max_skip_details: int = typer.Option(20, "--max-skip-details", min=0, max=10_000),
) -> None:
    """Normalize real telemetry into ``core.Event`` NDJSON for the detection engine.

    A line that is not a valid record for the chosen format is skipped with a
    reason (reported on stderr), never coerced into a bogus event. The output is
    consumed directly by ``apollo run --events``.
    """
    parsers = {
        "access-log": iter_access_log,
        "zeek-json": iter_zeek_json,
        "windows-json": iter_windows_json,
    }
    parser = parsers.get(telemetry_format)
    if parser is None:
        _echo_terminal(
            say(
                "apollo: unsupported ingest format: %(telemetry_format)s (supported: %(parsers)s)",
                telemetry_format=telemetry_format,
                parsers=", ".join(sorted(parsers)),
            ),
            err=True,
        )
        raise typer.Exit(code=ExitCode.USAGE)
    try:
        source_tag = Source(source)
    except ValueError:
        _echo_terminal(say("apollo: unknown source '%(source)s'", source=source), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from None
    try:
        records = iter_regular_utf8_lines(
            src_path,
            max_bytes=max_bytes,
            max_line_bytes=max_line_bytes,
            label="telemetry source",
        )
        ingested = 0
        skipped = 0
        with atomic_text_writer(dst, mode=0o600) as output:
            for item in parser(records, source=source_tag, max_lines=max_lines):
                if isinstance(item, Event):
                    output.write(item.model_dump_json() + "\n")
                    ingested += 1
                    continue
                skipped += 1
                if skipped <= max_skip_details:
                    _echo_terminal(
                        say(
                            "apollo: skipped line %(line)s: %(reason)s",
                            line=item.line,
                            reason=item.reason,
                        ),
                        err=True,
                    )
    except (IngestError, OSError, ValueError) as exc:
        _echo_terminal(say("apollo: ingest error: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    if skipped > max_skip_details:
        _echo_terminal(
            say(
                "apollo: suppressed %(skipped)s additional skipped-line detail(s)",
                skipped=skipped - max_skip_details,
            ),
            err=True,
        )
    _echo_terminal(
        say(
            "apollo: ingested %(ingested)s event(s), skipped %(skipped)s -> %(dst)s",
            ingested=ingested,
            skipped=skipped,
            dst=dst,
        )
    )


@app.command("sigma-import")
def sigma_import(
    sigma: Path = typer.Argument(..., help="Sigma rule YAML file to convert."),
    output: Path = typer.Option(..., "--output", help="Apollo rule JSON output path."),
    max_bytes: int = typer.Option(DEFAULT_MAX_RULE_BYTES, "--max-bytes"),
) -> None:
    """Convert a Sigma rule (faithful exact-match subset) into an Apollo rule.

    Field modifiers, value lists, wildcards, multiple selections and compound
    conditions cannot be represented as exact matches and are refused with a
    specific reason rather than silently mistranslated.
    """
    try:
        rule = sigma_to_rule(read_regular_text(sigma, max_bytes=max_bytes, label="Sigma rule"))
        atomic_write_text(output, rule.model_dump_json(indent=2) + "\n", mode=0o600)
    except (SigmaImportError, OSError, ValueError) as exc:
        _echo_terminal(say("apollo: sigma-import error: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    _echo_terminal(
        say(
            "apollo: imported %(rule_id)s (%(conditions)s condition(s)) -> %(output)s",
            rule_id=rule.rule_id,
            conditions=len(rule.conditions),
            output=output,
        )
    )


@app.command("attack-layer")
def attack_layer(
    directory: Path = typer.Option(DEFAULT_RULES_DIR, "--rules", help="Directory of YAML rules."),
    output: Path = typer.Option(..., "--output", help="ATT&CK Navigator layer JSON output."),
    name: str = typer.Option("Olympus Apollo coverage", "--name"),
    max_rules: int = typer.Option(DEFAULT_MAX_RULES, "--max-rules"),
    max_rule_bytes: int = typer.Option(DEFAULT_MAX_RULE_BYTES, "--max-rule-bytes"),
    deadline: float = typer.Option(60.0, "--deadline"),
) -> None:
    """Emit a MITRE ATT&CK Navigator layer of the techniques the rules cover.

    The layer is plain JSON renderable in the freely available ATT&CK Navigator;
    each technique's score is how many rules reference it.
    """
    try:
        rule_set = ApolloApplicationService().list_rules(
            directory,
            max_rules=max_rules,
            max_rule_bytes=max_rule_bytes,
            deadline_seconds=deadline,
        )
        counts = techniques_from_rules(rule_set)
        layer = build_navigator_layer(counts, name=name)
        atomic_write_text(output, json.dumps(layer, indent=2, sort_keys=True) + "\n", mode=0o600)
    except (ContractCompatibilityError, OSError, TimeoutError, ValueError) as exc:
        _echo_terminal(say("apollo: attack-layer error: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    _echo_terminal(
        say(
            "apollo: %(techniques)s technique(s) from %(rule_set)s rule(s) -> %(output)s",
            techniques=len(layer["techniques"]),
            rule_set=len(rule_set),
            output=output,
        )
    )


@app.command()
def coverage(
    directory: Path = typer.Option(DEFAULT_RULES_DIR, "--rules", help="Directory of YAML rules."),
    events: Path | None = typer.Option(
        None,
        "--events",
        help="NDJSON telemetry whose event types are taken as the data actually ingested.",
    ),
    telemetry: list[str] = typer.Option(
        [],
        "--telemetry",
        help="Event type available as telemetry (repeatable); union-ed with --events.",
    ),
    output_format: OutputFormat = typer.Option(
        OutputFormat.TABLE, "--format", help="Render as table (human) or json (machine)."
    ),
    strict: bool = typer.Option(
        False,
        "--strict",
        help="Exit non-zero when a technique has a rule but no telemetry (a hard blind spot).",
    ),
    max_rules: int = typer.Option(DEFAULT_MAX_RULES, "--max-rules"),
    max_rule_bytes: int = typer.Option(DEFAULT_MAX_RULE_BYTES, "--max-rule-bytes"),
    max_stream_bytes: int = typer.Option(DEFAULT_MAX_STREAM_BYTES, "--max-stream-bytes"),
    deadline: float = typer.Option(60.0, "--deadline"),
) -> None:
    """Report ATT&CK detection coverage against the telemetry actually available.

    Correlates each rule's technique with the event type it needs and whether that
    telemetry is present (from ``--events`` and/or ``--telemetry``), classifying
    every technique as covered, partial or no-telemetry. A rule that targets a
    technique whose telemetry is never ingested is a blind spot, not coverage.
    Pure and offline; nothing is executed against a target.
    """
    from olympus.apollo.coverage import assess_coverage, parse_telemetry_ndjson

    try:
        rule_set = ApolloApplicationService().list_rules(
            directory,
            max_rules=max_rules,
            max_rule_bytes=max_rule_bytes,
            deadline_seconds=deadline,
        )
        available = set(telemetry)
        telemetry_summary = None
        if events is not None:
            event_types, telemetry_summary = parse_telemetry_ndjson(
                read_regular_text(events, max_bytes=max_stream_bytes, label="telemetry events")
            )
            available |= event_types
        report = assess_coverage(rule_set, available, telemetry_input=telemetry_summary)
    except (ContractCompatibilityError, OSError, TimeoutError, ValueError) as exc:
        _echo_terminal(say("apollo: coverage error: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc

    if output_format is OutputFormat.JSON:
        typer.echo(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    else:
        records: list[dict[str, object]] = [
            {
                "technique": technique.technique,
                "status": technique.status.value,
                "rules": ", ".join(
                    f"{rule.rule_id}({rule.event_type}{'' if rule.telemetry_present else ' ✗'})"
                    for rule in technique.rules
                ),
            }
            for technique in report.techniques
        ]
        typer.echo(
            render(
                records,
                ["technique", "status", "rules"],
                output_format,
                title=say("ATT&CK detection coverage"),
            )
        )
    counts = report.counts
    _echo_terminal(
        say(
            "apollo: %(techniques)s technique(s): %(covered)s covered, %(partial)s "
            "partial, %(missing)s without telemetry",
            techniques=len(report.techniques),
            covered=counts["covered"],
            partial=counts["partial"],
            missing=counts["no-telemetry"],
        )
    )
    if not report.telemetry_input.complete:
        _echo_terminal(
            say(
                "apollo: telemetry input is partial (accepted=%(accepted)s, "
                "rejected=%(rejected)s, truncated=%(truncated)s)",
                accepted=report.telemetry_input.accepted,
                rejected=report.telemetry_input.rejected,
                truncated=report.telemetry_input.truncated,
            ),
            err=True,
        )
    if strict and report.blind_spots:
        raise typer.Exit(code=int(ExitCode.FINDINGS))
    if strict and not report.telemetry_input.complete:
        raise typer.Exit(code=int(ExitCode.FINDINGS))


@app.command("coverage-trend")
def coverage_trend(
    directory: Path = typer.Option(
        DEFAULT_RULES_DIR, "--rules", help="Directory of YAML rules (held fixed across snapshots)."
    ),
    snapshot: list[Path] = typer.Option(
        ...,
        "--snapshot",
        help="NDJSON telemetry file for one run, oldest first (repeatable, min 2). Each "
        "snapshot's available event types are measured against the same rule set.",
    ),
    output_format: OutputFormat = typer.Option(
        OutputFormat.TABLE, "--format", help="Render as table (human) or json (machine)."
    ),
    strict: bool = typer.Option(
        False,
        "--strict",
        help="Exit non-zero when coverage regressed (a reopened blind spot or a drop).",
    ),
    max_rules: int = typer.Option(DEFAULT_MAX_RULES, "--max-rules"),
    max_rule_bytes: int = typer.Option(DEFAULT_MAX_RULE_BYTES, "--max-rule-bytes"),
    max_stream_bytes: int = typer.Option(DEFAULT_MAX_STREAM_BYTES, "--max-stream-bytes"),
    deadline: float = typer.Option(60.0, "--deadline"),
) -> None:
    """Show ATT&CK detection coverage across an ordered series of telemetry snapshots (`VAL-3`).

    Reuses ``apollo coverage`` for each snapshot — the rule set is held fixed and
    measured against each telemetry file in turn (oldest first) — then reports the
    trend: per snapshot the structural coverage, the techniques newly covered or
    newly blind since the previous one, and the coverage delta. These are
    **structural** coverage metrics (a rule exists and its telemetry is present),
    **not** proven detection: demonstrating a rule fires on a real attack needs an
    authorized simulation (`PURPLE-1`). A reopened blind spot is surfaced, never
    averaged away. Exit code ``1`` under ``--strict`` when coverage regressed.
    Pure and offline; nothing is executed against a target.
    """
    from olympus.apollo.coverage import CoverageReport, assess_coverage, parse_telemetry_ndjson
    from olympus.apollo.coverage_trend import build_coverage_trend

    if len(snapshot) < 2:
        _echo_terminal(
            say("apollo: coverage-trend needs at least two --snapshot telemetry files"), err=True
        )
        raise typer.Exit(code=ExitCode.USAGE)
    try:
        rule_set = ApolloApplicationService().list_rules(
            directory,
            max_rules=max_rules,
            max_rule_bytes=max_rule_bytes,
            deadline_seconds=deadline,
        )
        snapshots: list[tuple[str, CoverageReport]] = []
        for path in snapshot:
            event_types, telemetry_summary = parse_telemetry_ndjson(
                read_regular_text(path, max_bytes=max_stream_bytes, label="telemetry events")
            )
            report = assess_coverage(rule_set, event_types, telemetry_input=telemetry_summary)
            snapshots.append((path.stem, report))
        trend = build_coverage_trend(snapshots)
    except (ContractCompatibilityError, OSError, TimeoutError, ValueError) as exc:
        _echo_terminal(say("apollo: coverage-trend error: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc

    if output_format is OutputFormat.JSON:
        typer.echo(json.dumps(trend.to_dict(), indent=2, sort_keys=True))
    else:
        records: list[dict[str, object]] = [
            {
                "snapshot": point.label,
                "coverage": f"{point.metrics.structural_detection_coverage:.0%}",
                "covered": point.metrics.covered,
                "partial": point.metrics.partial,
                "blind": point.metrics.no_telemetry,
                "delta": "—" if point.is_baseline else f"{point.coverage_delta:+.0%}",
                "newly_blind": ", ".join(point.newly_blind) or "—",
            }
            for point in trend.points
        ]
        typer.echo(
            render(
                records,
                ["snapshot", "coverage", "covered", "partial", "blind", "delta", "newly_blind"],
                output_format,
                title=say("ATT&CK detection coverage trend (structural; not proven detection)"),
            )
        )
    first = trend.points[0].metrics.structural_detection_coverage
    last = trend.points[-1].metrics.structural_detection_coverage
    latest_blind = trend.points[-1].metrics.no_telemetry
    _echo_terminal(
        say(
            "apollo: coverage %(first)s -> %(last)s (net %(change)s), "
            "%(latest_blind)s blind spot(s) now",
            first=f"{first:.0%}",
            last=f"{last:.0%}",
            change=f"{last - first:+.0%}",
            latest_blind=latest_blind,
        )
    )
    if strict and trend.regressed:
        raise typer.Exit(code=int(ExitCode.FINDINGS))


DEFAULT_HONEYTOKEN_MAX_BYTES = 50_000_000


@app.command("honeytoken-gen")
def honeytoken_gen(
    label: str = typer.Argument(..., help="Where the token is planted, e.g. 'wiki admin page'."),
    token_type: str = typer.Option(
        "web_beacon", "--type", help="web_beacon | dns_canary | document."
    ),
    base_domain: str = typer.Option(
        ..., "--base-domain", help="A canary hostname you control (no scheme or path)."
    ),
    engagement: str | None = typer.Option(None, "--engagement", help="Engagement id to scope to."),
    notes: str = typer.Option("", "--notes", help="Optional free-text note."),
    registry: Path | None = typer.Option(
        None, "--registry", help="If set, append the token to this registry file (0600)."
    ),
) -> None:
    """Generate a defensive honeytoken and (optionally) record it in a registry.

    A honeytoken is bait with no legitimate use, so any later access to it is
    suspicious. It detects access to infrastructure you control; it is not a tool
    for tracking people.
    """
    if token_type not in ("web_beacon", "dns_canary", "document"):
        _echo_terminal(say("apollo: --type must be web_beacon, dns_canary or document"), err=True)
        raise typer.Exit(code=ExitCode.USAGE)
    try:
        token = generate_honeytoken(
            token_type,  # type: ignore[arg-type]
            label,
            base_domain=base_domain,
            engagement_id=engagement,
            notes=notes,
        )
        book: HoneytokenRegistry | None = None
        if registry is not None:
            book = load_registry(registry) if registry.exists() else HoneytokenRegistry()
            book.add(token)
            save_registry(book, registry)
    except (HoneytokenError, OSError, ValueError) as exc:
        _echo_terminal(say("apollo: honeytoken-gen error: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    typer.echo(json.dumps(token.to_dict(), indent=2, sort_keys=True))
    _echo_terminal(
        say(
            "apollo: generated %(token_type)s honeytoken %(token_id)s; watch for %(trap)s",
            token_type=token.token_type,
            token_id=token.token_id,
            trap=token.trap,
        ),
        err=True,
    )


@app.command("honeytoken-scan")
def honeytoken_scan(
    registry: Path = typer.Option(..., "--registry", help="Honeytoken registry to correlate."),
    input_path: Path = typer.Option(
        ..., "--input", help="Collected text (web/DNS logs) to scan for token hits."
    ),
    max_bytes: int = typer.Option(DEFAULT_HONEYTOKEN_MAX_BYTES, "--max-bytes"),
) -> None:
    """Correlate collected logs against a honeytoken registry and report triggers.

    Exits with the FINDINGS code when at least one token was triggered, OK when
    the collected text contains no planted artifact.
    """
    try:
        book = load_registry(registry)
        text = read_regular_text(input_path, max_bytes=max_bytes, label="honeytoken scan input")
        triggers = scan_observations(book, text)
    except (HoneytokenError, OSError, ValueError) as exc:
        _echo_terminal(say("apollo: honeytoken-scan error: %(exc)s", exc=exc), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    typer.echo(json.dumps(triggers_to_dict(triggers), indent=2, sort_keys=True))
    _echo_terminal(
        say(
            "apollo: %(count)s honeytoken(s) triggered from %(total)s registered",
            count=len(triggers),
            total=len(book.tokens),
        ),
        err=True,
    )
    if triggers:
        raise typer.Exit(code=int(ExitCode.FINDINGS))
