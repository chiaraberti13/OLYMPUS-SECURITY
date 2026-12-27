"""Command-line presentation for bounded Vulcan application workflows."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import typer

from olympus.apollo.attack import build_navigator_layer
from olympus.core.enums import Confidence, FindingStatus, Severity, Source
from olympus.core.execution import CancellationRequested, ExecutionPolicyError, safe_terminal_text
from olympus.core.exit_codes import ExitCode
from olympus.core.fileio import atomic_write_bytes, atomic_write_text, read_regular_text
from olympus.core.finding_lifecycle import (
    SUPPRESSED_STATUSES,
    close_after_retest,
    record_transition,
)
from olympus.core.i18n import msg, say, tr
from olympus.core.models import Asset, Event, Finding
from olympus.core.notifications import (
    EmailChannel,
    NotificationChannel,
    NotificationDispatcher,
    PinnedWebhookPoster,
    SmtpEmailTransport,
    WebhookChannel,
    notification_from_finding,
)
from olympus.core.output import OutputFormat, render, render_table
from olympus.core.paths import output_path
from olympus.engines.evidence import EvidenceError, verify_evidence
from olympus.engines.provenance import engine_run
from olympus.findings.encryption import (
    FINDINGS_ENCRYPTION_KEY_ENV,
    FindingsEncryptionError,
    decrypt_findings_document,
    encrypt_findings_document,
    looks_encrypted,
)
from olympus.findings.store import FindingTransitionBackupInfo, SqliteFindingTransitionStore
from olympus.metis.models import Indicator, IntelCaseDocument
from olympus.minerva.application import (
    MinervaApplicationService,
    MinervaLedgerRequest,
    load_evidence,
)
from olympus.minerva.custody import (
    DEFAULT_MAX_ENTRIES,
    DEFAULT_MAX_LEDGER_BYTES,
    CustodyRecord,
    load_custody_key,
)
from olympus.vulcan.aggregate import (
    DEFAULT_MAX_FILES,
    DEFAULT_MAX_INPUT_BYTES,
    DEFAULT_MAX_ITEMS_PER_FILE,
    DEFAULT_MAX_TOTAL_ITEMS,
    AggregationError,
    filter_min_severity,
    load_assets,
    load_events,
    load_findings,
)
from olympus.vulcan.application import (
    DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_MAX_TOTAL_INPUT_BYTES,
    VulcanApplicationService,
    VulcanRankRequest,
    VulcanReportRequest,
)
from olympus.vulcan.attack import (
    ATTACK_MAP_VERSION,
    AttackMappingError,
    ReviewedAssociation,
    associate_all,
    technique_counts,
)
from olympus.vulcan.comparative import ComparativeReport, build_comparative_report
from olympus.vulcan.compare import AssetSurfaceDiff, ScanDiff, diff_assets, diff_findings
from olympus.vulcan.correlate import correlations_document
from olympus.vulcan.enrichment import (
    DEFAULT_MAX_FEED_BYTES,
    CatalogProvenance,
    EnrichmentError,
    enrich_findings,
    epss_response_provenance,
    extract_cves,
    fetch_epss_scores,
    fetch_kev_catalog,
    kev_catalog_provenance,
    parse_epss_response,
    parse_kev_catalog,
    prioritize,
)
from olympus.vulcan.evidence_view import (
    LIST_COLUMNS as EVIDENCE_COLUMNS,
)
from olympus.vulcan.evidence_view import (
    build_finding_evidence_view,
)
from olympus.vulcan.explain import (
    EngineRun,
    FindingExplanation,
    explain_finding,
    explanations_document,
)
from olympus.vulcan.lifecycle import FindingLifecycle, classify_lifecycle
from olympus.vulcan.pdf import PdfUnavailableError
from olympus.vulcan.portable import (
    PortabilityError,
)
from olympus.vulcan.portable import (
    export_assets as portable_export_assets,
)
from olympus.vulcan.portable import (
    export_findings as portable_export_findings,
)
from olympus.vulcan.portable import (
    import_assets as portable_import_assets,
)
from olympus.vulcan.portable import (
    import_findings as portable_import_findings,
)
from olympus.vulcan.provenance import load_themis_result
from olympus.vulcan.report import export_report, export_text
from olympus.vulcan.sarif import SarifImportError, findings_to_sarif, sarif_to_findings
from olympus.vulcan.search import FindingFilter, search_findings
from olympus.vulcan.trend import build_finding_trend
from olympus.vulcan.view import LIST_COLUMNS, FindingView, rank_by_risk

DEFAULT_REPORT_OUTPUT = output_path("vulcan-report.json")

app = typer.Typer(
    help="Vulcan — Findings aggregation & report engine.",
    no_args_is_help=True,
)
_APPLICATION_ERRORS = (
    AggregationError,
    AttackMappingError,
    CancellationRequested,
    EnrichmentError,
    ExecutionPolicyError,
    OSError,
    TimeoutError,
    ValueError,
)
DEFAULT_ENRICH_OUTPUT = output_path("vulcan-enrichment.json")
DEFAULT_ATTACK_OUTPUT = output_path("vulcan-attack.json")


def _load_attack_reviews(path: Path) -> dict[str, list[ReviewedAssociation]]:
    """Load a human-review ATT&CK file: {finding_id: [{technique,name,tactic,...}]}.

    Strict and bounded: unknown structure or an invalid confidence raises an
    ``AttackMappingError`` so a malformed review file never silently produces an
    empty or partial overlay.
    """
    raw = read_regular_text(path, max_bytes=DEFAULT_MAX_INPUT_BYTES, label="ATT&CK reviews")
    try:
        document = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise AttackMappingError(msg("review file is not valid JSON: %(exc)s", exc=exc)) from exc
    if not isinstance(document, dict):
        raise AttackMappingError(msg("review file must be a JSON object keyed by finding id"))
    reviews: dict[str, list[ReviewedAssociation]] = {}
    for finding_id, entries in document.items():
        if not isinstance(entries, list):
            raise AttackMappingError(
                msg("reviews for %(finding_id)s must be a list", finding_id=repr(finding_id))
            )
        parsed: list[ReviewedAssociation] = []
        for entry in entries:
            if not isinstance(entry, dict):
                raise AttackMappingError(
                    msg(
                        "each review for %(finding_id)s must be an object",
                        finding_id=repr(finding_id),
                    )
                )
            try:
                confidence = Confidence(str(entry["confidence"]))
            except (KeyError, ValueError) as exc:
                raise AttackMappingError(
                    msg(
                        "review for %(finding_id)s needs a valid confidence (low|medium|high)",
                        finding_id=repr(finding_id),
                    )
                ) from exc
            try:
                parsed.append(
                    ReviewedAssociation(
                        technique=str(entry["technique"]),
                        name=str(entry.get("name", "")),
                        tactic=str(entry["tactic"]),
                        confidence=confidence,
                        rationale=str(entry["rationale"]),
                    )
                )
            except KeyError as exc:
                raise AttackMappingError(
                    msg(
                        "review for %(finding_id)s is missing field %(exc)s",
                        finding_id=repr(finding_id),
                        exc=exc,
                    )
                ) from exc
        reviews[str(finding_id)] = parsed
    return reviews


@app.command()
def report(
    engagement: str = typer.Option(..., "--engagement", help="Engagement name for the report."),
    assets: list[Path] = typer.Option(
        [], "--assets", help="core.Asset JSON file(s) to include (repeatable)."
    ),
    findings: list[Path] = typer.Option(
        [], "--findings", help="core.Finding JSON file(s) to include (repeatable)."
    ),
    alerts: list[Path] = typer.Option(
        [], "--alerts", help="core.Alert JSON file(s) to include (repeatable)."
    ),
    themis_results: list[Path] = typer.Option(
        [],
        "--themis-result",
        help="Manifest-bound olympus.themis-result 1.2.0 or 1.3.0 file(s) (repeatable).",
    ),
    signed_manifests: list[Path] = typer.Option(
        [],
        "--signed-manifest",
        help="Signed engagement manifest file(s) matching the Themis results (repeatable).",
    ),
    manifest_public_key: Path | None = typer.Option(
        None,
        "--manifest-public-key",
        help="Pinned Ed25519 public key used to verify report authorization provenance.",
    ),
    manifest: Path | None = typer.Option(
        None,
        "--manifest",
        help="Engagement manifest (signed or plain) whose scope, methodology and "
        "disclaimer populate the reusable Markdown/HTML report sections.",
    ),
    output: Path = typer.Option(DEFAULT_REPORT_OUTPUT, "--output", help="JSON report output path."),
    markdown: Path | None = typer.Option(
        None, "--markdown", help="If set, also write a Markdown report to this path."
    ),
    html_output: Path | None = typer.Option(
        None, "--html", help="If set, also write a self-contained HTML report to this path."
    ),
    csv_output: Path | None = typer.Option(
        None,
        "--csv",
        help="If set, also write a spreadsheet-safe CSV of the ranked findings "
        "to this path (cells neutralised against formula injection).",
    ),
    pdf_output: Path | None = typer.Option(
        None,
        "--pdf",
        help="If set, also write a formatted PDF report (needs the 'report' extra).",
    ),
    explanations_output: Path | None = typer.Option(
        None,
        "--explanations",
        help="If set, also write a companion olympus.finding-explanations JSON with "
        "the shared EXPL-1 explanation of each reported finding (same core as the "
        "CLI and the API).",
    ),
    correlations_output: Path | None = typer.Option(
        None,
        "--correlations",
        help="If set, also write a companion olympus.correlations JSON with the "
        "CORR-1 relationships between the reported findings (same core as the CLI "
        "and the API).",
    ),
    compare_baseline: list[Path] = typer.Option(
        [],
        "--compare-baseline",
        help="Earlier-run core.Finding JSON file(s) to compare the report's "
        "findings against (repeatable); requires --compare-output.",
    ),
    compare_output: Path | None = typer.Option(
        None,
        "--compare-output",
        help="If set, also write a companion scan-diff JSON (VAL-1) classifying the "
        "reported findings as new/resolved/persistent against --compare-baseline "
        "(same core as `vulcan diff`).",
    ),
    kev: Path | None = typer.Option(
        None, "--kev", help="Local CISA KEV catalogue JSON: adds KEV flags to the PDF (offline)."
    ),
    epss: Path | None = typer.Option(
        None,
        "--epss",
        help="Local FIRST EPSS response JSON: adds EPSS scores to the PDF (offline).",
    ),
    min_severity: Severity | None = typer.Option(
        None, "--min-severity", help="Only include findings at or above this severity."
    ),
    section: str = typer.Option(
        "full",
        "--section",
        help="Markdown/HTML report scope: 'full' (every section) or 'executive' "
        "(summary + severity table + compact finding overview).",
    ),
    max_files: int = typer.Option(DEFAULT_MAX_FILES, "--max-files"),
    max_input_bytes: int = typer.Option(DEFAULT_MAX_INPUT_BYTES, "--max-input-bytes"),
    max_total_input_bytes: int = typer.Option(
        DEFAULT_MAX_TOTAL_INPUT_BYTES, "--max-total-input-bytes"
    ),
    max_items_per_file: int = typer.Option(DEFAULT_MAX_ITEMS_PER_FILE, "--max-items-per-file"),
    max_total_items: int = typer.Option(DEFAULT_MAX_TOTAL_ITEMS, "--max-total-items"),
    max_output_bytes: int = typer.Option(DEFAULT_MAX_OUTPUT_BYTES, "--max-output-bytes"),
    deadline: float = typer.Option(120.0, "--deadline"),
) -> None:
    """Aggregate strict inputs into consistent JSON, Markdown, HTML and PDF views."""
    if section not in ("full", "executive"):
        typer.echo(say("vulcan: --section must be 'full' or 'executive'"), err=True)
        raise typer.Exit(code=ExitCode.USAGE)
    if bool(compare_baseline) != bool(compare_output):
        typer.echo(
            say("vulcan: --compare-baseline and --compare-output must be used together"),
            err=True,
        )
        raise typer.Exit(code=ExitCode.USAGE)
    outputs = tuple(
        path
        for path in (
            output,
            markdown,
            html_output,
            csv_output,
            pdf_output,
            explanations_output,
            correlations_output,
            compare_output,
        )
        if path is not None
    )
    try:
        kev_catalog = (
            parse_kev_catalog(
                read_regular_text(kev, max_bytes=DEFAULT_MAX_FEED_BYTES, label="KEV feed")
            )
            if kev is not None
            else {}
        )
        epss_scores = (
            parse_epss_response(
                read_regular_text(epss, max_bytes=DEFAULT_MAX_FEED_BYTES, label="EPSS feed")
            )
            if epss is not None
            else {}
        )
        trusted_manifest_public_key_pem = (
            read_regular_text(
                manifest_public_key,
                max_bytes=64_000,
                label="manifest public key",
            )
            if manifest_public_key is not None
            else None
        )
        outcome = VulcanApplicationService().report(
            VulcanReportRequest(
                engagement=engagement,
                asset_paths=tuple(assets),
                finding_paths=tuple(findings),
                alert_paths=tuple(alerts),
                themis_result_paths=tuple(themis_results),
                signed_manifest_paths=tuple(signed_manifests),
                trusted_manifest_public_key_pem=trusted_manifest_public_key_pem,
                engagement_manifest_path=manifest,
                excluded_paths=outputs,
                min_severity=min_severity,
                render_markdown=markdown is not None,
                render_html=html_output is not None,
                render_csv=csv_output is not None,
                render_pdf=pdf_output is not None,
                section="executive" if section == "executive" else "full",
                kev_catalog=kev_catalog,
                epss_scores=epss_scores,
                max_files=max_files,
                max_input_bytes=max_input_bytes,
                max_total_input_bytes=max_total_input_bytes,
                max_items_per_file=max_items_per_file,
                max_total_items=max_total_items,
                max_output_bytes=max_output_bytes,
                deadline_seconds=deadline,
            )
        )
        export_report(outcome.report, output)
        if markdown is not None and outcome.markdown is not None:
            export_text(outcome.markdown, markdown)
        if html_output is not None and outcome.html is not None:
            export_text(outcome.html, html_output)
        if csv_output is not None and outcome.csv is not None:
            export_text(outcome.csv, csv_output)
        if pdf_output is not None and outcome.pdf is not None:
            atomic_write_bytes(pdf_output, outcome.pdf, mode=0o600)
        if explanations_output is not None:
            # Same shared core as the CLI `explain` and the API, over the report's
            # own ranked/filtered findings, so every surface agrees (EXPL-2).
            export_report(explanations_document(outcome.report.findings), explanations_output)
        if correlations_output is not None:
            # Same shared core as the CLI `correlate` and the API, over the report's
            # own ranked/filtered findings, so every surface agrees (CORR-2).
            export_report(correlations_document(outcome.report.findings), correlations_output)
        if compare_output is not None:
            # VAL-1 comparative report: classify the report's own ranked findings
            # against an earlier run with the same core as `vulcan diff`.
            baseline_findings = load_findings(
                compare_baseline,
                max_files=max_files,
                max_bytes=max_input_bytes,
                max_items_per_file=max_items_per_file,
                max_total_items=max_total_items,
            )
            export_report(
                diff_findings(baseline_findings, outcome.report.findings).to_dict(),
                compare_output,
            )
    except PdfUnavailableError as exc:
        typer.echo(safe_terminal_text(say("vulcan: %(exc)s", exc=exc)), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    except _APPLICATION_ERRORS as exc:
        typer.echo(safe_terminal_text(say("vulcan: %(exc)s", exc=exc)), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc

    typer.echo(json.dumps(outcome.report.summary.model_dump(mode="json"), indent=2, sort_keys=True))
    typer.echo(say("vulcan: wrote report to %(output)s", output=output), err=True)
    if markdown is not None:
        typer.echo(
            say("vulcan: wrote Markdown report to %(markdown)s", markdown=markdown), err=True
        )
    if html_output is not None:
        typer.echo(
            say("vulcan: wrote HTML report to %(html_output)s", html_output=html_output), err=True
        )
    if pdf_output is not None:
        typer.echo(
            say("vulcan: wrote PDF report to %(pdf_output)s", pdf_output=pdf_output), err=True
        )
    if explanations_output is not None:
        typer.echo(
            say(
                "vulcan: wrote finding explanations to %(explanations_output)s",
                explanations_output=explanations_output,
            ),
            err=True,
        )
    if correlations_output is not None:
        typer.echo(
            say(
                "vulcan: wrote correlations to %(correlations_output)s",
                correlations_output=correlations_output,
            ),
            err=True,
        )
    if compare_output is not None:
        typer.echo(
            say("vulcan: wrote scan-diff to %(compare_output)s", compare_output=compare_output),
            err=True,
        )


@app.command()
def enrich(
    findings: list[Path] = typer.Option(
        ..., "--findings", help="core.Finding JSON file(s) to enrich (repeatable)."
    ),
    kev: Path | None = typer.Option(
        None, "--kev", help="Local CISA KEV catalogue JSON (offline enrichment)."
    ),
    epss: Path | None = typer.Option(
        None, "--epss", help="Local FIRST EPSS API JSON response (offline enrichment)."
    ),
    fetch: bool = typer.Option(
        False, "--fetch", help="Fetch KEV and EPSS live instead of reading local files."
    ),
    output: Path = typer.Option(DEFAULT_ENRICH_OUTPUT, "--output", help="Overlay JSON output."),
    output_format: OutputFormat = typer.Option(
        OutputFormat.TABLE, "--format", help="Render the ranked view as table or json."
    ),
    max_files: int = typer.Option(DEFAULT_MAX_FILES, "--max-files"),
    max_input_bytes: int = typer.Option(DEFAULT_MAX_INPUT_BYTES, "--max-input-bytes"),
    max_items_per_file: int = typer.Option(DEFAULT_MAX_ITEMS_PER_FILE, "--max-items-per-file"),
    max_total_items: int = typer.Option(DEFAULT_MAX_TOTAL_ITEMS, "--max-total-items"),
    max_feed_bytes: int = typer.Option(DEFAULT_MAX_FEED_BYTES, "--max-feed-bytes"),
) -> None:
    """Overlay CVE risk (CISA KEV + FIRST EPSS) onto findings and rank by urgency.

    Reads KEV/EPSS from local files by default (offline, reproducible); ``--fetch``
    pulls both live. The overlay never mutates the finding contract.
    """
    try:
        loaded = load_findings(
            findings,
            max_files=max_files,
            max_bytes=max_input_bytes,
            max_items_per_file=max_items_per_file,
            max_total_items=max_total_items,
        )
        provenance: list[CatalogProvenance] = []
        if fetch:
            all_cves = sorted({cve for finding in loaded for cve in extract_cves(finding)})
            kev_catalog = fetch_kev_catalog(max_bytes=max_feed_bytes)
            epss_scores = fetch_epss_scores(all_cves, max_bytes=max_feed_bytes)
        else:
            kev_catalog = {}
            if kev is not None:
                kev_body = read_regular_text(kev, max_bytes=max_feed_bytes, label="KEV feed")
                kev_catalog = parse_kev_catalog(kev_body)
                provenance.append(kev_catalog_provenance(kev_body))
            epss_scores = {}
            if epss is not None:
                epss_body = read_regular_text(epss, max_bytes=max_feed_bytes, label="EPSS feed")
                epss_scores = parse_epss_response(epss_body)
                provenance.append(epss_response_provenance(epss_body))
        enrichments = enrich_findings(loaded, kev=kev_catalog, epss=epss_scores)
        ranked = prioritize(loaded, enrichments)
        overlay = [enrichment.to_dict() for _, enrichment in ranked]
        atomic_write_text(output, json.dumps(overlay, indent=2, sort_keys=True) + "\n", mode=0o600)
    except _APPLICATION_ERRORS as exc:
        typer.echo(safe_terminal_text(say("vulcan: %(exc)s", exc=exc)), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc

    columns = ["kev", "epss", "cvss", "severity", "cves", "title"]
    records: list[dict[str, object]] = [
        {
            "kev": "YES" if enrichment.in_kev else "",
            "epss": f"{enrichment.max_epss:.3f}" if enrichment.max_epss is not None else "",
            "cvss": finding.cvss if finding.cvss is not None else "",
            "severity": finding.severity.value,
            "cves": ",".join(enrichment.cves),
            "title": finding.title,
        }
        for finding, enrichment in ranked
    ]
    kev_hits = sum(1 for _, enrichment in ranked if enrichment.in_kev)
    typer.echo(render(records, columns, output_format, title=say("Findings by real-world risk")))
    typer.echo(
        say(
            "vulcan: enriched %(loaded)s finding(s); %(kev_hits)s in CISA KEV; overlay: %(output)s",
            loaded=len(loaded),
            kev_hits=kev_hits,
            output=output,
        ),
        err=True,
    )
    # Make the provenance and freshness of the exploit intelligence visible, so a
    # stale KEV/EPSS feed is never mistaken for current (UX-F).
    for entry in provenance:
        typer.echo(
            say(
                "vulcan: enrichment source %(describe)s",
                describe=safe_terminal_text(entry.describe()),
            ),
            err=True,
        )
    if fetch:
        typer.echo(say("vulcan: enrichment source CISA KEV + FIRST EPSS, fetched live"), err=True)


@app.command()
def notify(
    findings: list[Path] = typer.Option(
        ..., "--findings", help="core.Finding JSON file(s) to announce (repeatable)."
    ),
    webhook: str | None = typer.Option(
        None,
        "--webhook",
        help="Operator webhook URL (http/https). Omit to preview only — "
        "notifications are OFF by default and nothing leaves the host without it.",
    ),
    email_to: list[str] = typer.Option(
        [],
        "--email-to",
        help="E-mail recipient(s) (repeatable). Requires --email-from/--smtp-host.",
    ),
    email_from: str | None = typer.Option(None, "--email-from", help="E-mail sender address."),
    smtp_host: str | None = typer.Option(None, "--smtp-host", help="SMTP server host."),
    smtp_port: int = typer.Option(25, "--smtp-port", help="SMTP server port."),
    min_severity: Severity = typer.Option(
        Severity.MEDIUM, "--min-severity", help="Announce only findings at or above this severity."
    ),
    output_format: OutputFormat = typer.Option(
        OutputFormat.TABLE, "--format", help="Render the notifications as table or json."
    ),
    max_files: int = typer.Option(DEFAULT_MAX_FILES, "--max-files"),
    max_input_bytes: int = typer.Option(DEFAULT_MAX_INPUT_BYTES, "--max-input-bytes"),
    max_items_per_file: int = typer.Option(DEFAULT_MAX_ITEMS_PER_FILE, "--max-items-per-file"),
    max_total_items: int = typer.Option(DEFAULT_MAX_TOTAL_ITEMS, "--max-total-items"),
) -> None:
    """Build redacted notifications from findings and optionally deliver them.

    Notifications are off by default: with no channel the command only previews
    the redacted payloads and makes no network call. ``--webhook`` POSTs each
    payload over an SSRF-safe, public-only transport; ``--email-to`` (with
    ``--email-from`` and ``--smtp-host``) sends them by e-mail. The exit code is
    ``5`` (partial) if any delivery fails, ``0`` otherwise.
    """
    try:
        loaded = load_findings(
            findings,
            max_files=max_files,
            max_bytes=max_input_bytes,
            max_items_per_file=max_items_per_file,
            max_total_items=max_total_items,
        )
        channels: list[NotificationChannel] = []
        if webhook is not None:
            channels.append(WebhookChannel(webhook, PinnedWebhookPoster()))
        if email_to:
            if email_from is None or smtp_host is None:
                raise ValueError(msg("--email-to requires --email-from and --smtp-host"))
            transport = SmtpEmailTransport(smtp_host, smtp_port)
            channels.append(EmailChannel(transport, email_from, tuple(email_to)))
    except _APPLICATION_ERRORS as exc:
        typer.echo(safe_terminal_text(say("vulcan: %(exc)s", exc=exc)), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc

    notifications = [
        notification_from_finding(finding) for finding in filter_min_severity(loaded, min_severity)
    ]
    dispatcher = NotificationDispatcher(tuple(channels))

    records: list[dict[str, object]] = []
    failures = 0
    for notification in notifications:
        results = dispatcher.dispatch(notification)
        failures += sum(1 for result in results if not result.delivered)
        records.append(
            {
                "kind": notification.kind.value,
                "severity": notification.severity.value if notification.severity else "",
                "title": notification.title,
                "delivery": (
                    ", ".join(f"{r.channel}:{r.detail}" for r in results) if results else "preview"
                ),
            }
        )

    columns = ["kind", "severity", "title", "delivery"]
    typer.echo(render(records, columns, output_format, title=say("Notifications")))
    mode = (
        f"delivered via {len(channels)} channel(s)"
        if dispatcher.enabled
        else "previewed (off by default)"
    )
    typer.echo(
        say(
            "vulcan: %(notifications)s notification(s) %(mode)s; %(failures)s delivery failure(s)",
            notifications=len(notifications),
            mode=mode,
            failures=failures,
        ),
        err=True,
    )
    if failures:
        raise typer.Exit(code=ExitCode.PARTIAL)


@app.command()
def attack(
    findings: list[Path] = typer.Option(
        ..., "--findings", help="core.Finding JSON file(s) to map to ATT&CK (repeatable)."
    ),
    reviews: Path | None = typer.Option(
        None,
        "--reviews",
        help="Optional human-review JSON ({finding_id: [{technique,name,tactic,confidence,"
        "rationale}]}); reviewed associations override the automatic mapping.",
    ),
    output: Path = typer.Option(DEFAULT_ATTACK_OUTPUT, "--output", help="Overlay JSON output."),
    navigator: Path | None = typer.Option(
        None,
        "--navigator",
        help="Also write an ATT&CK Navigator layer of the techniques these findings cover.",
    ),
    output_format: OutputFormat = typer.Option(
        OutputFormat.TABLE, "--format", help="Render the associations as table or json."
    ),
    max_files: int = typer.Option(DEFAULT_MAX_FILES, "--max-files"),
    max_input_bytes: int = typer.Option(DEFAULT_MAX_INPUT_BYTES, "--max-input-bytes"),
    max_items_per_file: int = typer.Option(DEFAULT_MAX_ITEMS_PER_FILE, "--max-items-per-file"),
    max_total_items: int = typer.Option(DEFAULT_MAX_TOTAL_ITEMS, "--max-total-items"),
) -> None:
    """Map offensive findings to MITRE ATT&CK techniques (OPS-RED). Pure & offline.

    Derives technique/tactic/confidence/rationale from each finding's CWEs via a
    versioned, reviewed mapping, marking every association as ``automatic`` or —
    when confirmed in ``--reviews`` — ``reviewed``. The finding contract is never
    mutated. With ``--navigator`` the covered techniques are exported as an ATT&CK
    Navigator layer, the same format Apollo uses for detections.
    """
    try:
        loaded = load_findings(
            findings,
            max_files=max_files,
            max_bytes=max_input_bytes,
            max_items_per_file=max_items_per_file,
            max_total_items=max_total_items,
        )
        review_map = _load_attack_reviews(reviews) if reviews is not None else None
        overlays = associate_all(loaded, reviews=review_map)
        overlay_json = [overlay.to_dict() for overlay in overlays]
        atomic_write_text(
            output, json.dumps(overlay_json, indent=2, sort_keys=True) + "\n", mode=0o600
        )
        if navigator is not None:
            layer = build_navigator_layer(
                technique_counts(overlays),
                name="Olympus Vulcan offensive findings",
                description="ATT&CK techniques covered by Olympus Vulcan findings (OPS-RED).",
            )
            atomic_write_text(
                navigator, json.dumps(layer, indent=2, sort_keys=True) + "\n", mode=0o600
            )
    except _APPLICATION_ERRORS as exc:
        typer.echo(safe_terminal_text(say("vulcan: %(exc)s", exc=exc)), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc

    records: list[dict[str, object]] = [
        {
            "finding": overlay.finding_id,
            "technique": association.technique,
            "tactic": association.tactic,
            "confidence": association.confidence.value,
            "source": association.source.value,
            "name": safe_terminal_text(association.name),
        }
        for overlay in overlays
        for association in overlay.associations
    ]
    columns = ["finding", "technique", "tactic", "confidence", "source", "name"]
    typer.echo(render(records, columns, output_format, title=say("ATT&CK coverage of findings")))
    mapped = sum(1 for overlay in overlays if overlay.associations)
    typer.echo(
        say(
            "vulcan: mapped %(mapped)s/%(overlays)s finding(s) to ATT&CK (map "
            "%(attack_map_version)s); overlay: %(output)s",
            mapped=mapped,
            overlays=len(overlays),
            attack_map_version=ATTACK_MAP_VERSION,
            output=output,
        ),
        err=True,
    )


@app.command()
def rank(
    findings: list[Path] = typer.Option(
        ..., "--findings", help="core.Finding JSON file(s) to rank (repeatable)."
    ),
    output_format: OutputFormat = typer.Option(
        OutputFormat.TABLE, "--format", help="Render as a table (human) or json (machine)."
    ),
    min_severity: Severity | None = typer.Option(
        None, "--min-severity", help="Keep only findings at or above this severity."
    ),
    status_filter: FindingStatus | None = typer.Option(
        None, "--status", help="Keep only findings in this lifecycle status."
    ),
    source: Source | None = typer.Option(
        None, "--source", help="Keep only findings from this producing module."
    ),
    asset: str = typer.Option(
        "", "--asset", help="Keep only findings on this exact asset id (case-insensitive)."
    ),
    kev_only: bool = typer.Option(
        False, "--kev-only", help="Keep only findings flagged in the CISA KEV catalogue."
    ),
    has_cve: bool = typer.Option(
        False, "--has-cve", help="Keep only findings that carry at least one CVE."
    ),
    tags: list[str] = typer.Option(
        [], "--tag", help="Keep only findings carrying ALL given tags (repeatable)."
    ),
    text: str = typer.Option(
        "", "--text", help="Case-insensitive substring across title, asset, CVE/CWE, tags."
    ),
    min_risk: float | None = typer.Option(
        None, "--min-risk", min=0.0, max=100.0, help="Keep only findings at/above this risk score."
    ),
    max_files: int = typer.Option(DEFAULT_MAX_FILES, "--max-files"),
    max_input_bytes: int = typer.Option(DEFAULT_MAX_INPUT_BYTES, "--max-input-bytes"),
    max_total_input_bytes: int = typer.Option(
        DEFAULT_MAX_TOTAL_INPUT_BYTES, "--max-total-input-bytes"
    ),
    max_items_per_file: int = typer.Option(DEFAULT_MAX_ITEMS_PER_FILE, "--max-items-per-file"),
    max_total_items: int = typer.Option(DEFAULT_MAX_TOTAL_ITEMS, "--max-total-items"),
    deadline: float = typer.Option(60.0, "--deadline"),
) -> None:
    """Load strict findings and print exact-ID-deduplicated severity ranking.

    Optional filters reuse the shared :class:`~olympus.vulcan.search.FindingFilter`
    — the same criteria the Web findings view offers — so the CLI narrows a
    finding set identically to the browser. Filtering is applied after ranking, so
    the surviving findings keep their risk order.
    """
    try:
        ranked = VulcanApplicationService().rank(
            VulcanRankRequest(
                finding_paths=tuple(findings),
                max_files=max_files,
                max_input_bytes=max_input_bytes,
                max_total_input_bytes=max_total_input_bytes,
                max_items_per_file=max_items_per_file,
                max_total_items=max_total_items,
                deadline_seconds=deadline,
            )
        )
    except _APPLICATION_ERRORS as exc:
        typer.echo(safe_terminal_text(say("vulcan: %(exc)s", exc=exc)), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    finding_filter = FindingFilter(
        statuses=frozenset({status_filter}) if status_filter is not None else frozenset(),
        sources=frozenset({source}) if source is not None else frozenset(),
        min_severity=min_severity,
        asset_id=asset.strip() or None,
        kev_only=kev_only,
        has_cve=True if has_cve else None,
        tags=frozenset(tag.strip() for tag in tags if tag.strip()),
        text=text.strip(),
        min_risk_score=min_risk,
    )
    selected = search_findings(ranked, finding_filter)
    columns = ["severity", "title", "source", "asset_id", "finding_id"]
    records: list[dict[str, object]] = [
        {
            "severity": finding.severity.value,
            "title": finding.title,
            "source": finding.source.value,
            "asset_id": finding.asset_id,
            "finding_id": finding.finding_id,
        }
        for finding in selected
    ]
    typer.echo(render(records, columns, output_format, title=say("Findings (ranked)")))


def _diff_row(finding: Finding) -> list[str]:
    """One compact row for a scan-diff section, reusing the shared finding view."""
    cells = FindingView(finding).row()
    return [cells["risk"], cells["severity"], cells["title"], cells["asset"], cells["cve"]]


@app.command("diff")
def diff(
    baseline: list[Path] = typer.Option(
        ..., "--baseline", help="Earlier-run core.Finding JSON file(s) (repeatable)."
    ),
    current: list[Path] = typer.Option(
        ..., "--current", help="Later-run core.Finding JSON file(s) (repeatable)."
    ),
    output_format: OutputFormat = typer.Option(
        OutputFormat.TABLE, "--format", help="Render as a table (human) or json (machine)."
    ),
    max_files: int = typer.Option(DEFAULT_MAX_FILES, "--max-files"),
    max_input_bytes: int = typer.Option(DEFAULT_MAX_INPUT_BYTES, "--max-input-bytes"),
    max_items_per_file: int = typer.Option(DEFAULT_MAX_ITEMS_PER_FILE, "--max-items-per-file"),
    max_total_items: int = typer.Option(DEFAULT_MAX_TOTAL_ITEMS, "--max-total-items"),
) -> None:
    """Compare two assessment runs: what is new, resolved and still persistent.

    Findings are matched by logical identity (same asset + same vulnerability),
    not by the per-run id, so the same issue seen twice is recognised as one.
    The classification reuses ``vulcan.compare.diff_findings`` — the single place
    that decides new/resolved/persistent — so the CLI and the Web UI agree. Exit
    code ``1`` when the current run introduced any new finding (a regression the
    caller may want to act on), ``0`` when it did not.
    """
    try:
        base_findings = _load_for_view(
            baseline,
            max_files=max_files,
            max_input_bytes=max_input_bytes,
            max_items_per_file=max_items_per_file,
            max_total_items=max_total_items,
        )
        current_findings = _load_for_view(
            current,
            max_files=max_files,
            max_input_bytes=max_input_bytes,
            max_items_per_file=max_items_per_file,
            max_total_items=max_total_items,
        )
    except _APPLICATION_ERRORS as exc:
        typer.echo(safe_terminal_text(say("vulcan: %(exc)s", exc=exc)), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc

    result: ScanDiff = diff_findings(base_findings, current_findings)
    if output_format is OutputFormat.JSON:
        typer.echo(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    else:
        columns = ["risk", "severity", "title", "asset", "cve"]
        typer.echo(
            render_table(
                columns, [_diff_row(f) for f in result.new], title=say("New (regressions)")
            )
        )
        typer.echo(
            render_table(columns, [_diff_row(f) for f in result.resolved], title=say("Resolved"))
        )
        typer.echo(
            render_table(
                [*columns, "severity change"],
                [
                    [
                        *_diff_row(item.current),
                        (
                            f"{item.baseline.severity.value} → {item.current.severity.value}"
                            if item.severity_changed
                            else "—"
                        ),
                    ]
                    for item in result.persistent
                ],
                title=say("Persistent"),
            )
        )
    summary = result.summary()
    typer.echo(
        say(
            "vulcan: %(new)s new, %(resolved)s resolved, %(persistent)s persistent "
            "(%(worsened)s worsened)",
            **summary,
        ),
        err=True,
    )
    raise typer.Exit(code=ExitCode.FINDINGS if result.has_regressions else ExitCode.OK)


def _asset_diff_row(asset: Asset) -> list[str]:
    return [
        safe_terminal_text(asset.asset_id),
        asset.asset_type.value,
        asset.criticality.value,
        safe_terminal_text(asset.hostname or "—"),
        safe_terminal_text(", ".join(sorted(asset.ip_addresses)) or "—"),
    ]


@app.command("asset-diff")
def asset_diff(
    baseline: list[Path] = typer.Option(
        ..., "--baseline", help="Earlier-snapshot core.Asset JSON file(s) (repeatable)."
    ),
    current: list[Path] = typer.Option(
        ..., "--current", help="Later-snapshot core.Asset JSON file(s) (repeatable)."
    ),
    output_format: OutputFormat = typer.Option(
        OutputFormat.TABLE, "--format", help="Render as a table (human) or json (machine)."
    ),
    max_files: int = typer.Option(DEFAULT_MAX_FILES, "--max-files"),
    max_input_bytes: int = typer.Option(DEFAULT_MAX_INPUT_BYTES, "--max-input-bytes"),
    max_items_per_file: int = typer.Option(DEFAULT_MAX_ITEMS_PER_FILE, "--max-items-per-file"),
    max_total_items: int = typer.Option(DEFAULT_MAX_TOTAL_ITEMS, "--max-total-items"),
) -> None:
    """Compare two asset snapshots: how the attack surface changed (`VAL-1`).

    Assets are matched by logical identity (``asset_id``), not per-run position, so
    the same asset seen twice is recognised as one. The classification reuses
    ``vulcan.compare.diff_assets`` — the single place that decides
    new/removed/persistent — so every surface agrees. Exit code ``1`` when the
    current snapshot expanded the attack surface (introduced any new asset), ``0``
    when it did not. Pure and offline.
    """
    try:
        base_assets = load_assets(
            baseline,
            max_files=max_files,
            max_bytes=max_input_bytes,
            max_items_per_file=max_items_per_file,
            max_total_items=max_total_items,
        )
        current_assets = load_assets(
            current,
            max_files=max_files,
            max_bytes=max_input_bytes,
            max_items_per_file=max_items_per_file,
            max_total_items=max_total_items,
        )
    except _APPLICATION_ERRORS as exc:
        typer.echo(safe_terminal_text(say("vulcan: %(exc)s", exc=exc)), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc

    result: AssetSurfaceDiff = diff_assets(base_assets, current_assets)
    if output_format is OutputFormat.JSON:
        typer.echo(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    else:
        columns = ["asset", "type", "criticality", "hostname", "ips"]
        typer.echo(
            render_table(
                columns, [_asset_diff_row(a) for a in result.new], title=say("New (surface)")
            )
        )
        typer.echo(
            render_table(
                columns, [_asset_diff_row(a) for a in result.removed], title=say("Removed")
            )
        )
        typer.echo(
            render_table(
                [*columns, "change"],
                [
                    [
                        *_asset_diff_row(item.current),
                        ", ".join(
                            change
                            for change, active in (
                                ("criticality", item.criticality_changed),
                                ("surface", item.attack_surface_changed),
                            )
                            if active
                        )
                        or "—",
                    ]
                    for item in result.persistent
                ],
                title=say("Persistent"),
            )
        )
    summary = result.summary()
    typer.echo(
        say(
            "vulcan: %(new)s new, %(removed)s removed, "
            "%(persistent)s persistent (%(surface_changed)s surface-changed)",
            **summary,
        ),
        err=True,
    )
    raise typer.Exit(code=ExitCode.FINDINGS if result.surface_expanded else ExitCode.OK)


@app.command("trend")
def trend(
    snapshot: list[Path] = typer.Option(
        ...,
        "--snapshot",
        help="A core.Finding JSON bundle for one run, oldest first (repeatable, min 2).",
    ),
    output_format: OutputFormat = typer.Option(
        OutputFormat.TABLE, "--format", help="Render as a table (human) or json (machine)."
    ),
    max_files: int = typer.Option(DEFAULT_MAX_FILES, "--max-files"),
    max_input_bytes: int = typer.Option(DEFAULT_MAX_INPUT_BYTES, "--max-input-bytes"),
    max_items_per_file: int = typer.Option(DEFAULT_MAX_ITEMS_PER_FILE, "--max-items-per-file"),
    max_total_items: int = typer.Option(DEFAULT_MAX_TOTAL_ITEMS, "--max-total-items"),
) -> None:
    """Show the finding severity trend across an ordered series of runs.

    Each ``--snapshot`` is one run's finding bundle, given oldest first. The trend
    reuses ``vulcan.trend.build_finding_trend`` — which in turn reuses the shared
    diff and severity breakdown — so the CLI and any report agree. Exit code ``1``
    when the most recent snapshot introduced any new finding (a regression), ``0``
    otherwise.
    """
    if len(snapshot) < 2:
        typer.echo(say("vulcan: trend needs at least two --snapshot bundles"), err=True)
        raise typer.Exit(code=ExitCode.USAGE)
    try:
        snapshots = [
            (
                path.stem,
                _load_for_view(
                    [path],
                    max_files=max_files,
                    max_input_bytes=max_input_bytes,
                    max_items_per_file=max_items_per_file,
                    max_total_items=max_total_items,
                ),
            )
            for path in snapshot
        ]
    except _APPLICATION_ERRORS as exc:
        typer.echo(safe_terminal_text(say("vulcan: %(exc)s", exc=exc)), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc

    result = build_finding_trend(snapshots)
    if output_format is OutputFormat.JSON:
        typer.echo(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    else:
        columns = ["run", "total", "critical", "high", "medium", "low", "info", "new", "resolved"]
        rows = [
            [
                safe_terminal_text(point.label),
                str(point.total),
                str(point.severity_breakdown["critical"]),
                str(point.severity_breakdown["high"]),
                str(point.severity_breakdown["medium"]),
                str(point.severity_breakdown["low"]),
                str(point.severity_breakdown["info"]),
                "—" if point.is_baseline else str(point.new),
                "—" if point.is_baseline else str(point.resolved),
            ]
            for point in result.points
        ]
        typer.echo(render_table(columns, rows, title=say("Finding trend (oldest first)")))
    raise typer.Exit(code=ExitCode.FINDINGS if result.regressed else ExitCode.OK)


@app.command("lifecycle")
def lifecycle(
    snapshot: list[Path] = typer.Option(
        ...,
        "--snapshot",
        help="A core.Finding JSON bundle for one run, oldest first (repeatable, min 1).",
    ),
    output_format: OutputFormat = typer.Option(
        OutputFormat.TABLE, "--format", help="Render as a table (human) or json (machine)."
    ),
    max_files: int = typer.Option(DEFAULT_MAX_FILES, "--max-files"),
    max_input_bytes: int = typer.Option(DEFAULT_MAX_INPUT_BYTES, "--max-input-bytes"),
    max_items_per_file: int = typer.Option(DEFAULT_MAX_ITEMS_PER_FILE, "--max-items-per-file"),
    max_total_items: int = typer.Option(DEFAULT_MAX_TOTAL_ITEMS, "--max-total-items"),
) -> None:
    """Classify the latest run's findings against the whole assessment history.

    Each ``--snapshot`` is one run's finding bundle, given oldest first. Against
    the full history, every logical finding in the most recent snapshot is
    **new** (never seen before), **persistent** (also in the previous run) or
    **reappeared** (resolved earlier and now open again); findings in the previous
    run but not the latest are **resolved**. "Reappeared" is derived from history,
    not a new finding state. The classification reuses
    ``vulcan.lifecycle.classify_lifecycle`` so the CLI and any report agree. Exit
    code ``1`` when the latest run introduced any new or reappeared finding (a
    regression), ``0`` otherwise.
    """
    try:
        snapshots = [
            (
                path.stem,
                _load_for_view(
                    [path],
                    max_files=max_files,
                    max_input_bytes=max_input_bytes,
                    max_items_per_file=max_items_per_file,
                    max_total_items=max_total_items,
                ),
            )
            for path in snapshot
        ]
    except _APPLICATION_ERRORS as exc:
        typer.echo(safe_terminal_text(say("vulcan: %(exc)s", exc=exc)), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc

    result: FindingLifecycle = classify_lifecycle(snapshots)
    if output_format is OutputFormat.JSON:
        typer.echo(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    else:
        columns = ["risk", "severity", "title", "asset", "cve"]
        typer.echo(render_table(columns, [_diff_row(f) for f in result.new], title=say("New")))
        typer.echo(
            render_table(
                [*columns, "absent for"],
                [[*_diff_row(item.current), str(item.absent_for)] for item in result.reappeared],
                title=say("Reappeared"),
            )
        )
        typer.echo(
            render_table(
                columns, [_diff_row(p.current) for p in result.persistent], title=say("Persistent")
            )
        )
        typer.echo(
            render_table(columns, [_diff_row(f) for f in result.resolved], title=say("Resolved"))
        )
    summary = result.summary()
    typer.echo(
        say(
            "vulcan: %(new)s new, %(reappeared)s reappeared, "
            "%(persistent)s persistent, %(resolved)s resolved (%(worsened)s worsened)",
            **summary,
        ),
        err=True,
    )
    regression = bool(result.new) or result.has_reappearances
    raise typer.Exit(code=ExitCode.FINDINGS if regression else ExitCode.OK)


@app.command("comparative-report")
def comparative_report(
    snapshot: list[Path] = typer.Option(
        ...,
        "--snapshot",
        help="A core.Finding JSON bundle for one run, oldest first (repeatable, min 2).",
    ),
    asset_baseline: list[Path] = typer.Option(
        [],
        "--asset-baseline",
        help="Earlier-snapshot core.Asset JSON file(s) for the attack-surface diff "
        "(repeatable); pair with --asset-current.",
    ),
    asset_current: list[Path] = typer.Option(
        [],
        "--asset-current",
        help="Later-snapshot core.Asset JSON file(s) for the attack-surface diff "
        "(repeatable); pair with --asset-baseline.",
    ),
    engagement: str | None = typer.Option(
        None, "--engagement", help="Engagement name shown in the report header."
    ),
    report_format: str = typer.Option(
        "markdown",
        "--format",
        help="Render as 'markdown' (human report) or 'json' (machine document).",
    ),
    output: Path | None = typer.Option(
        None, "--output", help="If set, write the report to this path instead of stdout."
    ),
    max_files: int = typer.Option(DEFAULT_MAX_FILES, "--max-files"),
    max_input_bytes: int = typer.Option(DEFAULT_MAX_INPUT_BYTES, "--max-input-bytes"),
    max_items_per_file: int = typer.Option(DEFAULT_MAX_ITEMS_PER_FILE, "--max-items-per-file"),
    max_total_items: int = typer.Option(DEFAULT_MAX_TOTAL_ITEMS, "--max-total-items"),
) -> None:
    """Build a comparative report across an ordered assessment history (`VAL-1`).

    Combines the finding lifecycle over the whole history (new/persistent/
    reappeared/resolved, reusing ``vulcan lifecycle``) with the optional
    attack-surface diff between a baseline and current asset snapshot (reusing
    ``vulcan asset-diff``) into one human-readable, offline, deterministic report.
    Give ``--snapshot`` oldest first (at least two). The asset diff is included
    only when **both** ``--asset-baseline`` and ``--asset-current`` are supplied.
    Exit code ``1`` when the latest state regressed (a new or reappeared finding,
    or the attack surface grew), ``0`` otherwise.
    """
    if report_format not in ("markdown", "json"):
        typer.echo(say("vulcan: --format must be 'markdown' or 'json'"), err=True)
        raise typer.Exit(code=ExitCode.USAGE)
    if len(snapshot) < 2:
        typer.echo(
            say("vulcan: comparative-report needs at least two --snapshot bundles"), err=True
        )
        raise typer.Exit(code=ExitCode.USAGE)
    if bool(asset_baseline) != bool(asset_current):
        typer.echo(
            say("vulcan: the attack-surface diff needs both --asset-baseline and --asset-current"),
            err=True,
        )
        raise typer.Exit(code=ExitCode.USAGE)
    try:
        snapshots = [
            (
                path.stem,
                _load_for_view(
                    [path],
                    max_files=max_files,
                    max_input_bytes=max_input_bytes,
                    max_items_per_file=max_items_per_file,
                    max_total_items=max_total_items,
                ),
            )
            for path in snapshot
        ]
        base_assets = (
            load_assets(
                asset_baseline,
                max_files=max_files,
                max_bytes=max_input_bytes,
                max_items_per_file=max_items_per_file,
                max_total_items=max_total_items,
            )
            if asset_baseline
            else None
        )
        current_assets = (
            load_assets(
                asset_current,
                max_files=max_files,
                max_bytes=max_input_bytes,
                max_items_per_file=max_items_per_file,
                max_total_items=max_total_items,
            )
            if asset_current
            else None
        )
        result: ComparativeReport = build_comparative_report(
            snapshots=snapshots,
            asset_baseline=base_assets,
            asset_current=current_assets,
            engagement=engagement,
        )
    except _APPLICATION_ERRORS as exc:
        typer.echo(safe_terminal_text(say("vulcan: %(exc)s", exc=exc)), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc

    rendered = (
        json.dumps(result.to_dict(), indent=2, sort_keys=True)
        if report_format == "json"
        else result.render_markdown()
    )
    if output is not None:
        atomic_write_text(output, rendered if rendered.endswith("\n") else rendered + "\n")
        typer.echo(
            safe_terminal_text(
                say("vulcan: comparative report written to %(output)s", output=output)
            ),
            err=True,
        )
    else:
        typer.echo(rendered)
    summary = result.lifecycle.summary()
    typer.echo(
        say(
            "vulcan: %(new)s new, %(reappeared)s reappeared, "
            "%(persistent)s persistent, %(resolved)s resolved",
            **summary,
        ),
        err=True,
    )
    raise typer.Exit(code=ExitCode.FINDINGS if result.has_regression else ExitCode.OK)


def _explanation_lines(explanation: FindingExplanation) -> list[str]:
    """Render one explanation as an accessible, labelled text block."""
    lines = [safe_terminal_text(explanation.summary_line()), ""]
    lines.append(say("  Risk factors:"))
    for item in explanation.risk_factors:
        marker = "*" if item.decisive else "-"
        lines.append(safe_terminal_text(f"    {marker} {tr(item.detail)}"))
    # Each claim is shown with its epistemic class so a reader never mistakes a
    # derived value for an observation.
    for heading, entries in (
        (say("  Observed:"), explanation.observed),
        (say("  Derived:"), explanation.derived),
    ):
        lines.append(heading)
        lines.extend(
            safe_terminal_text(f"    - [{s.epistemic_class.value}] {tr(s.text)}") for s in entries
        )
    lines.append(say("  Limits:"))
    lines.extend(safe_terminal_text(f"    - {tr(entry)}") for entry in explanation.limits)
    if explanation.verifications:
        lines.append(say("  Necessary verifications:"))
        lines.extend(
            safe_terminal_text(f"    - {tr(entry)}") for entry in explanation.verifications
        )
    if explanation.remediation:
        lines.append(say("  Remediation:"))
        lines.append(safe_terminal_text(f"    {tr(explanation.remediation)}"))
    if explanation.run:
        run = explanation.run
        lines.append(say("  Run (signed evidence verified):"))
        lines.extend(
            safe_terminal_text(f"    - {label}: {value}")
            for label, value in (
                (
                    say("engine"),
                    f"{run.engine} {run.detected_version or say('version unknown')}",
                ),
                *((say("data"), f"{item.name} {item.pinned_version}") for item in run.data),
                (say("command"), " ".join(run.command)),
                (say("evidence"), run.evidence_sha256),
            )
        )
    return lines


def _load_verified_run(
    inputs: list[Path], evidence: Path, key: Path | None
) -> tuple[list[Finding], EngineRun]:
    """One Themis result and its run, only when the evidence verifies and matches it."""
    if key is None or len(inputs) != 1:
        raise ValueError(
            msg(
                "--engine-evidence needs --evidence-public-key and exactly one --input, "
                "the Themis result of that run"
            )
        )
    result = load_themis_result(inputs[0])
    public_pem = read_regular_text(key, max_bytes=16_384, label="evidence public key")
    run = engine_run(
        verify_evidence(evidence, public_pem=public_pem),
        job_id=result.job_id,
        engine=result.scanner,
        finding_count=result.finding_count,
    )
    return result.findings, run


@app.command("explain")
def explain(
    input_files: list[Path] = typer.Option(
        ..., "--input", "-i", help="core.Finding JSON bundle(s) to explain (repeatable)."
    ),
    engine_evidence: Path | None = typer.Option(
        None,
        "--engine-evidence",
        help="Signed evidence of the run that produced the input, a Themis result.",
    ),
    evidence_public_key: Path | None = typer.Option(
        None, "--evidence-public-key", help="Trusted Ed25519 key that verifies the evidence."
    ),
    output_format: OutputFormat = typer.Option(
        OutputFormat.TABLE, "--format", help="Render as a text block (human) or json (machine)."
    ),
    max_files: int = typer.Option(DEFAULT_MAX_FILES, "--max-files"),
    max_input_bytes: int = typer.Option(DEFAULT_MAX_INPUT_BYTES, "--max-input-bytes"),
    max_items_per_file: int = typer.Option(DEFAULT_MAX_ITEMS_PER_FILE, "--max-items-per-file"),
    max_total_items: int = typer.Option(DEFAULT_MAX_TOTAL_ITEMS, "--max-total-items"),
) -> None:
    """Explain why each finding is reported, how risky it is, and how sure we are.

    The explanation is derived **only** from each finding's own stored fields — no
    scanning, no network, nothing invented — separating what was observed from what
    was inferred and stating its limits. With ``--engine-evidence`` it also names the
    engine, its version and the command, once the signature and the job match. It reuses the shared
    ``vulcan.explain.explain_finding`` contract, so the CLI, API and reports agree
    (`EXPL-1`/`EXPL-2`). Findings are explained in descending risk order.
    """
    try:
        run: EngineRun | None = None
        if engine_evidence is not None:
            findings, run = _load_verified_run(input_files, engine_evidence, evidence_public_key)
        else:
            findings = _load_for_view(
                input_files,
                max_files=max_files,
                max_input_bytes=max_input_bytes,
                max_items_per_file=max_items_per_file,
                max_total_items=max_total_items,
            )
    except (*_APPLICATION_ERRORS, EvidenceError, ValueError) as exc:
        typer.echo(safe_terminal_text(say("vulcan: %(exc)s", exc=exc)), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc

    ordered = sorted(findings, key=lambda f: (-f.risk_score(), f.finding_id))
    explanations = [explain_finding(finding, run=run) for finding in ordered]
    if output_format is OutputFormat.JSON:
        typer.echo(json.dumps([item.to_dict() for item in explanations], indent=2, sort_keys=True))
    else:
        blocks: list[str] = []
        for item in explanations:
            blocks.append("\n".join(_explanation_lines(item)))
        typer.echo("\n\n".join(blocks))
    typer.echo(
        say("vulcan: explained %(explanations)s finding(s)", explanations=len(explanations)),
        err=True,
    )
    raise typer.Exit(code=ExitCode.OK)


@app.command("correlate")
def correlate(
    findings: list[Path] = typer.Option(
        [], "--findings", help="core.Finding JSON file(s) to correlate (repeatable)."
    ),
    case: Path | None = typer.Option(
        None,
        "--case",
        help="Metis olympus.metis-case document; its indicators are correlated "
        "against --events (ioc-event). Requires --events.",
    ),
    events: list[Path] = typer.Option(
        [], "--events", help="Apollo core.Event JSON bundle(s) for ioc-event (repeatable)."
    ),
    output_format: OutputFormat = typer.Option(
        OutputFormat.TABLE, "--format", help="Render as a table (human) or json (machine)."
    ),
    max_files: int = typer.Option(DEFAULT_MAX_FILES, "--max-files"),
    max_input_bytes: int = typer.Option(DEFAULT_MAX_INPUT_BYTES, "--max-input-bytes"),
    max_items_per_file: int = typer.Option(DEFAULT_MAX_ITEMS_PER_FILE, "--max-items-per-file"),
    max_total_items: int = typer.Option(DEFAULT_MAX_TOTAL_ITEMS, "--max-total-items"),
) -> None:
    """Correlate across the shared contracts (`CORR-1`): what relates to what.

    Derives deterministic relationships from the shared ``olympus.finding``
    contract — the same asset reported by two or more tool sources
    (**asset-overlap**), the same CVE across two or more assets (**shared-cve**),
    and the same Minerva evidence artifact cited by two or more findings
    (**shared-evidence**) — and, when a Metis ``--case`` and Apollo ``--events``
    are given, the cross-module **ioc-event** leads (a threat-intel indicator value
    observed in an event). The finding joins are facts (``deterministic_result``);
    an ioc-event match is a CTI lead (``suggested_correlation``), never a claim of
    compromise. Each correlation is traceable, motivated and graded. Reuses
    ``vulcan.correlate.correlations_document`` so every surface agrees. Pure and
    offline.
    """
    if bool(case) != bool(events):
        typer.echo(
            safe_terminal_text(
                say("vulcan: ioc-event correlation needs both --case and --events.")
            ),
            err=True,
        )
        raise typer.Exit(code=ExitCode.USAGE)
    if not findings and not (case and events):
        typer.echo(
            safe_terminal_text(
                say("vulcan: provide --findings, and/or --case together with --events.")
            ),
            err=True,
        )
        raise typer.Exit(code=ExitCode.USAGE)

    try:
        loaded = _load_for_view(
            findings,
            max_files=max_files,
            max_input_bytes=max_input_bytes,
            max_items_per_file=max_items_per_file,
            max_total_items=max_total_items,
        )
        indicators: tuple[Indicator, ...] = ()
        loaded_events: list[Event] = []
        if case and events:
            intel_case = IntelCaseDocument.model_validate_json(
                read_regular_text(case, max_bytes=max_input_bytes, label="Metis case")
            )
            indicators = intel_case.indicators
            loaded_events = load_events(
                events,
                max_files=max_files,
                max_bytes=max_input_bytes,
                max_items_per_file=max_items_per_file,
                max_total_items=max_total_items,
            )
    except _APPLICATION_ERRORS as exc:
        typer.echo(safe_terminal_text(say("vulcan: %(exc)s", exc=exc)), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc

    document = correlations_document(loaded, indicators=indicators, events=loaded_events)
    correlations = document["correlations"]
    assert isinstance(correlations, list)  # noqa: S101 - shape from the versioned builder
    if output_format is OutputFormat.JSON:
        typer.echo(json.dumps(document, indent=2, sort_keys=True))
    else:
        rows = [
            [
                str(item["kind"]),
                safe_terminal_text(str(item["key"])),
                str(len(item["members"])),
                safe_terminal_text(", ".join(item["sources"])),
                str(item["epistemic_class"]),
            ]
            for item in correlations
        ]
        typer.echo(
            render_table(
                ["kind", "key", "members", "sources", "epistemic class"],
                rows,
                title=say("Correlations"),
            )
        )
    typer.echo(
        say("vulcan: %(correlations)s correlation(s)", correlations=len(correlations)), err=True
    )
    raise typer.Exit(code=ExitCode.OK)


#: Bound the NDJSON import file so a hostile file cannot exhaust memory on read.
_MAX_IMPORT_BYTES = 64 * 1024 * 1024


@app.command("export")
def export_command(
    kind: str = typer.Option(..., "--kind", help="What to export: 'findings' or 'assets'."),
    input_files: list[Path] = typer.Option(
        ..., "--input", "-i", help="core.Finding/Asset JSON bundle(s) to read (repeatable)."
    ),
    output: Path = typer.Option(..., "--output", "-o", help="Portable NDJSON file to write."),
    max_files: int = typer.Option(DEFAULT_MAX_FILES, "--max-files"),
    max_input_bytes: int = typer.Option(DEFAULT_MAX_INPUT_BYTES, "--max-input-bytes"),
    max_items_per_file: int = typer.Option(DEFAULT_MAX_ITEMS_PER_FILE, "--max-items-per-file"),
    max_total_items: int = typer.Option(DEFAULT_MAX_TOTAL_ITEMS, "--max-total-items"),
) -> None:
    """Export findings or assets to portable, versioned NDJSON (one record per line).

    The file is reimportable with ``vulcan import`` and round-trips losslessly with
    the JSON bundles the loaders consume. Records are sorted by id, so the output
    is deterministic and diffable.
    """
    if kind not in {"findings", "assets"}:
        typer.echo(say("vulcan: --kind must be 'findings' or 'assets'"), err=True)
        raise typer.Exit(code=ExitCode.USAGE)
    try:
        loader = load_findings if kind == "findings" else load_assets
        loaded = loader(
            input_files,
            max_files=max_files,
            max_bytes=max_input_bytes,
            max_items_per_file=max_items_per_file,
            max_total_items=max_total_items,
        )
        serialise = portable_export_findings if kind == "findings" else portable_export_assets
        atomic_write_text(output, serialise(loaded), mode=0o600)  # type: ignore[arg-type]
    except _APPLICATION_ERRORS as exc:
        typer.echo(safe_terminal_text(say("vulcan: %(exc)s", exc=exc)), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    typer.echo(json.dumps({"kind": kind, "exported": len(loaded), "output": str(output)}, indent=2))


@app.command("import")
def import_command(
    kind: str = typer.Option(..., "--kind", help="What to import: 'findings' or 'assets'."),
    input_file: Path = typer.Option(..., "--input", "-i", help="Portable NDJSON file to read."),
    output: Path = typer.Option(..., "--output", "-o", help="core.* JSON bundle to write."),
) -> None:
    """Import findings or assets from portable NDJSON into a JSON bundle.

    Strict and all-or-nothing: the whole file is parsed and validated against the
    versioned contract before anything is written, so a malformed record imports
    nothing. The output is a canonical JSON array the Olympus loaders accept.
    """
    if kind not in {"findings", "assets"}:
        typer.echo(say("vulcan: --kind must be 'findings' or 'assets'"), err=True)
        raise typer.Exit(code=ExitCode.USAGE)
    try:
        text = read_regular_text(input_file, max_bytes=_MAX_IMPORT_BYTES, label="vulcan import")
        parse = portable_import_findings if kind == "findings" else portable_import_assets
        records: list[Finding] | list[Asset] = parse(text)
    except (OSError, ValueError, PortabilityError) as exc:
        typer.echo(safe_terminal_text(say("vulcan: invalid import: %(exc)s", exc=exc)), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    bundle = [record.model_dump(mode="json") for record in records]
    atomic_write_text(output, json.dumps(bundle, indent=2, sort_keys=True) + "\n", mode=0o600)
    typer.echo(
        json.dumps({"kind": kind, "imported": len(records), "output": str(output)}, indent=2)
    )


@app.command("encrypt-bundle")
def encrypt_bundle_command(
    input_file: Path = typer.Option(
        ..., "--input", "-i", help="Plaintext core.* JSON bundle to protect at rest."
    ),
    output: Path = typer.Option(..., "--output", "-o", help="Encrypted envelope file to write."),
) -> None:
    """Encrypt a finding/asset JSON bundle at rest with the findings key (SEC-E).

    The bundle is encrypted with authenticated symmetric encryption; the key is
    resolved from ``OLYMPUS_FINDINGS_ENCRYPTION_KEY`` through the SecretProvider
    and never written into the output. The envelope is read back transparently by
    every loader (``olympus vulcan ...`` and the Web UI) when the same key is set,
    so findings can rest encrypted without a separate decrypt step before review.
    Fail-closed: without a configured key nothing is written.
    """
    try:
        text = read_regular_text(input_file, max_bytes=_MAX_IMPORT_BYTES, label="bundle encrypt")
    except (OSError, ValueError) as exc:
        typer.echo(
            safe_terminal_text(say("vulcan: cannot read bundle: %(exc)s", exc=exc)), err=True
        )
        raise typer.Exit(code=ExitCode.USAGE) from exc
    if looks_encrypted(text):
        typer.echo(say("vulcan: input is already an encryption envelope"), err=True)
        raise typer.Exit(code=ExitCode.USAGE)
    try:
        json.loads(text)
    except json.JSONDecodeError as exc:
        typer.echo(
            safe_terminal_text(say("vulcan: bundle is not valid JSON: %(msg)s", msg=exc.msg)),
            err=True,
        )
        raise typer.Exit(code=ExitCode.USAGE) from exc
    try:
        envelope = encrypt_findings_document(text)
    except FindingsEncryptionError as exc:
        typer.echo(safe_terminal_text(say("vulcan: %(exc)s", exc=exc)), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    atomic_write_text(output, envelope, mode=0o600)
    typer.echo(json.dumps({"encrypted": str(input_file), "output": str(output)}, indent=2))


@app.command("decrypt-bundle")
def decrypt_bundle_command(
    input_file: Path = typer.Option(
        ..., "--input", "-i", help="Encrypted envelope file to decrypt."
    ),
    output: Path = typer.Option(..., "--output", "-o", help="Plaintext JSON bundle to write."),
) -> None:
    """Decrypt a bundle envelope produced by ``encrypt-bundle`` (SEC-E).

    The inverse of :func:`encrypt_bundle_command`, for export or migration. The
    key is resolved from ``OLYMPUS_FINDINGS_ENCRYPTION_KEY`` through the
    SecretProvider. Fail-closed: a missing key, a wrong key or a tampered
    ciphertext exits ``2`` and writes nothing.
    """
    try:
        text = read_regular_text(input_file, max_bytes=_MAX_IMPORT_BYTES, label="bundle decrypt")
    except (OSError, ValueError) as exc:
        typer.echo(
            safe_terminal_text(say("vulcan: cannot read envelope: %(exc)s", exc=exc)), err=True
        )
        raise typer.Exit(code=ExitCode.USAGE) from exc
    if not looks_encrypted(text):
        typer.echo(
            say(
                "vulcan: input is not an Olympus encryption envelope (set "
                "%(findings_encryption_key_env)s and encrypt with 'encrypt-bundle' first)",
                findings_encryption_key_env=FINDINGS_ENCRYPTION_KEY_ENV,
            ),
            err=True,
        )
        raise typer.Exit(code=ExitCode.USAGE)
    try:
        plaintext = decrypt_findings_document(text, max_bytes=_MAX_IMPORT_BYTES)
    except FindingsEncryptionError as exc:
        typer.echo(safe_terminal_text(say("vulcan: %(exc)s", exc=exc)), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    atomic_write_text(output, plaintext, mode=0o600)
    typer.echo(json.dumps({"decrypted": str(input_file), "output": str(output)}, indent=2))


@app.command("sarif-import")
def sarif_import_command(
    input_file: Path = typer.Option(..., "--input", "-i", help="SARIF 2.1.0 JSON file to import."),
    output: Path = typer.Option(..., "--output", "-o", help="core.Finding JSON bundle to write."),
    asset_id: str = typer.Option(
        ..., "--asset-id", help="Olympus asset id these SARIF results pertain to."
    ),
    source: Source = typer.Option(
        Source.MANUAL, "--source", help="Provenance stamped on the imported findings."
    ),
) -> None:
    """Import a third-party SARIF 2.1.0 report as a core.Finding JSON bundle.

    SARIF is the interoperability format for analysis results, so this ingests any
    SARIF-producing tool's findings into Olympus for the same lifecycle, dedup,
    diff, trend and reporting. The document is treated as hostile input: strict
    2.1.0 validation, type-checked fields and bounded sizes. A malformed document
    exits ``2`` and writes nothing. The output is a canonical JSON array the
    Olympus loaders accept.
    """
    try:
        text = read_regular_text(input_file, max_bytes=_MAX_IMPORT_BYTES, label="SARIF import")
        document = json.loads(text)
    except (OSError, ValueError) as exc:
        typer.echo(safe_terminal_text(say("vulcan: cannot read SARIF: %(exc)s", exc=exc)), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    try:
        findings = sarif_to_findings(document, asset_id=asset_id, source=source)
    except SarifImportError as exc:
        typer.echo(safe_terminal_text(say("vulcan: invalid SARIF: %(exc)s", exc=exc)), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    bundle = [finding.model_dump(mode="json") for finding in findings]
    atomic_write_text(output, json.dumps(bundle, indent=2, sort_keys=True) + "\n", mode=0o600)
    typer.echo(json.dumps({"imported": len(findings), "output": str(output)}, indent=2))


@app.command("sarif-export")
def sarif_export_command(
    input_files: list[Path] = typer.Option(
        ..., "--input", "-i", help="core.Finding JSON bundle(s) to export (repeatable)."
    ),
    output: Path = typer.Option(..., "--output", "-o", help="SARIF 2.1.0 JSON file to write."),
    max_files: int = typer.Option(DEFAULT_MAX_FILES, "--max-files"),
    max_input_bytes: int = typer.Option(DEFAULT_MAX_INPUT_BYTES, "--max-input-bytes"),
    max_items_per_file: int = typer.Option(DEFAULT_MAX_ITEMS_PER_FILE, "--max-items-per-file"),
    max_total_items: int = typer.Option(DEFAULT_MAX_TOTAL_ITEMS, "--max-total-items"),
) -> None:
    """Export findings as a SARIF 2.1.0 document for any SARIF consumer.

    Deterministic (results sorted by finding id). Severity maps to the SARIF level
    and the full Olympus severity/provenance/status/risk/CVE-CWE-KEV ride in each
    result's ``properties`` bag, so a SARIF-aware tool keeps the detail and a
    re-import loses nothing but the four-level severity collapse.
    """
    try:
        loaded = load_findings(
            input_files,
            max_files=max_files,
            max_bytes=max_input_bytes,
            max_items_per_file=max_items_per_file,
            max_total_items=max_total_items,
        )
    except _APPLICATION_ERRORS as exc:
        typer.echo(safe_terminal_text(say("vulcan: %(exc)s", exc=exc)), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    document = findings_to_sarif(loaded)
    atomic_write_text(output, json.dumps(document, indent=2, sort_keys=True) + "\n", mode=0o600)
    typer.echo(json.dumps({"exported": len(loaded), "output": str(output)}, indent=2))


findings_app = typer.Typer(
    help="Browse, filter and inspect findings (ROADMAP WEB-C).",
    no_args_is_help=True,
)
app.add_typer(findings_app, name="findings")
transitions_app = typer.Typer(
    help="Back up and restore the append-only finding-lifecycle database.",
    no_args_is_help=True,
)
findings_app.add_typer(transitions_app, name="transitions")


def _transition_backup_payload(info: FindingTransitionBackupInfo) -> dict[str, object]:
    return {
        "schema_version": info.schema_version,
        "transition_count": info.transition_count,
        "size_bytes": info.size_bytes,
        "sha256": info.sha256,
    }


@transitions_app.command("backup")
def transitions_backup(
    database: Path = typer.Option(..., "--database", help="Finding-lifecycle SQLite database."),
    output: Path = typer.Option(..., "--output", help="Snapshot destination."),
) -> None:
    """Create an atomic snapshot of the lifecycle database only."""
    try:
        info = SqliteFindingTransitionStore.backup_database(database, output)
    except (OSError, ValueError, sqlite3.Error) as exc:
        typer.echo(
            safe_terminal_text(say("vulcan: transition backup failed: %(exc)s", exc=exc)), err=True
        )
        raise typer.Exit(code=ExitCode.FAILED) from exc
    typer.echo(json.dumps(_transition_backup_payload(info), indent=2, sort_keys=True))


@transitions_app.command("verify-backup")
def transitions_verify_backup(
    backup: Path = typer.Option(..., "--backup", help="Snapshot file to verify."),
) -> None:
    """Verify schema and SQLite integrity without decrypting transition rows."""
    try:
        info = SqliteFindingTransitionStore.verify_backup(backup)
    except (OSError, ValueError, sqlite3.Error) as exc:
        typer.echo(
            safe_terminal_text(
                say("vulcan: transition backup verification failed: %(exc)s", exc=exc)
            ),
            err=True,
        )
        raise typer.Exit(code=ExitCode.FAILED) from exc
    typer.echo(json.dumps(_transition_backup_payload(info), indent=2, sort_keys=True))


@transitions_app.command("restore-backup")
def transitions_restore_backup(
    backup: Path = typer.Option(..., "--backup", help="Verified lifecycle snapshot."),
    database: Path = typer.Option(..., "--database", help="New empty database path."),
) -> None:
    """Restore to a new path; restore the encryption key separately if used."""
    try:
        info = SqliteFindingTransitionStore.restore_backup(backup, database)
    except (OSError, ValueError, sqlite3.Error) as exc:
        typer.echo(
            safe_terminal_text(say("vulcan: transition restore failed: %(exc)s", exc=exc)), err=True
        )
        raise typer.Exit(code=ExitCode.FAILED) from exc
    typer.echo(json.dumps(_transition_backup_payload(info), indent=2, sort_keys=True))


def _load_for_view(
    paths: list[Path],
    *,
    max_files: int,
    max_input_bytes: int,
    max_items_per_file: int,
    max_total_items: int,
) -> list[Finding]:
    return load_findings(
        paths,
        max_files=max_files,
        max_bytes=max_input_bytes,
        max_items_per_file=max_items_per_file,
        max_total_items=max_total_items,
    )


@findings_app.command("list")
def findings_list(
    findings: list[Path] = typer.Option(
        ..., "--findings", help="core.Finding JSON file(s) to view (repeatable)."
    ),
    output_format: OutputFormat = typer.Option(
        OutputFormat.TABLE, "--format", help="Render as a table (human) or json (machine)."
    ),
    status: list[FindingStatus] = typer.Option(
        [], "--status", help="Keep only findings in these statuses (repeatable)."
    ),
    source: list[Source] = typer.Option(
        [], "--source", help="Keep only findings from these sources (repeatable)."
    ),
    min_severity: Severity | None = typer.Option(
        None, "--min-severity", help="Keep only findings at or above this severity."
    ),
    engagement: str | None = typer.Option(
        None, "--engagement", help="Keep only findings linked to this engagement id."
    ),
    kev_only: bool = typer.Option(False, "--kev-only", help="Keep only CISA KEV-listed findings."),
    has_cve: bool | None = typer.Option(
        None, "--has-cve/--no-cve", help="Keep only findings that have (or lack) any CVE."
    ),
    tag: list[str] = typer.Option(
        [], "--tag", help="Require ALL of these tags, case-insensitive (repeatable)."
    ),
    text: str = typer.Option(
        "", "--text", help="Case-insensitive substring across finding fields."
    ),
    min_risk: float | None = typer.Option(
        None, "--min-risk", min=0.0, max=100.0, help="Keep only findings with risk score >= this."
    ),
    max_files: int = typer.Option(DEFAULT_MAX_FILES, "--max-files"),
    max_input_bytes: int = typer.Option(DEFAULT_MAX_INPUT_BYTES, "--max-input-bytes"),
    max_items_per_file: int = typer.Option(DEFAULT_MAX_ITEMS_PER_FILE, "--max-items-per-file"),
    max_total_items: int = typer.Option(DEFAULT_MAX_TOTAL_ITEMS, "--max-total-items"),
) -> None:
    """List findings, filtered and ordered by descending risk.

    The filter reuses ``vulcan.search.FindingFilter`` (the single place that
    decides what each criterion means) and the rows reuse
    ``vulcan.view.FindingView``, so the CLI narrows and renders findings exactly
    like the TUI and Web UI will. Absent data is shown as ``—``, never a
    fabricated zero.
    """
    try:
        loaded = _load_for_view(
            findings,
            max_files=max_files,
            max_input_bytes=max_input_bytes,
            max_items_per_file=max_items_per_file,
            max_total_items=max_total_items,
        )
    except _APPLICATION_ERRORS as exc:
        typer.echo(safe_terminal_text(say("vulcan: %(exc)s", exc=exc)), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc

    query = FindingFilter(
        statuses=frozenset(status),
        sources=frozenset(source),
        min_severity=min_severity,
        engagement_id=engagement,
        kev_only=kev_only,
        has_cve=has_cve,
        tags=frozenset(tag),
        text=text,
        min_risk_score=min_risk,
    )
    views = [FindingView(finding) for finding in rank_by_risk(search_findings(loaded, query))]

    if output_format is OutputFormat.JSON:
        typer.echo(json.dumps([view.detail() for view in views], indent=2, sort_keys=True))
    else:
        rows = [[view.row()[column] for column in LIST_COLUMNS] for view in views]
        typer.echo(render_table(list(LIST_COLUMNS), rows, title=say("Findings")))
    typer.echo(
        say(
            "vulcan: %(views)s finding(s) matched of %(loaded)s loaded",
            views=len(views),
            loaded=len(loaded),
        ),
        err=True,
    )


@findings_app.command("show")
def findings_show(
    finding_id: str = typer.Argument(..., help="The finding_id to inspect."),
    findings: list[Path] = typer.Option(
        ..., "--findings", help="core.Finding JSON file(s) to search (repeatable)."
    ),
    output_format: OutputFormat = typer.Option(
        OutputFormat.TABLE, "--format", help="Render as a field table (human) or json (machine)."
    ),
    max_files: int = typer.Option(DEFAULT_MAX_FILES, "--max-files"),
    max_input_bytes: int = typer.Option(DEFAULT_MAX_INPUT_BYTES, "--max-input-bytes"),
    max_items_per_file: int = typer.Option(DEFAULT_MAX_ITEMS_PER_FILE, "--max-items-per-file"),
    max_total_items: int = typer.Option(DEFAULT_MAX_TOTAL_ITEMS, "--max-total-items"),
) -> None:
    """Show one finding's full view, with every column and absent data as ``—``."""
    try:
        loaded = _load_for_view(
            findings,
            max_files=max_files,
            max_input_bytes=max_input_bytes,
            max_items_per_file=max_items_per_file,
            max_total_items=max_total_items,
        )
    except _APPLICATION_ERRORS as exc:
        typer.echo(safe_terminal_text(say("vulcan: %(exc)s", exc=exc)), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc

    match = next((finding for finding in loaded if finding.finding_id == finding_id), None)
    if match is None:
        typer.echo(
            safe_terminal_text(
                say(
                    "vulcan: no finding with id %(finding_id)s in the given file(s)",
                    finding_id=repr(finding_id),
                )
            ),
            err=True,
        )
        raise typer.Exit(code=ExitCode.USAGE)

    view = FindingView(match)
    if output_format is OutputFormat.JSON:
        typer.echo(json.dumps(view.detail(), indent=2, sort_keys=True))
    else:
        rows = [[label, value] for label, value in view.display_items()]
        typer.echo(
            render_table(
                ["field", "value"], rows, title=say("Finding %(finding_id)s", finding_id=finding_id)
            )
        )


@findings_app.command("evidence")
def findings_evidence(
    finding_id: str = typer.Argument(..., help="The finding_id whose evidence to browse."),
    findings: list[Path] = typer.Option(
        ..., "--findings", help="core.Finding JSON file(s) to search (repeatable)."
    ),
    ledger: Path | None = typer.Option(
        None,
        "--ledger",
        help="Minerva custody ledger JSON: resolves the chain of custody for "
        "structured EVD-* evidence (verified; HMAC checked when the key is set).",
    ),
    evidence: list[Path] = typer.Option(
        [],
        "--evidence",
        help="core.Evidence JSON file(s) to resolve type/URI/digest (repeatable).",
    ),
    output_format: OutputFormat = typer.Option(
        OutputFormat.TABLE, "--format", help="Render as a table (human) or json (machine)."
    ),
    max_files: int = typer.Option(DEFAULT_MAX_FILES, "--max-files"),
    max_input_bytes: int = typer.Option(DEFAULT_MAX_INPUT_BYTES, "--max-input-bytes"),
    max_items_per_file: int = typer.Option(DEFAULT_MAX_ITEMS_PER_FILE, "--max-items-per-file"),
    max_total_items: int = typer.Option(DEFAULT_MAX_TOTAL_ITEMS, "--max-total-items"),
    max_ledger_bytes: int = typer.Option(DEFAULT_MAX_LEDGER_BYTES, "--max-ledger-bytes"),
    max_entries: int = typer.Option(DEFAULT_MAX_ENTRIES, "--max-entries"),
    deadline: float = typer.Option(60.0, "--deadline"),
) -> None:
    """Browse one finding's evidence, resolved against Minerva's chain of custody.

    Each evidence reference the finding carries is classified as a structured
    ``EVD-YYYY-NNNNN`` record or an inline snippet. Structured references are
    resolved against an optional ``--ledger`` (the verified Minerva custody chain
    and its signature state) and optional ``--evidence`` records (type, URI,
    digest); inline snippets are shown redacted and stripped of terminal control
    sequences. Raw evidence content is never read — only digests and custody
    metadata — and absent custody renders honestly as ``no-custody`` rather than a
    blank (ROADMAP ``WEB-C`` / ``SEC-H``).
    """
    try:
        loaded = _load_for_view(
            findings,
            max_files=max_files,
            max_input_bytes=max_input_bytes,
            max_items_per_file=max_items_per_file,
            max_total_items=max_total_items,
        )
    except _APPLICATION_ERRORS as exc:
        typer.echo(safe_terminal_text(say("vulcan: %(exc)s", exc=exc)), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc

    match = next((finding for finding in loaded if finding.finding_id == finding_id), None)
    if match is None:
        typer.echo(
            safe_terminal_text(
                say(
                    "vulcan: no finding with id %(finding_id)s in the given file(s)",
                    finding_id=repr(finding_id),
                )
            ),
            err=True,
        )
        raise typer.Exit(code=ExitCode.USAGE)

    custody_records: tuple[CustodyRecord, ...] = ()
    signed = signature_verified = False
    evidence_anchored = True
    try:
        if ledger is not None:
            outcome = MinervaApplicationService().inspect(
                MinervaLedgerRequest(
                    ledger, max_ledger_bytes, max_entries, deadline, key=load_custody_key()
                )
            )
            custody_records = outcome.entries
            signed = outcome.signed
            signature_verified = outcome.signature_verified
            evidence_anchored = outcome.evidence_anchored
        evidence_records = {
            record.evidence_id: record for record in (load_evidence(path) for path in evidence)
        }
    except _APPLICATION_ERRORS as exc:
        typer.echo(safe_terminal_text(say("vulcan: %(exc)s", exc=exc)), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc

    view = build_finding_evidence_view(
        match,
        custody_records=custody_records,
        evidence_records=evidence_records,
        signed=signed,
        signature_verified=signature_verified,
        evidence_anchored=evidence_anchored,
    )

    if output_format is OutputFormat.JSON:
        typer.echo(json.dumps(view.detail(), indent=2, sort_keys=True))
    else:
        rows = [[row[column] for column in EVIDENCE_COLUMNS] for row in view.rows()]
        typer.echo(
            render_table(
                list(EVIDENCE_COLUMNS),
                rows,
                title=say("Evidence for %(finding_id)s", finding_id=finding_id),
            )
        )
    typer.echo(
        say(
            "vulcan: %(items)s evidence reference(s); custody signature: %(custody_signature)s",
            items=len(view.items),
            custody_signature=view.custody_signature(),
        ),
        err=True,
    )


@app.command()
def transition(
    finding_id: str = typer.Option(
        ..., "--finding-id", help="The finding to move, e.g. FND-2026-00001."
    ),
    to_status: FindingStatus = typer.Option(
        ..., "--to-status", help="Target lifecycle status (triaged, confirmed, closed, ...)."
    ),
    findings: list[Path] = typer.Option(
        ..., "--findings", help="core.Finding JSON bundle(s) that contain the finding (repeatable)."
    ),
    database: Path = typer.Option(
        ..., "--database", help="Append-only finding-lifecycle SQLite store to record into."
    ),
    reason: str = typer.Option(
        "",
        "--reason",
        help="Why the finding is moved; required for an accepted-risk or false-positive move.",
    ),
    retest_evidence: str = typer.Option(
        "",
        "--retest-evidence",
        help="Required to move a finding to 'closed': the retest evidence reference "
        "(an olympus.evidence custody id EVD-YYYY-NNNNN or a SHA-256 digest). A "
        "finding is never closed without proof a retest no longer reproduces it.",
    ),
    actor: str = typer.Option(
        "cli", "--actor", help="Who is recording the transition (captured in the audit record)."
    ),
    output_format: OutputFormat = typer.Option(
        OutputFormat.TABLE, "--format", help="Render as a table (human) or json (machine)."
    ),
    max_files: int = typer.Option(DEFAULT_MAX_FILES, "--max-files"),
    max_input_bytes: int = typer.Option(DEFAULT_MAX_INPUT_BYTES, "--max-input-bytes"),
    max_items_per_file: int = typer.Option(DEFAULT_MAX_ITEMS_PER_FILE, "--max-items-per-file"),
    max_total_items: int = typer.Option(DEFAULT_MAX_TOTAL_ITEMS, "--max-total-items"),
) -> None:
    """Record an audited finding lifecycle transition (CLI parity with the Web UI).

    The move is validated against the shared state machine
    (:mod:`olympus.core.finding_lifecycle`) over the finding's *effective* status
    — the latest recorded transition folded over the bundle's base status — and
    appended to the same append-only store the API and Web UI use, so a triage
    decision taken from the terminal is identical to one taken in the browser. An
    accepted-risk or false-positive move requires a non-empty ``--reason``.
    Moving a finding to ``closed`` requires ``--retest-evidence`` (a real
    ``olympus.evidence`` custody id or SHA-256 digest): a finding is never recorded
    as resolved without the proof of a retest (ROADMAP ``VAL-2``). History is never
    rewritten.
    """
    store: SqliteFindingTransitionStore | None = None
    try:
        loaded = load_findings(
            findings,
            max_files=max_files,
            max_bytes=max_input_bytes,
            max_items_per_file=max_items_per_file,
            max_total_items=max_total_items,
        )
        finding = next((item for item in loaded if item.finding_id == finding_id), None)
        if finding is None:
            typer.echo(
                safe_terminal_text(
                    say(
                        "vulcan: no finding %(finding_id)s in the given bundles",
                        finding_id=repr(finding_id),
                    )
                ),
                err=True,
            )
            raise typer.Exit(code=ExitCode.USAGE)
        if to_status in SUPPRESSED_STATUSES and not reason.strip():
            typer.echo(
                say("vulcan: an accepted-risk or false-positive move requires --reason"),
                err=True,
            )
            raise typer.Exit(code=ExitCode.USAGE)
        if to_status is FindingStatus.CLOSED and not retest_evidence.strip():
            typer.echo(
                say(
                    "vulcan: closing a finding requires --retest-evidence (an "
                    "olympus.evidence custody id EVD-YYYY-NNNNN or a SHA-256 digest)"
                ),
                err=True,
            )
            raise typer.Exit(code=ExitCode.USAGE)
        store = SqliteFindingTransitionStore(database)
        history = store.history(finding_id)
        effective = (
            finding.model_copy(update={"status": history[-1].to_status}) if history else finding
        )
        actor_name = actor.strip() or "cli"
        if to_status is FindingStatus.CLOSED:
            _, built = close_after_retest(
                effective,
                actor=actor_name,
                retest_evidence=retest_evidence.strip(),
                reason=reason.strip(),
            )
        else:
            _, built = record_transition(
                effective, to_status, actor=actor_name, reason=reason.strip()
            )
        # Allocate the id and append atomically: new_id restarts per process, and
        # append_next() keeps the id read and the insert in one transaction (with a
        # bounded retry on the primary key) so concurrent writers keep the
        # append-only ledger collision-free without a surfaced duplicate error.
        record = store.append_next(built)
    except _APPLICATION_ERRORS as exc:
        typer.echo(safe_terminal_text(say("vulcan: %(exc)s", exc=exc)), err=True)
        raise typer.Exit(code=ExitCode.USAGE) from exc
    finally:
        if store is not None:
            store.close()

    records: list[dict[str, object]] = [
        {
            "finding_id": record.finding_id,
            "from": record.from_status.value,
            "to": record.to_status.value,
            "actor": safe_terminal_text(record.actor),
            "retest_evidence": record.retest_evidence or "—",
            "transition_id": record.transition_id,
        }
    ]
    columns = ["finding_id", "from", "to", "actor", "retest_evidence", "transition_id"]
    typer.echo(render(records, columns, output_format, title=say("Finding transition recorded")))
