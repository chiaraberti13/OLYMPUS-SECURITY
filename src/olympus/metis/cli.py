"""Command-line surface for Metis capability routing and CTI cases."""

from __future__ import annotations

import json
import os
import sqlite3
import tempfile
from pathlib import Path

import typer
from pydantic import ValidationError

from olympus.core.crypto import (
    CryptoError,
    decrypt_to_bytes,
    decrypt_to_text,
    encrypt_bytes,
    encrypt_text,
)
from olympus.core.execution import safe_terminal_text
from olympus.core.exit_codes import ExitCode
from olympus.core.fileio import atomic_write_text, read_regular_text
from olympus.core.http import UrllibHttpClient
from olympus.core.i18n import msg, say
from olympus.metis.abusech import AbuseChError, parse_threatfox, parse_urlhaus
from olympus.metis.cases import (
    MAX_INGEST_BYTES,
    BackupError,
    CaseStore,
    _indicator,
    export_report,
    extract_indicators,
    restore_backup,
    verify_backup,
)
from olympus.metis.catalog import CAPABILITIES, recommend
from olympus.metis.extraction import ExtractionResult
from olympus.metis.labs import LABS
from olympus.metis.misp import MispError, event_to_indicators, indicators_to_event
from olympus.metis.misp_pull import (
    DEFAULT_PAGE_LIMIT as MISP_DEFAULT_PAGE_LIMIT,
)
from olympus.metis.misp_pull import (
    DEFAULT_TIMEOUT as MISP_DEFAULT_TIMEOUT,
)
from olympus.metis.misp_pull import (
    MAX_MISP_EVENTS,
    MAX_MISP_PAGES,
    MispConfigError,
    MispPullError,
    MispServer,
    PinnedMispTransport,
    pull_events,
)
from olympus.metis.models import load_case_document
from olympus.metis.opencti import (
    DEFAULT_PAGE_SIZE as OPENCTI_DEFAULT_PAGE_SIZE,
)
from olympus.metis.opencti import (
    DEFAULT_TIMEOUT as OPENCTI_DEFAULT_TIMEOUT,
)
from olympus.metis.opencti import (
    MAX_OPENCTI_INDICATORS,
    MAX_OPENCTI_PAGES,
    OpenCtiConfigError,
    OpenCtiError,
    OpenCtiServer,
    PinnedOpenCtiTransport,
    pull_indicators,
)
from olympus.metis.planner import build_plan
from olympus.metis.sanctions import (
    OpenSanctionsSearchSource,
    ScreeningError,
    export_screening_report,
    parse_opensanctions,
    screen_subject,
)
from olympus.metis.stix import StixError, bundle_to_indicators, indicators_to_bundle
from olympus.metis.taxii import (
    DEFAULT_PAGE_LIMIT,
    DEFAULT_TIMEOUT,
    MAX_TAXII_OBJECTS,
    MAX_TAXII_PAGES,
    PinnedTaxiiTransport,
    TaxiiCollection,
    TaxiiConfigError,
    TaxiiError,
    poll_collection,
)

DEFAULT_MAX_STIX_BYTES = 50_000_000
#: Cap on an OpenSanctions dataset read offline for screening.
DEFAULT_MAX_SANCTIONS_BYTES = 200_000_000
#: Cap on an encrypted backup envelope read back for restore (base64 of a DB).
DEFAULT_MAX_ENCRYPTED_BACKUP_BYTES = 500_000_000
#: Passphrase for encrypting/decrypting sensitive CTI at rest (never stored).
METIS_KEY_ENV = "OLYMPUS_METIS_KEY"


def _metis_passphrase() -> str:
    passphrase = os.environ.get(METIS_KEY_ENV, "").strip()
    if not passphrase:
        raise ValueError(
            msg("set %(metis_key_env)s to a strong passphrase", metis_key_env=METIS_KEY_ENV)
        )
    return passphrase


app = typer.Typer(
    help="Deterministic planning, capability routing and CTI casework.", no_args_is_help=True
)
case_app = typer.Typer(help="Local-first cyber threat-intelligence cases.", no_args_is_help=True)


def _fail(exc: Exception) -> None:
    typer.echo(safe_terminal_text(say("metis: %(exc)s", exc=exc)), err=True)
    raise typer.Exit(code=ExitCode.USAGE) from exc


def _import_into_case(
    database: Path, case_id: str, result: ExtractionResult, source: str, confidence: int
) -> int:
    """Import the normalized IOCs of a live pull directly into a Metis case.

    Reuses the same conversion as ``metis case stix-import``/``misp-import`` so a
    direct ``--into-case`` pull and the two-step (pull → file → import) yield the
    identical case content, carrying the pull's provenance (``source``). Returns
    the number of rows inserted (duplicates already present are ignored).
    """
    if not case_id:
        raise ValueError(msg("--into-case requires --case-id"))
    indicators = [
        _indicator(item.indicator_type, item.value, source, confidence)
        for item in result.indicators
    ]
    with CaseStore(database) as store:
        return store.add_indicators(case_id, indicators)


@app.command("capabilities")
def capabilities(
    as_json: bool = typer.Option(False, "--json", help="Emit the strict catalog as JSON."),
) -> None:
    """List the independently implemented Olympus capability catalog."""
    if as_json:
        typer.echo(json.dumps([item.model_dump(mode="json") for item in CAPABILITIES], indent=2))
        return
    for item in CAPABILITIES:
        gate = "authorization" if item.requires_authorization else "ready"
        typer.echo(f"{item.capability_id:32} {item.mode.value:8} {gate:13} {item.title}")


@app.command("recommend")
def recommend_command(
    task: str = typer.Argument(..., help="Free-form security objective."),
    limit: int = typer.Option(5, min=1, max=20),
    advisory_only: bool = typer.Option(
        False, "--advisory-only", help="Exclude active-execution capabilities."
    ),
) -> None:
    """Route an objective to the best matching local capabilities."""
    try:
        results = recommend(task, limit=limit, include_active=not advisory_only)
    except ValueError as exc:
        _fail(exc)
    typer.echo(
        json.dumps(
            [
                {
                    "capability_id": item.capability.capability_id,
                    "title": item.capability.title,
                    "score": item.score,
                    "matched_terms": item.matched_terms,
                    "mode": item.capability.mode.value,
                    "noise": item.capability.noise.value,
                    "requires_authorization": item.capability.requires_authorization,
                    "commands": item.capability.commands,
                }
                for item in results
            ],
            indent=2,
        )
    )


@app.command("plan")
def plan_command(
    objective: str = typer.Argument(..., help="Security objective to plan."),
    scope: list[str] | None = typer.Option(
        None, "--scope", help="Authorized scope entry; repeatable."
    ),
    include_active: bool = typer.Option(False, help="Include active capabilities in the plan."),
    authorized: bool = typer.Option(
        False,
        "--i-am-authorized",
        help="Confirm documented authorization for the supplied scope.",
    ),
    output: Path | None = typer.Option(None, help="Owner-only JSON output path."),
) -> None:
    """Build a safe, non-executing engagement plan."""
    try:
        plan = build_plan(
            objective,
            scope=tuple(scope or ()),
            authorization_confirmed=authorized,
            include_active=include_active,
        )
    except (ValueError, AssertionError) as exc:
        _fail(exc)
    payload = plan.model_dump_json(indent=2) + "\n"
    if output is None:
        typer.echo(payload, nl=False)
    else:
        atomic_write_text(output, payload, mode=0o600)
        typer.echo(str(output))


@app.command("labs")
def labs_command(
    level: str | None = typer.Option(None, help="foundation, beginner, intermediate or advanced."),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """List safe guided labs built from native Olympus capabilities."""
    if level is not None and level not in {"foundation", "beginner", "intermediate", "advanced"}:
        _fail(ValueError(msg("level must be foundation, beginner, intermediate, or advanced")))
    selected = [item for item in LABS if level is None or item.level == level]
    if as_json:
        typer.echo(json.dumps([item.__dict__ for item in selected], indent=2))
        return
    for item in selected:
        typer.echo(f"{item.lab_id:34} {item.level:12} {item.title}")


@app.command("screen")
def screen_command(
    subject: str = typer.Argument(..., help="Organization name or domain to screen."),
    input_file: Path | None = typer.Option(
        None,
        "--input",
        help="Screen against a saved OpenSanctions dataset (JSON/NDJSON) offline (no network).",
    ),
    fetch: bool = typer.Option(
        False, "--fetch", help="Query the OpenSanctions search API live (network, key-gated)."
    ),
    output: Path | None = typer.Option(
        None, "--output", help="If set, write the owner-only screening report JSON here."
    ),
    max_bytes: int = typer.Option(DEFAULT_MAX_SANCTIONS_BYTES, "--max-bytes"),
) -> None:
    """Screen a subject against an open sanctions dataset for engagement due-diligence.

    Matching is exact on a normalized name/alias, so a hit is a potential namesake
    to verify manually, never a determination that the subject is sanctioned. Exits
    1 when the subject matches a listed entry, 0 when it is clear.
    """
    if fetch == (input_file is not None):
        typer.echo(
            say("metis: choose exactly one of --input (offline) or --fetch (live)"), err=True
        )
        raise typer.Exit(code=ExitCode.USAGE)
    try:
        if input_file is not None:
            entries = parse_opensanctions(
                read_regular_text(input_file, max_bytes=max_bytes, label="sanctions dataset")
            )
        else:
            entries = OpenSanctionsSearchSource(UrllibHttpClient.from_config()).fetch(subject)
        report = screen_subject(subject, entries)
    except (ScreeningError, OSError) as exc:
        _fail(exc)
    typer.echo(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    if output is not None:
        export_screening_report(report, output)
        typer.echo(say("metis: wrote screening report to %(output)s", output=output), err=True)
    raise typer.Exit(code=ExitCode.FINDINGS if report.matches else ExitCode.OK)


@case_app.command("init")
def case_init(database: Path = typer.Argument(..., help="SQLite case database.")) -> None:
    """Initialize or verify an owner-only case database."""
    try:
        with CaseStore(database):
            pass
    except (OSError, sqlite3.Error) as exc:
        _fail(exc)
    typer.echo(str(database))


@case_app.command("create")
def case_create(
    database: Path = typer.Argument(...),
    title: str = typer.Argument(...),
) -> None:
    """Create a new CTI case and print its stable identifier."""
    try:
        with CaseStore(database) as store:
            case_id = store.create_case(title)
    except (ValueError, OSError, sqlite3.Error) as exc:
        _fail(exc)
    typer.echo(case_id)


@case_app.command("ingest")
def case_ingest(
    database: Path = typer.Argument(...),
    case_id: str = typer.Argument(...),
    evidence: Path = typer.Argument(...),
    source: str = typer.Option(..., help="Analyst-visible evidence provenance."),
    confidence: int = typer.Option(50, min=0, max=100),
) -> None:
    """Extract normalized indicators from one bounded local evidence file."""
    try:
        with CaseStore(database) as store:
            count = store.ingest_file(case_id, evidence, source=source, confidence=confidence)
    except (ValueError, LookupError, OSError, sqlite3.Error) as exc:
        _fail(exc)
    typer.echo(json.dumps({"case_id": case_id, "inserted": count}))


@case_app.command("sweep")
def case_sweep(
    database: Path = typer.Argument(...),
    case_id: str = typer.Argument(...),
    observations: Path = typer.Argument(
        ..., help="Local artifact/log to sweep for the case's known IOCs."
    ),
    source: str = typer.Option("sweep", help="Provenance label for the swept observables."),
) -> None:
    """Sweep a local artifact for a case's known IOCs (offline threat-intel match).

    Observables are extracted from the artifact with the same normalization used
    to ingest indicators, so a hit is a true type+value match against the case's
    stored intelligence — not a substring coincidence. Exits 1 when any IOC is
    found (something to act on), 0 when the artifact is clean.
    """
    try:
        text = read_regular_text(observations, max_bytes=MAX_INGEST_BYTES, label="observations")
        observed = extract_indicators(text, source=source)
        with CaseStore(database) as store:
            document = store.load_case(case_id)
    except (ValueError, LookupError, OSError, sqlite3.Error) as exc:
        _fail(exc)
        return  # unreachable: _fail raises, but keeps type-checkers happy
    known = {(ioc.indicator_type, ioc.value): ioc for ioc in document.indicators}
    observed_keys = {(ioc.indicator_type, ioc.value) for ioc in observed}
    matched = sorted(observed_keys & known.keys(), key=lambda key: (key[0].value, key[1]))
    hits = [
        {
            "indicator_type": known[key].indicator_type.value,
            "value": known[key].value,
            "source": known[key].source,
            "confidence": known[key].confidence,
            "first_seen": known[key].first_seen.isoformat(),
        }
        for key in matched
    ]
    typer.echo(
        json.dumps(
            {
                "case_id": case_id,
                "scanned": len(observed_keys),
                "matched": len(hits),
                "hits": hits,
            },
            indent=2,
            sort_keys=True,
        )
    )
    if hits:
        raise typer.Exit(code=ExitCode.FINDINGS)


@case_app.command("finding")
def case_finding(
    database: Path = typer.Argument(...),
    case_id: str = typer.Argument(...),
    title: str = typer.Option(...),
    assessment: str = typer.Option(...),
    source: str = typer.Option(...),
    confidence: int = typer.Option(..., min=0, max=100),
    indicator: list[str] | None = typer.Option(
        None, "--indicator", help="Linked IOC ID; repeatable."
    ),
) -> None:
    """Record a sourced analytic finding and optional IOC links."""
    try:
        with CaseStore(database) as store:
            finding_id = store.add_finding(
                case_id,
                title=title,
                assessment=assessment,
                source=source,
                confidence=confidence,
                indicator_ids=tuple(indicator or ()),
            )
    except (ValueError, LookupError, OSError, sqlite3.Error) as exc:
        _fail(exc)
    typer.echo(finding_id)


@case_app.command("show")
def case_show(database: Path = typer.Argument(...), case_id: str = typer.Argument(...)) -> None:
    """Print one strict, portable CTI case document."""
    try:
        with CaseStore(database) as store:
            document = store.load_case(case_id)
    except (LookupError, OSError, sqlite3.Error) as exc:
        _fail(exc)
    typer.echo(document.model_dump_json(indent=2))


@case_app.command("report")
def case_report(
    database: Path = typer.Argument(...),
    case_id: str = typer.Argument(...),
    output: Path = typer.Argument(...),
    format: str = typer.Option("markdown", help="markdown or json."),
) -> None:
    """Export an owner-only CTI case report."""
    try:
        with CaseStore(database) as store:
            document = store.load_case(case_id)
        export_report(document, output, format=format)
    except (ValueError, LookupError, OSError, sqlite3.Error) as exc:
        _fail(exc)
    typer.echo(str(output))


@case_app.command("stix-export")
def case_stix_export(
    database: Path = typer.Argument(...),
    case_id: str = typer.Argument(...),
    output: Path = typer.Argument(..., help="STIX 2.1 bundle output path (owner-only)."),
) -> None:
    """Export a case's indicators as a deterministic STIX 2.1 bundle."""
    try:
        with CaseStore(database) as store:
            document = store.load_case(case_id)
        bundle = indicators_to_bundle(document.indicators)
        atomic_write_text(output, json.dumps(bundle, indent=2, sort_keys=True) + "\n", mode=0o600)
    except (ValueError, LookupError, OSError, sqlite3.Error) as exc:
        _fail(exc)
    typer.echo(
        json.dumps({"case_id": case_id, "objects": len(bundle["objects"]), "output": str(output)})
    )


@case_app.command("stix-import")
def case_stix_import(
    database: Path = typer.Argument(...),
    case_id: str = typer.Argument(...),
    bundle: Path = typer.Argument(..., help="STIX 2.1 bundle JSON to import."),
    source: str = typer.Option(..., help="Analyst-visible provenance for imported IOCs."),
    confidence: int = typer.Option(50, min=0, max=100),
    max_bytes: int = typer.Option(DEFAULT_MAX_STIX_BYTES, "--max-bytes"),
) -> None:
    """Import the faithful (simple-equality) IOCs from a STIX 2.1 bundle into a case.

    Compound or non-equality patterns cannot be represented as exact IOCs and are
    reported as skipped, never silently mangled.
    """
    try:
        parsed = bundle_to_indicators(
            read_regular_text(bundle, max_bytes=max_bytes, label="STIX bundle")
        )
        indicators = [
            _indicator(item.indicator_type, item.value, source, confidence)
            for item in parsed.indicators
        ]
        with CaseStore(database) as store:
            inserted = store.add_indicators(case_id, indicators)
    except (StixError, ValueError, LookupError, OSError, sqlite3.Error) as exc:
        _fail(exc)
    typer.echo(
        json.dumps(
            {
                "case_id": case_id,
                "imported": len(parsed.indicators),
                "inserted": inserted,
                "skipped": len(parsed.skipped),
            }
        )
    )
    for item in parsed.skipped:
        typer.echo(
            safe_terminal_text(
                say(
                    "metis: skipped %(reason)s: %(pattern)s",
                    reason=item.reason,
                    pattern=item.pattern,
                )
            ),
            err=True,
        )


@case_app.command("threatfox-import")
def case_threatfox_import(
    database: Path = typer.Argument(...),
    case_id: str = typer.Argument(...),
    export: Path = typer.Argument(..., help="ThreatFox get_iocs JSON export to import."),
    source: str = typer.Option("abuse.ch ThreatFox", help="Analyst-visible provenance."),
    confidence: int = typer.Option(50, min=0, max=100),
    max_bytes: int = typer.Option(DEFAULT_MAX_STIX_BYTES, "--max-bytes"),
) -> None:
    """Import the faithful IOCs from an abuse.ch ThreatFox export into a case.

    ThreatFox ioc_types Olympus does not represent are reported as skipped, never guessed.
    """
    try:
        parsed = parse_threatfox(
            read_regular_text(export, max_bytes=max_bytes, label="ThreatFox export")
        )
        indicators = [
            _indicator(item.indicator_type, item.value, source, confidence)
            for item in parsed.indicators
        ]
        with CaseStore(database) as store:
            inserted = store.add_indicators(case_id, indicators)
    except (AbuseChError, ValueError, LookupError, OSError, sqlite3.Error) as exc:
        _fail(exc)
    typer.echo(
        json.dumps(
            {
                "case_id": case_id,
                "imported": len(parsed.indicators),
                "inserted": inserted,
                "skipped": len(parsed.skipped),
            }
        )
    )
    for item in parsed.skipped:
        typer.echo(
            safe_terminal_text(
                say(
                    "metis: skipped %(ioc_type)s (%(reason)s): %(item)s",
                    ioc_type=item.ioc_type,
                    reason=item.reason,
                    item=item.value,
                )
            ),
            err=True,
        )


@case_app.command("urlhaus-import")
def case_urlhaus_import(
    database: Path = typer.Argument(...),
    case_id: str = typer.Argument(...),
    export: Path = typer.Argument(..., help="URLhaus JSON export (malicious URLs) to import."),
    source: str = typer.Option("abuse.ch URLhaus", help="Analyst-visible provenance."),
    confidence: int = typer.Option(50, min=0, max=100),
    max_bytes: int = typer.Option(DEFAULT_MAX_STIX_BYTES, "--max-bytes"),
) -> None:
    """Import the malicious URLs from an abuse.ch URLhaus export into a case.

    Entries without an http(s) URL are reported as skipped, never guessed.
    """
    try:
        parsed = parse_urlhaus(
            read_regular_text(export, max_bytes=max_bytes, label="URLhaus export")
        )
        indicators = [
            _indicator(item.indicator_type, item.value, source, confidence)
            for item in parsed.indicators
        ]
        with CaseStore(database) as store:
            inserted = store.add_indicators(case_id, indicators)
    except (AbuseChError, ValueError, LookupError, OSError, sqlite3.Error) as exc:
        _fail(exc)
    typer.echo(
        json.dumps(
            {
                "case_id": case_id,
                "imported": len(parsed.indicators),
                "inserted": inserted,
                "skipped": len(parsed.skipped),
            }
        )
    )
    for item in parsed.skipped:
        typer.echo(
            safe_terminal_text(
                say(
                    "metis: skipped %(ioc_type)s (%(reason)s): %(item)s",
                    ioc_type=item.ioc_type,
                    reason=item.reason,
                    item=item.value,
                )
            ),
            err=True,
        )


@case_app.command("misp-export")
def case_misp_export(
    database: Path = typer.Argument(...),
    case_id: str = typer.Argument(...),
    output: Path = typer.Argument(..., help="MISP event JSON output path (owner-only)."),
) -> None:
    """Export a case's indicators as a conservative (org-only) MISP event."""
    try:
        with CaseStore(database) as store:
            document = store.load_case(case_id)
        event = indicators_to_event(document.indicators, info=document.title)
        atomic_write_text(output, json.dumps(event, indent=2, sort_keys=True) + "\n", mode=0o600)
    except (ValueError, LookupError, OSError, sqlite3.Error) as exc:
        _fail(exc)
    typer.echo(
        json.dumps(
            {
                "case_id": case_id,
                "attributes": len(event["Event"]["Attribute"]),
                "output": str(output),
            }
        )
    )


@case_app.command("misp-import")
def case_misp_import(
    database: Path = typer.Argument(...),
    case_id: str = typer.Argument(...),
    event: Path = typer.Argument(..., help="MISP event JSON to import."),
    source: str = typer.Option(..., help="Analyst-visible provenance for imported IOCs."),
    confidence: int = typer.Option(50, min=0, max=100),
    max_bytes: int = typer.Option(DEFAULT_MAX_STIX_BYTES, "--max-bytes"),
) -> None:
    """Import the mappable IOCs from a MISP event into a case.

    MISP attribute types Olympus does not represent are reported as skipped,
    never guessed.
    """
    try:
        parsed = event_to_indicators(
            read_regular_text(event, max_bytes=max_bytes, label="MISP event")
        )
        indicators = [
            _indicator(item.indicator_type, item.value, source, confidence)
            for item in parsed.indicators
        ]
        with CaseStore(database) as store:
            inserted = store.add_indicators(case_id, indicators)
    except (MispError, ValueError, LookupError, OSError, sqlite3.Error) as exc:
        _fail(exc)
    typer.echo(
        json.dumps(
            {
                "case_id": case_id,
                "imported": len(parsed.indicators),
                "inserted": inserted,
                "skipped": len(parsed.skipped),
            }
        )
    )
    for item in parsed.skipped:
        typer.echo(
            safe_terminal_text(
                say(
                    "metis: skipped %(misp_type)s (%(reason)s): %(item)s",
                    misp_type=item.misp_type,
                    reason=item.reason,
                    item=item.value,
                )
            ),
            err=True,
        )


@case_app.command("export-encrypted")
def case_export_encrypted(
    database: Path = typer.Argument(...),
    case_id: str = typer.Argument(...),
    output: Path = typer.Argument(..., help="Encrypted case document output (owner-only)."),
) -> None:
    """Export a case as an authenticated-encrypted document (sensitive CTI at rest).

    The whole case (indicators, findings, assessments) is encrypted under the
    ``OLYMPUS_METIS_KEY`` passphrase with Fernet + scrypt; decrypt it later with
    ``metis case decrypt``.
    """
    try:
        passphrase = _metis_passphrase()
        with CaseStore(database) as store:
            document = store.load_case(case_id)
        envelope = encrypt_text(document.model_dump_json(indent=2), passphrase)
        atomic_write_text(output, envelope, mode=0o600)
    except (CryptoError, ValueError, LookupError, OSError, sqlite3.Error) as exc:
        _fail(exc)
    typer.echo(json.dumps({"case_id": case_id, "encrypted": str(output)}))


@case_app.command("decrypt")
def case_decrypt(
    encrypted: Path = typer.Argument(..., help="Encrypted case document to decrypt."),
    output: Path = typer.Argument(..., help="Decrypted JSON output (owner-only)."),
    max_bytes: int = typer.Option(DEFAULT_MAX_STIX_BYTES, "--max-bytes"),
) -> None:
    """Decrypt a case document produced by ``export-encrypted`` back to JSON.

    Verifies the case document parses; a wrong ``OLYMPUS_METIS_KEY`` or any
    tampering fails loudly (the ciphertext is authenticated).
    """
    try:
        passphrase = _metis_passphrase()
        plaintext = decrypt_to_text(
            read_regular_text(encrypted, max_bytes=max_bytes, label="encrypted case"), passphrase
        )
        document = load_case_document(json.loads(plaintext))
        atomic_write_text(output, document.model_dump_json(indent=2) + "\n", mode=0o600)
    except (CryptoError, ValidationError, ValueError, OSError) as exc:
        _fail(exc)
    typer.echo(json.dumps({"case_id": document.case_id, "decrypted": str(output)}))


@case_app.command("backup")
def case_backup(
    database: Path = typer.Argument(..., help="Live SQLite case database."),
    output: Path = typer.Argument(..., help="Owner-only snapshot destination."),
    encrypt: bool = typer.Option(
        False, "--encrypt", help="Encrypt the snapshot under OLYMPUS_METIS_KEY (authenticated)."
    ),
) -> None:
    """Write a verified, atomically published owner-only snapshot of the case store.

    With ``--encrypt`` the consistent snapshot is taken to a private temp file and
    then written out encrypted (Fernet + scrypt) under ``OLYMPUS_METIS_KEY`` — a
    safe offsite backup. ``restore`` auto-detects and decrypts it.
    """
    try:
        if encrypt:
            passphrase = _metis_passphrase()
            with tempfile.TemporaryDirectory() as scratch:
                snapshot = Path(scratch) / "snapshot.db"
                with CaseStore(database) as store:
                    store.backup(snapshot)
                envelope = encrypt_bytes(snapshot.read_bytes(), passphrase)
            atomic_write_text(output, envelope, mode=0o600)
            written = output.resolve()
        else:
            with CaseStore(database) as store:
                written = store.backup(output)
    except (CryptoError, ValueError, OSError, sqlite3.Error) as exc:
        _fail(exc)
    typer.echo(str(written))


@case_app.command("verify-backup")
def case_verify_backup(
    backup: Path = typer.Argument(..., help="Snapshot file to validate."),
) -> None:
    """Confirm a snapshot is a real Metis store and print its row counts."""
    try:
        counts = verify_backup(backup)
    except (BackupError, OSError, sqlite3.Error) as exc:
        _fail(exc)
    typer.echo(json.dumps(counts, sort_keys=True))


@case_app.command("restore")
def case_restore(
    backup: Path = typer.Argument(..., help="Snapshot file to restore from (plain or encrypted)."),
    database: Path = typer.Argument(..., help="Destination database (contents replaced)."),
    max_bytes: int = typer.Option(DEFAULT_MAX_ENCRYPTED_BACKUP_BYTES, "--max-bytes"),
) -> None:
    """Restore a verified snapshot into an offline destination database.

    An encrypted backup (an ``export``/``backup --encrypt`` envelope) is detected
    automatically and decrypted with ``OLYMPUS_METIS_KEY`` before verification; a
    wrong key or any tampering fails loudly. The verified snapshot is written and
    checked in the destination directory before atomic replacement.
    """
    try:
        if _is_encryption_envelope(backup):
            passphrase = _metis_passphrase()
            envelope = read_regular_text(backup, max_bytes=max_bytes, label="encrypted backup")
            data = decrypt_to_bytes(envelope, passphrase)
            with tempfile.TemporaryDirectory() as scratch:
                snapshot = Path(scratch) / "snapshot.db"
                snapshot.write_bytes(data)
                counts = restore_backup(snapshot, database)
        else:
            counts = restore_backup(backup, database)
    except (CryptoError, BackupError, ValueError, OSError, sqlite3.Error) as exc:
        _fail(exc)
    typer.echo(json.dumps({"database": str(database), **counts}, sort_keys=True))


def _is_encryption_envelope(path: Path) -> bool:
    """True if the file looks like a JSON encryption envelope, not a SQLite DB.

    SQLite databases begin with the bytes ``SQLite format 3\\x00``; the envelope
    is JSON starting with ``{``. Only a small prefix is read.
    """
    try:
        if path.is_symlink() or not path.is_file():
            return False
        with path.open("rb") as handle:
            prefix = handle.read(16).lstrip()
    except OSError:
        return False
    return prefix.startswith(b"{")


taxii_app = typer.Typer(help="Live TAXII 2.1 threat-intelligence polling.", no_args_is_help=True)


@taxii_app.command("poll")
def taxii_poll(
    api_root: str = typer.Argument(..., help="TAXII 2.1 API Root URL (https:// only)."),
    collection_id: str = typer.Argument(..., help="Collection id under the API Root."),
    output: Path | None = typer.Option(
        None, help="Write the collected STIX 2.1 bundle here (owner-only)."
    ),
    added_after: str | None = typer.Option(
        None, "--added-after", help="Only fetch objects added after this cursor (incremental)."
    ),
    token_env: str | None = typer.Option(
        None,
        "--token-env",
        help="Name of the environment variable holding the bearer token (never the token).",
    ),
    page_limit: int = typer.Option(
        DEFAULT_PAGE_LIMIT, "--page-limit", min=1, max=MAX_TAXII_OBJECTS
    ),
    max_objects: int = typer.Option(
        MAX_TAXII_OBJECTS, "--max-objects", min=1, max=MAX_TAXII_OBJECTS
    ),
    max_pages: int = typer.Option(MAX_TAXII_PAGES, "--max-pages", min=1, max=MAX_TAXII_PAGES),
    timeout: float = typer.Option(DEFAULT_TIMEOUT, "--timeout", min=0.1, max=600.0),
    ca_file: Path | None = typer.Option(None, "--ca-file", help="Custom CA bundle for TLS."),
    into_case: Path | None = typer.Option(
        None, "--into-case", help="Import the pulled IOCs directly into this Metis case database."
    ),
    case_id: str | None = typer.Option(
        None, "--case-id", help="Case id to import into (required with --into-case)."
    ),
    confidence: int = typer.Option(
        50, "--confidence", min=0, max=100, help="Confidence for IOCs imported with --into-case."
    ),
) -> None:
    """Poll a TAXII 2.1 collection over pinned HTTPS and normalize STIX to IOCs.

    Egress is pinned and public-only (a private lab server is reachable only when
    the active lab policy declares its range); every read is bounded; the bearer
    token, if any, comes from the named environment variable, never the repo. The
    collected bundle can be written out and fed to ``metis case stix-import`` with
    its own provenance, or imported straight into a case with ``--into-case``;
    ``--added-after`` with the printed ``next_added_after`` makes the next poll
    incremental.
    """
    imported: int | None = None
    try:
        collection = TaxiiCollection(
            api_root_url=api_root, collection_id=collection_id, token_env=token_env
        )
        transport = PinnedTaxiiTransport(ca_file=str(ca_file) if ca_file else None)
        poll = poll_collection(
            transport,
            collection,
            added_after=added_after,
            page_limit=page_limit,
            max_objects=max_objects,
            max_pages=max_pages,
            timeout=timeout,
        )
        if output is not None:
            atomic_write_text(
                output, json.dumps(poll.bundle, indent=2, sort_keys=True) + "\n", mode=0o600
            )
        if into_case is not None:
            imported = _import_into_case(
                into_case, case_id or "", poll.result, poll.source, confidence
            )
    except (TaxiiError, TaxiiConfigError, ValueError, LookupError, OSError, sqlite3.Error) as exc:
        _fail(exc)
    typer.echo(
        json.dumps(
            {
                "source": poll.source,
                "objects_fetched": poll.objects_fetched,
                "pages_fetched": poll.pages_fetched,
                "indicators": poll.indicator_count,
                "skipped": len(poll.result.skipped),
                "next_added_after": poll.next_added_after,
                "more_available": poll.more_available,
                "output": str(output) if output is not None else None,
                "imported": imported,
            }
        )
    )
    for item in poll.result.skipped:
        typer.echo(
            safe_terminal_text(
                say("metis: skipped %(reason)s: %(item)s", reason=item.reason, item=item.value)
            ),
            err=True,
        )


misp_app = typer.Typer(help="Live MISP threat-intelligence pulling.", no_args_is_help=True)


@misp_app.command("pull")
def misp_pull(
    base_url: str = typer.Argument(..., help="MISP instance base URL (https:// only)."),
    token_env: str = typer.Option(
        ...,
        "--token-env",
        help="Name of the environment variable holding the MISP API key (never the key).",
    ),
    output: Path | None = typer.Option(
        None, help="Write the pulled MISP event (merged attributes) here (owner-only)."
    ),
    since: str | None = typer.Option(
        None, "--since", help="Only events with timestamp >= this (unix seconds or e.g. '1d')."
    ),
    tag: list[str] | None = typer.Option(None, "--tag", help="Restrict to events with this tag."),
    include_unpublished: bool = typer.Option(
        False,
        "--include-unpublished",
        help="Also pull unpublished events (default: published only).",
    ),
    page_limit: int = typer.Option(
        MISP_DEFAULT_PAGE_LIMIT, "--page-limit", min=1, max=MAX_MISP_EVENTS
    ),
    max_events: int = typer.Option(MAX_MISP_EVENTS, "--max-events", min=1, max=MAX_MISP_EVENTS),
    max_pages: int = typer.Option(MAX_MISP_PAGES, "--max-pages", min=1, max=MAX_MISP_PAGES),
    timeout: float = typer.Option(MISP_DEFAULT_TIMEOUT, "--timeout", min=0.1, max=600.0),
    ca_file: Path | None = typer.Option(None, "--ca-file", help="Custom CA bundle for TLS."),
    into_case: Path | None = typer.Option(
        None, "--into-case", help="Import the pulled IOCs directly into this Metis case database."
    ),
    case_id: str | None = typer.Option(
        None, "--case-id", help="Case id to import into (required with --into-case)."
    ),
    confidence: int = typer.Option(
        50, "--confidence", min=0, max=100, help="Confidence for IOCs imported with --into-case."
    ),
) -> None:
    """Pull MISP events over pinned HTTPS and normalize their attributes to IOCs.

    Egress is pinned and public-only (a private lab instance is reachable only
    when the active lab policy declares its range); every read is bounded; the
    API key comes from the named environment variable, never the repo. The pulled
    event can be written out and fed to ``metis case misp-import`` with its own
    provenance, or imported straight into a case with ``--into-case``; ``--since``
    with the printed ``next_since`` makes the next pull incremental.
    """
    imported: int | None = None
    try:
        server = MispServer(base_url=base_url, token_env=token_env)
        transport = PinnedMispTransport(ca_file=str(ca_file) if ca_file else None)
        pull = pull_events(
            transport,
            server,
            since=since,
            tags=tag,
            published_only=not include_unpublished,
            page_limit=page_limit,
            max_events=max_events,
            max_pages=max_pages,
            timeout=timeout,
        )
        if output is not None:
            atomic_write_text(
                output, json.dumps(pull.event, indent=2, sort_keys=True) + "\n", mode=0o600
            )
        if into_case is not None:
            imported = _import_into_case(
                into_case, case_id or "", pull.result, pull.source, confidence
            )
    except (MispPullError, MispConfigError, ValueError, LookupError, OSError, sqlite3.Error) as exc:
        _fail(exc)
    typer.echo(
        json.dumps(
            {
                "source": pull.source,
                "events_fetched": pull.events_fetched,
                "pages_fetched": pull.pages_fetched,
                "indicators": pull.indicator_count,
                "skipped": len(pull.result.skipped),
                "next_since": pull.next_since,
                "more_available": pull.more_available,
                "output": str(output) if output is not None else None,
                "imported": imported,
            }
        )
    )
    for item in pull.result.skipped:
        typer.echo(
            safe_terminal_text(
                say("metis: skipped %(reason)s: %(item)s", reason=item.reason, item=item.value)
            ),
            err=True,
        )


opencti_app = typer.Typer(help="Live OpenCTI threat-intelligence pulling.", no_args_is_help=True)


@opencti_app.command("pull")
def opencti_pull(
    base_url: str = typer.Argument(..., help="OpenCTI instance base URL (https:// only)."),
    token_env: str = typer.Option(
        ...,
        "--token-env",
        help="Name of the environment variable holding the OpenCTI API token (never the token).",
    ),
    output: Path | None = typer.Option(
        None, help="Write the collected STIX 2.1 bundle here (owner-only)."
    ),
    since: str | None = typer.Option(
        None, "--since", help="Only indicators updated at/after this ISO timestamp (incremental)."
    ),
    page_size: int = typer.Option(
        OPENCTI_DEFAULT_PAGE_SIZE, "--page-size", min=1, max=MAX_OPENCTI_INDICATORS
    ),
    max_indicators: int = typer.Option(
        MAX_OPENCTI_INDICATORS, "--max-indicators", min=1, max=MAX_OPENCTI_INDICATORS
    ),
    max_pages: int = typer.Option(MAX_OPENCTI_PAGES, "--max-pages", min=1, max=MAX_OPENCTI_PAGES),
    timeout: float = typer.Option(OPENCTI_DEFAULT_TIMEOUT, "--timeout", min=0.1, max=600.0),
    ca_file: Path | None = typer.Option(None, "--ca-file", help="Custom CA bundle for TLS."),
    into_case: Path | None = typer.Option(
        None, "--into-case", help="Import the pulled IOCs directly into this Metis case database."
    ),
    case_id: str | None = typer.Option(
        None, "--case-id", help="Case id to import into (required with --into-case)."
    ),
    confidence: int = typer.Option(
        50, "--confidence", min=0, max=100, help="Confidence for IOCs imported with --into-case."
    ),
) -> None:
    """Pull OpenCTI indicators over pinned HTTPS (GraphQL) and normalize to IOCs.

    Egress is pinned and public-only (a private lab instance is reachable only
    when the active lab policy declares its range); every read is bounded; the
    API token comes from the named environment variable, never the repo. Revoked
    indicators are excluded. The collected bundle can be written out and fed to
    ``metis case stix-import``, or imported straight into a case with
    ``--into-case``; ``--since`` with the printed ``next_since`` makes the next
    pull incremental.
    """
    imported: int | None = None
    try:
        server = OpenCtiServer(base_url=base_url, token_env=token_env)
        transport = PinnedOpenCtiTransport(ca_file=str(ca_file) if ca_file else None)
        pull = pull_indicators(
            transport,
            server,
            since=since,
            page_size=page_size,
            max_indicators=max_indicators,
            max_pages=max_pages,
            timeout=timeout,
        )
        if output is not None:
            atomic_write_text(
                output, json.dumps(pull.bundle, indent=2, sort_keys=True) + "\n", mode=0o600
            )
        if into_case is not None:
            imported = _import_into_case(
                into_case, case_id or "", pull.result, pull.source, confidence
            )
    except (
        OpenCtiError,
        OpenCtiConfigError,
        ValueError,
        LookupError,
        OSError,
        sqlite3.Error,
    ) as exc:
        _fail(exc)
    typer.echo(
        json.dumps(
            {
                "source": pull.source,
                "indicators_fetched": pull.indicators_fetched,
                "pages_fetched": pull.pages_fetched,
                "indicators": pull.indicator_count,
                "skipped": len(pull.result.skipped),
                "next_since": pull.next_since,
                "more_available": pull.more_available,
                "output": str(output) if output is not None else None,
                "imported": imported,
            }
        )
    )
    for item in pull.result.skipped:
        typer.echo(
            safe_terminal_text(
                say("metis: skipped %(reason)s: %(item)s", reason=item.reason, item=item.value)
            ),
            err=True,
        )


app.add_typer(case_app, name="case")
app.add_typer(taxii_app, name="taxii")
app.add_typer(misp_app, name="misp")
app.add_typer(opencti_app, name="opencti")
