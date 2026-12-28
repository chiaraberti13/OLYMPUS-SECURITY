"""Offline analysis pages: Apollo detections, Minerva custody and Metis extraction."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import ValidationError
from starlette.responses import Response

from olympus.apollo.application import ApolloApplicationService
from olympus.apollo.engine import evaluate_stream
from olympus.apollo.ingest import SkippedLine, parse_access_log, parse_windows_json, parse_zeek_json
from olympus.apollo.rules import DetectionRule
from olympus.apollo.sigma import SigmaImportError, sigma_to_rule
from olympus.core.i18n import msg
from olympus.core.models import Alert, Event
from olympus.metis.extraction import EXTRACTION_FORMATS, extract_from_source
from olympus.metis.sanctions import ScreeningError, parse_opensanctions, screen_subject
from olympus.minerva.custody import (
    CUSTODY_ED25519_PUBLIC_KEY_ENV,
    DEFAULT_MAX_ENTRIES,
    CustodyIntegrityError,
    LedgerInspection,
    inspect_ledger_text,
    load_custody_ed25519_public_key,
)
from olympus.themis.web_context import WebContext, WebSession

_METIS_FORMAT_LABELS = (
    ("text", msg("Free text / report")),
    ("stix", msg("STIX 2.1 bundle (JSON)")),
    ("misp", msg("MISP event (JSON)")),
)
#: Cap on a sanctions dataset pasted into the web screening form.
_METIS_SCREEN_MAX_BYTES = 5_000_000


def register(router: APIRouter, web: WebContext) -> None:
    """Add the routes of this area over the shared web context."""
    reads_apollo = web.requires("apollo:read")
    runs_apollo = web.requires("apollo:run")
    reads_metis = web.requires("metis:read")
    reads_minerva = web.requires("minerva:read")
    apollo_rules_directory = web.settings.apollo_rules_directory
    minerva_public_key = (
        load_custody_ed25519_public_key(
            env={CUSTODY_ED25519_PUBLIC_KEY_ENV: web.settings.minerva_custody_public_key_hex}
        )
        if web.settings.minerva_custody_public_key_hex is not None
        else None
    )

    def _apollo_rules() -> tuple[DetectionRule, ...] | None:
        if apollo_rules_directory is None:
            return None
        try:
            return ApolloApplicationService().list_rules(apollo_rules_directory)
        except (OSError, TimeoutError, ValueError):
            return ()

    def _apollo_context(
        session: WebSession,
        *,
        events_text: str = "",
        telemetry_format: str = "normalized",
        skipped: tuple[SkippedLine, ...] = (),
        alerts: list[Alert] | None = None,
        event_count: int = 0,
        error: str | None = None,
        sigma_text: str = "",
        sigma_rule: dict[str, object] | None = None,
        sigma_error: str | None = None,
    ) -> dict[str, object]:
        rules = _apollo_rules()
        return {
            "configured": rules is not None,
            "unavailable": rules == (),
            "rules": list(rules or ()),
            "events_text": events_text,
            "telemetry_format": telemetry_format,
            "skipped": skipped,
            "alerts": alerts,
            "event_count": event_count,
            "error": error,
            "sigma_text": sigma_text,
            "sigma_rule": sigma_rule,
            "sigma_error": sigma_error,
            "can_run": "apollo:run" in session.scopes,
            "csrf_token": web.csrf_token(session.nonce),
        }

    @router.get("/apollo", response_class=HTMLResponse, include_in_schema=False)
    def apollo_page(request: Request, session: WebSession = reads_apollo) -> Response:
        return web.page(request, "apollo.html", _apollo_context(session))

    @router.post("/apollo/evaluate", response_class=HTMLResponse, include_in_schema=False)
    def apollo_evaluate(
        request: Request,
        events: Annotated[str, Form()],
        csrf_token: Annotated[str, Form()],
        telemetry_format: Annotated[str, Form()] = "normalized",
        session: WebSession = runs_apollo,
    ) -> Response:
        web.check_csrf(session, csrf_token)
        web.rate_limit(session)
        rules = _apollo_rules()
        if rules is None:
            return web.page(
                request,
                "apollo.html",
                _apollo_context(session, events_text=events),
                code=503,
            )
        if not rules:
            return web.page(
                request,
                "apollo.html",
                _apollo_context(
                    session,
                    events_text=events,
                    error=msg("The configured Apollo rule pack is unavailable or invalid."),
                ),
                code=503,
            )
        parsers = {
            "access-log": parse_access_log,
            "zeek-json": parse_zeek_json,
            "windows-json": parse_windows_json,
        }
        if telemetry_format not in {"normalized", *parsers}:
            raise HTTPException(status_code=422, detail=msg("Unsupported telemetry format"))
        lines = events.splitlines()
        if not 1 <= len(lines) <= 500:
            return web.page(
                request,
                "apollo.html",
                _apollo_context(
                    session,
                    events_text=events,
                    telemetry_format=telemetry_format,
                    error=msg("Provide between 1 and 500 telemetry lines."),
                ),
                code=422,
            )
        try:
            skipped: tuple[SkippedLine, ...] = ()
            if telemetry_format == "normalized":
                parsed = [Event.model_validate_json(line) for line in lines if line.strip()]
            else:
                ingested = parsers[telemetry_format](events, max_lines=500)
                parsed = list(ingested.events)
                skipped = ingested.skipped
            if not parsed and not skipped:
                raise ValueError(msg("No telemetry records"))
            alerts = evaluate_stream(list(rules), parsed, max_evaluations=500_000)
        except (ValidationError, TimeoutError, ValueError):
            return web.page(
                request,
                "apollo.html",
                _apollo_context(
                    session,
                    events_text=events,
                    telemetry_format=telemetry_format,
                    error=msg("Telemetry is invalid for the selected format or evaluation failed."),
                ),
                code=422,
            )
        return web.page(
            request,
            "apollo.html",
            _apollo_context(
                session,
                events_text=events,
                telemetry_format=telemetry_format,
                skipped=skipped,
                alerts=alerts,
                event_count=len(parsed),
            ),
        )

    @router.post("/apollo/sigma-import", response_class=HTMLResponse, include_in_schema=False)
    def apollo_sigma_import(
        request: Request,
        sigma: Annotated[str, Form()],
        csrf_token: Annotated[str, Form()],
        session: WebSession = reads_apollo,
    ) -> Response:
        web.check_csrf(session, csrf_token)
        web.rate_limit(session)
        if not 1 <= len(sigma.splitlines()) <= 1_000:
            return web.page(
                request,
                "apollo.html",
                _apollo_context(
                    session,
                    sigma_text=sigma,
                    sigma_error=msg("Provide between 1 and 1000 lines of Sigma YAML."),
                ),
                code=422,
            )
        try:
            rule = sigma_to_rule(sigma)
        except SigmaImportError as exc:
            return web.page(
                request,
                "apollo.html",
                _apollo_context(session, sigma_text=sigma, sigma_error=str(exc)),
                code=422,
            )
        return web.page(
            request,
            "apollo.html",
            _apollo_context(
                session,
                sigma_text=sigma,
                sigma_rule={
                    "rule_id": rule.rule_id,
                    "title": rule.title,
                    "event_type": rule.event_type,
                    "severity": rule.severity.value,
                    "conditions": dict(rule.conditions),
                    "matchers": [
                        {"field": m.field, "op": m.op, "values": list(m.values)}
                        for m in rule.matchers
                    ],
                    "mitre_attack": list(rule.mitre_attack),
                },
            ),
        )

    def _minerva_context(
        session: WebSession,
        *,
        ledger_text: str = "",
        inspection: LedgerInspection | None = None,
        error: str | None = None,
    ) -> dict[str, object]:
        return {
            "ledger_text": ledger_text,
            "inspection": inspection,
            "key_configured": minerva_public_key is not None,
            "error": error,
            "csrf_token": web.csrf_token(session.nonce),
        }

    @router.get("/minerva", response_class=HTMLResponse, include_in_schema=False)
    def minerva_page(request: Request, session: WebSession = reads_minerva) -> Response:
        return web.page(request, "minerva.html", _minerva_context(session))

    @router.post("/minerva/verify", response_class=HTMLResponse, include_in_schema=False)
    def minerva_verify(
        request: Request,
        ledger: Annotated[str, Form()],
        csrf_token: Annotated[str, Form()],
        session: WebSession = reads_minerva,
    ) -> Response:
        web.check_csrf(session, csrf_token)
        web.rate_limit(session)
        stripped = ledger.strip()
        if not stripped:
            return web.page(
                request,
                "minerva.html",
                _minerva_context(
                    session,
                    ledger_text=ledger,
                    error=msg("Paste an olympus.custody ledger JSON document to verify."),
                ),
                code=422,
            )
        try:
            inspection = inspect_ledger_text(
                stripped,
                max_entries=DEFAULT_MAX_ENTRIES,
                ed25519_public_key=minerva_public_key,
            )
        except CustodyIntegrityError as exc:
            # The messages are static structural/signature statements; they never
            # echo the submitted content, so surfacing them is safe and useful.
            return web.page(
                request,
                "minerva.html",
                _minerva_context(
                    session,
                    ledger_text=ledger,
                    error=msg("Verification failed: %(reason)s", reason=exc.args[0]),
                ),
                code=422,
            )
        return web.page(
            request,
            "minerva.html",
            _minerva_context(session, ledger_text=ledger, inspection=inspection),
        )

    def _metis_context(
        session: WebSession,
        *,
        source_text: str = "",
        source_format: str = "text",
        result: object | None = None,
        error: str | None = None,
        screen_subject_text: str = "",
        screen_dataset_text: str = "",
        screen_report: dict[str, object] | None = None,
        screen_error: str | None = None,
    ) -> dict[str, object]:
        return {
            "formats": _METIS_FORMAT_LABELS,
            "source_text": source_text,
            "source_format": source_format,
            "result": result,
            "error": error,
            "screen_subject_text": screen_subject_text,
            "screen_dataset_text": screen_dataset_text,
            "screen_report": screen_report,
            "screen_error": screen_error,
            "csrf_token": web.csrf_token(session.nonce),
        }

    @router.get("/metis", response_class=HTMLResponse, include_in_schema=False)
    def metis_page(request: Request, session: WebSession = reads_metis) -> Response:
        return web.page(request, "metis.html", _metis_context(session))

    @router.post("/metis/extract", response_class=HTMLResponse, include_in_schema=False)
    def metis_extract(
        request: Request,
        text: Annotated[str, Form()],
        csrf_token: Annotated[str, Form()],
        source_format: Annotated[str, Form()] = "text",
        session: WebSession = reads_metis,
    ) -> Response:
        web.check_csrf(session, csrf_token)
        web.rate_limit(session)
        if source_format not in EXTRACTION_FORMATS:
            raise HTTPException(status_code=422, detail=msg("Unsupported extraction format"))
        try:
            result = extract_from_source(source_format, text)
        except ValueError:
            return web.page(
                request,
                "metis.html",
                _metis_context(
                    session,
                    source_text=text,
                    source_format=source_format,
                    error=msg(
                        "Input is invalid for the selected format, malformed, or exceeds "
                        "the accepted bounds."
                    ),
                ),
                code=422,
            )
        return web.page(
            request,
            "metis.html",
            _metis_context(
                session,
                source_text=text,
                source_format=source_format,
                result=result,
            ),
        )

    @router.post("/metis/screen", response_class=HTMLResponse, include_in_schema=False)
    def metis_screen(
        request: Request,
        subject: Annotated[str, Form()],
        dataset: Annotated[str, Form()],
        csrf_token: Annotated[str, Form()],
        session: WebSession = reads_metis,
    ) -> Response:
        web.check_csrf(session, csrf_token)
        web.rate_limit(session)
        if len(dataset) > _METIS_SCREEN_MAX_BYTES:
            return web.page(
                request,
                "metis.html",
                _metis_context(
                    session,
                    screen_subject_text=subject,
                    screen_error=msg("The sanctions dataset exceeds the accepted size."),
                ),
                code=422,
            )
        try:
            entries = parse_opensanctions(dataset)
            report = screen_subject(subject, entries)
        except ScreeningError:
            return web.page(
                request,
                "metis.html",
                _metis_context(
                    session,
                    screen_subject_text=subject,
                    screen_dataset_text=dataset,
                    screen_error=msg(
                        "The subject is empty or the dataset is not a valid "
                        "OpenSanctions JSON/NDJSON export."
                    ),
                ),
                code=422,
            )
        return web.page(
            request,
            "metis.html",
            _metis_context(
                session,
                screen_subject_text=subject,
                screen_dataset_text=dataset,
                screen_report=report.to_dict(),
            ),
        )
