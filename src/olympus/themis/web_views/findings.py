"""Findings catalogue: search, detail, triage, comparison and export."""

from __future__ import annotations

import json
from typing import Annotated
from urllib.parse import urlencode

from fastapi import APIRouter, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import ValidationError
from starlette.responses import JSONResponse, Response

from olympus.apollo.attack import build_navigator_layer
from olympus.core.enums import FindingStatus, Severity, Source
from olympus.core.finding_lifecycle import (
    SUPPRESSED_STATUSES,
    FindingTransitionError,
    allowed_transitions,
    close_after_retest,
    record_transition,
)
from olympus.core.i18n import msg, tr
from olympus.core.output import when
from olympus.findings.store import FindingTransitionStoreError
from olympus.themis.web_context import WebContext, WebSession, safe
from olympus.themis.web_text import human_label
from olympus.themis.web_views.catalogue import (
    FindingsUnavailable,
    effective_finding,
    load_findings_from,
    open_transition_store,
)
from olympus.themis.web_views.presentation import (
    FINDING_STATUS_LABELS,
    SEVERITY_LABELS,
    present_finding_row,
    report_download,
    report_format,
)
from olympus.vulcan.attack import ATTACK_MAP_VERSION, associate_all, technique_counts
from olympus.vulcan.compare import diff_findings
from olympus.vulcan.evidence_view import build_finding_evidence_view
from olympus.vulcan.report import ReportSection
from olympus.vulcan.search import FindingFilter, search_findings
from olympus.vulcan.view import ABSENT, FindingView, rank_by_risk


def _as_finding_status(value: str) -> FindingStatus | None:
    """Parse a status filter value, returning ``None`` for anything unrecognised."""
    try:
        return FindingStatus(value)
    except ValueError:
        return None


def _as_severity(value: str) -> Severity | None:
    """Parse a severity filter value, returning ``None`` for anything unrecognised."""
    try:
        return Severity(value)
    except ValueError:
        return None


def _as_source(value: str) -> Source | None:
    """Parse a source filter value, returning ``None`` for anything unrecognised."""
    try:
        return Source(value)
    except ValueError:
        return None


def _finding_filter_from_params(
    *,
    status_filter: str,
    severity: str,
    source: str,
    text: str,
    kev_only: str,
    has_cve: str,
    min_risk: str,
    engagement: str = "",
    tag: str = "",
    asset: str = "",
) -> tuple[FindingFilter, dict[str, str]]:
    """Build a :class:`FindingFilter` from raw query params, plus an echo dict.

    The single place the browser turns filter query parameters into the shared
    filter, so the findings list and the exported report narrow a finding set
    *identically* — a report is always exactly what the filtered table showed.
    Unrecognised enum values and an out-of-range risk simply do not constrain.
    ``tag`` is a comma-separated list; a finding must carry **all** of the tags
    (case-insensitive), exactly as the CLI ``--tag`` repeated option does.
    """
    status_value = _as_finding_status(status_filter)
    source_value = _as_source(source)
    min_severity = _as_severity(severity)
    try:
        min_risk_value: float | None = float(min_risk) if min_risk.strip() else None
    except ValueError:
        min_risk_value = None
    if min_risk_value is not None and not 0.0 <= min_risk_value <= 100.0:
        min_risk_value = None
    tags = frozenset(part.strip() for part in tag.split(",") if part.strip())
    query = FindingFilter(
        statuses=frozenset({status_value}) if status_value is not None else frozenset(),
        sources=frozenset({source_value}) if source_value is not None else frozenset(),
        min_severity=min_severity,
        engagement_id=engagement.strip() or None,
        asset_id=asset.strip() or None,
        kev_only=bool(kev_only),
        has_cve=True if has_cve else None,
        tags=tags,
        text=text.strip(),
        min_risk_score=min_risk_value,
    )
    echo = {
        "status": status_filter,
        "severity": severity,
        "source": source,
        "engagement": engagement,
        "asset": asset,
        "tag": tag,
        "text": text,
        "kev_only": "on" if kev_only else "",
        "has_cve": "on" if has_cve else "",
        "min_risk": min_risk,
    }
    return query, echo


def _present_finding_items(view: FindingView) -> list[tuple[str, str]]:
    """Return the detail rows with coded values spelled out for a reader."""
    coded = {"Severity", "Status", "Source", "Confidence", "CISA KEV"}
    return [
        (label, tr(human_label(value)) if label in coded and value != ABSENT else value)
        for label, value in view.display_items()
    ]


def _finding_filter_options() -> dict[str, list[dict[str, str]]]:
    """Offer the selectable filter values, drawn from the real contract enums."""
    return {
        "statuses": [
            {"value": status.value, "label": FINDING_STATUS_LABELS[status]}
            for status in FindingStatus
        ],
        "severities": [
            {"value": severity.value, "label": SEVERITY_LABELS[severity]}
            # Critical-first mirrors the risk ordering operators think in.
            for severity in (
                Severity.CRITICAL,
                Severity.HIGH,
                Severity.MEDIUM,
                Severity.LOW,
                Severity.INFO,
            )
        ],
        "sources": [{"value": source.value, "label": source.value} for source in Source],
    }


def register(router: APIRouter, web: WebContext) -> None:
    """Add the routes of this area over the shared web context."""
    reads_findings = web.requires("findings:read")
    writes_findings = web.requires("findings:write")
    findings_directory = web.settings.findings_directory
    findings_database = web.settings.findings_database
    baseline_findings_directory = web.settings.baseline_findings_directory

    @router.get("/findings", response_class=HTMLResponse, include_in_schema=False)
    def findings_page(
        request: Request,
        status_filter: str = "",
        severity: str = "",
        source: str = "",
        text: str = "",
        kev_only: str = "",
        has_cve: str = "",
        min_risk: str = "",
        engagement: str = "",
        tag: str = "",
        asset: str = "",
        session: WebSession = reads_findings,
    ) -> Response:
        """List findings, filtered and ranked exactly as the CLI does.

        Narrowing reuses :class:`FindingFilter`/:func:`search_findings` and the
        ordering reuses :func:`rank_by_risk`, so the browser produces the same
        result set the operator would get from ``olympus vulcan findings list``.
        Unrecognised filter values simply do not constrain the result.
        """
        query, filters = _finding_filter_from_params(
            status_filter=status_filter,
            severity=severity,
            source=source,
            text=text,
            kev_only=kev_only,
            has_cve=has_cve,
            min_risk=min_risk,
            engagement=engagement,
            tag=tag,
            asset=asset,
        )
        base_context: dict[str, object] = {
            "configured": findings_directory is not None,
            "filters": filters,
            "options": _finding_filter_options(),
            "findings": [],
            "total": 0,
            "matched": 0,
            "error": None,
            "lifecycle_enabled": findings_database is not None,
            "report_query": urlencode({k: v for k, v in filters.items() if v}),
        }
        if findings_directory is None:
            return web.page(request, "findings.html", base_context)
        try:
            catalogue = load_findings_from(findings_directory)
        except FindingsUnavailable as exc:
            return web.page(request, "findings.html", {**base_context, "error": exc.detail})

        store = open_transition_store(findings_database)
        try:
            effective = [effective_finding(finding, store) for finding in catalogue]
        finally:
            if store is not None:
                store.close()
        matched = rank_by_risk(search_findings(effective, query))
        rows = [present_finding_row(FindingView(finding)) for finding in matched]
        return web.page(
            request,
            "findings.html",
            {
                **base_context,
                "findings": rows,
                "total": len(catalogue),
                "matched": len(rows),
            },
        )

    @router.get("/findings/attack", response_class=HTMLResponse, include_in_schema=False)
    def findings_attack(
        request: Request,
        format: str = "html",
        session: WebSession = reads_findings,
    ) -> Response:
        """Expose the existing offline CWE overlay without implying detection coverage."""
        if format not in {"html", "navigator"}:
            raise HTTPException(status_code=422, detail=msg("format must be html or navigator"))
        context: dict[str, object] = {
            "configured": findings_directory is not None,
            "error": None,
            "rows": [],
            "total": 0,
            "mapped": 0,
            "techniques": 0,
            "map_version": ATTACK_MAP_VERSION,
        }
        if findings_directory is None:
            if format == "navigator":
                raise HTTPException(
                    status_code=400, detail=msg("no findings directory is configured")
                )
            return web.page(request, "findings_attack.html", context)
        try:
            catalogue = load_findings_from(findings_directory)
        except FindingsUnavailable as exc:
            if format == "navigator":
                raise HTTPException(status_code=503, detail=exc.detail) from exc
            return web.page(request, "findings_attack.html", {**context, "error": exc.detail}, 503)
        overlays = associate_all(catalogue)
        counts = technique_counts(overlays)
        if format == "navigator":
            layer = build_navigator_layer(
                counts,
                name="Olympus Vulcan finding associations",
                description=(
                    f"Automatic CWE associations (map {ATTACK_MAP_VERSION}). Scores count "
                    "associations, not verified attacks or detection coverage."
                ),
            )
            return JSONResponse(
                layer,
                headers={"Content-Disposition": 'attachment; filename="olympus-attack.json"'},
            )
        titles = {finding.finding_id: safe(finding.title) for finding in catalogue}
        return web.page(
            request,
            "findings_attack.html",
            {
                **context,
                "total": len(overlays),
                "mapped": sum(bool(overlay.associations) for overlay in overlays),
                "techniques": len(counts),
                "rows": [
                    {
                        "finding_id": overlay.finding_id,
                        "title": titles[overlay.finding_id],
                        "associations": [item.to_dict() for item in overlay.associations],
                    }
                    for overlay in overlays
                ],
            },
        )

    @router.get("/findings/report", include_in_schema=False)
    def findings_report(
        request: Request,
        format: str = "md",
        engagement: str = "",
        status_filter: str = "",
        severity: str = "",
        source: str = "",
        text: str = "",
        kev_only: str = "",
        has_cve: str = "",
        min_risk: str = "",
        tag: str = "",
        asset: str = "",
        report_section: str = "full",
        session: WebSession = reads_findings,
    ) -> Response:
        """Export a Vulcan report of the *currently filtered* findings (ROADMAP ``WEB-I``).

        The report builder composes over Vulcan without duplicating any rendering
        logic: it narrows the catalogue with the **same** filter the table uses
        (:func:`_finding_filter_from_params`), builds the canonical
        :class:`~olympus.core.models.SecurityReport` with
        :func:`build_report_model`, and renders it with the existing
        :func:`render_report_markdown` / :func:`render_report_html` / the model's
        own JSON dump. The result is served as a download so what reaches the
        browser is a report, not a page.
        """
        chosen = report_format(format)
        if findings_directory is None:
            raise HTTPException(status_code=400, detail=msg("no findings directory is configured"))
        try:
            catalogue = load_findings_from(findings_directory)
        except FindingsUnavailable as exc:
            raise HTTPException(status_code=503, detail=exc.detail) from exc

        query, _ = _finding_filter_from_params(
            status_filter=status_filter,
            severity=severity,
            source=source,
            text=text,
            kev_only=kev_only,
            has_cve=has_cve,
            min_risk=min_risk,
            engagement=engagement,
            tag=tag,
            asset=asset,
        )
        store = open_transition_store(findings_database)
        try:
            effective = [effective_finding(finding, store) for finding in catalogue]
        finally:
            if store is not None:
                store.close()
        matched = rank_by_risk(search_findings(effective, query))

        label = safe(engagement.strip()) or "olympus-findings"
        # An unknown section is the full report.
        section: ReportSection = "executive" if report_section.strip() == "executive" else "full"
        return report_download(label, [], matched, chosen, section=section)

    @router.get("/findings/diff", response_class=HTMLResponse, include_in_schema=False)
    def findings_diff(
        request: Request, format: str = "", session: WebSession = reads_findings
    ) -> Response:
        """Compare the baseline run against the current findings (ROADMAP ``WEB-I``).

        Shows what is **new** (a regression), **resolved** (the evidence a fix
        landed) and **persistent** between a configured baseline directory and the
        current findings directory, reusing :func:`diff_findings` — the same
        engine the CLI (``olympus vulcan diff``) uses — so both agree. It never
        rewrites either producer artifact. ``?format=json`` returns the machine
        -readable ``ScanDiff`` (the same projection as ``vulcan diff --format
        json``) for automation; the default renders the HTML page.
        """
        as_json = format.strip().lower()
        if as_json not in {"", "json"}:
            raise HTTPException(status_code=422, detail=msg("format must be json"))
        wants_json = as_json == "json"
        context: dict[str, object] = {
            "has_current": findings_directory is not None,
            "has_baseline": baseline_findings_directory is not None,
            "configured": findings_directory is not None
            and baseline_findings_directory is not None,
            "error": None,
            "summary": None,
            "new": [],
            "resolved": [],
            "persistent": [],
        }
        if findings_directory is None or baseline_findings_directory is None:
            if wants_json:
                raise HTTPException(
                    status_code=400,
                    detail=msg(
                        "scan diff needs both --findings-directory and --baseline-directory"
                    ),
                )
            return web.page(request, "findings_diff.html", context)
        try:
            current = load_findings_from(findings_directory)
            baseline = load_findings_from(baseline_findings_directory)
        except FindingsUnavailable as exc:
            if wants_json:
                raise HTTPException(status_code=503, detail=exc.detail) from exc
            return web.page(request, "findings_diff.html", {**context, "error": exc.detail})
        result = diff_findings(baseline, current)
        if wants_json:
            return Response(
                content=json.dumps(result.to_dict(), indent=2, sort_keys=True) + "\n",
                media_type="application/json",
                headers={
                    "Content-Disposition": 'attachment; filename="olympus-scan-diff.json"',
                    "Cache-Control": "no-store",
                },
            )
        return web.page(
            request,
            "findings_diff.html",
            {
                **context,
                "summary": result.summary(),
                "new": [present_finding_row(FindingView(f)) for f in result.new],
                "resolved": [present_finding_row(FindingView(f)) for f in result.resolved],
                "persistent": [
                    {
                        **present_finding_row(FindingView(item.current)),
                        "baseline_severity": item.baseline.severity.value,
                        "severity_changed": item.severity_changed,
                        "severity_worsened": item.severity_worsened,
                        "risk_delta": f"{item.risk_delta:+g}",
                    }
                    for item in result.persistent
                ],
            },
        )

    @router.get("/findings/{finding_id}", response_class=HTMLResponse, include_in_schema=False)
    def finding_detail(
        request: Request, finding_id: str, session: WebSession = reads_findings
    ) -> Response:
        """Show one finding's detail, evidence chain and lifecycle history.

        The detail cells come from :meth:`FindingView.display_items` and the
        evidence browser from :func:`build_finding_evidence_view` (custody is
        rendered honestly as "no custody record" when no ledger is wired in).
        The transition choices are exactly :func:`allowed_transitions` of the
        finding's effective status — the GUI never invents a workflow edge.
        """
        if findings_directory is None:
            return web.page(request, "finding_detail.html", {"configured": False})
        try:
            catalogue = load_findings_from(findings_directory)
        except FindingsUnavailable as exc:
            return web.page(
                request, "finding_detail.html", {"configured": True, "error": exc.detail}, code=200
            )
        base = next((item for item in catalogue if item.finding_id == finding_id), None)
        if base is None:
            return web.page(request, "not_found.html", {"job_id": safe(finding_id)}, code=404)

        store = open_transition_store(findings_database)
        try:
            finding = effective_finding(base, store)
            history = store.history(finding.finding_id) if store is not None else []
        finally:
            if store is not None:
                store.close()

        view = FindingView(finding)
        evidence = build_finding_evidence_view(finding)
        transitions = [
            {"value": target.value, "label": FINDING_STATUS_LABELS[target]}
            for target in sorted(allowed_transitions(finding.status), key=lambda item: item.value)
        ]
        history_rows = [
            {
                "from": FINDING_STATUS_LABELS.get(record.from_status, record.from_status.value),
                "to": FINDING_STATUS_LABELS.get(record.to_status, record.to_status.value),
                "actor": safe(record.actor),
                "reason": safe(record.reason) if record.reason else None,
                "retest_evidence": (
                    safe(record.retest_evidence) if record.retest_evidence else None
                ),
                "occurred_at": when(record.occurred_at),
            }
            for record in history
        ]
        return web.page(
            request,
            "finding_detail.html",
            {
                "configured": True,
                "error": None,
                "finding_id": finding.finding_id,
                "title": safe(finding.title),
                "description": safe(finding.description) if finding.description else None,
                "status": finding.status.value,
                "status_label": FINDING_STATUS_LABELS.get(finding.status, finding.status.value),
                "severity": finding.severity.value,
                "items": _present_finding_items(view),
                "evidence_rows": evidence.rows(),
                "custody_signature": evidence.custody_signature(),
                "transitions": transitions,
                "suppression_values": sorted(item.value for item in SUPPRESSED_STATUSES),
                "lifecycle_enabled": findings_database is not None,
                "can_transition": "findings:write" in session.scopes,
                "history": history_rows,
                "csrf_token": web.csrf_token(session.nonce),
            },
        )

    @router.post("/findings/{finding_id}/transition", include_in_schema=False)
    def transition_finding(
        request: Request,
        finding_id: str,
        target: Annotated[str, Form()],
        csrf_token: Annotated[str, Form()],
        reason: Annotated[str, Form()] = "",
        retest_evidence: Annotated[str, Form()] = "",
        session: WebSession = writes_findings,
    ) -> Response:
        """Record a lifecycle transition for one finding, with audit.

        The move is validated by the shared state machine
        (:func:`record_transition`) against the finding's *effective* status and
        appended to the append-only store — the immutable bundle is never
        rewritten. Suppressing a finding (accepted-risk / false-positive) requires
        a non-empty reason, mirroring :func:`olympus.core.finding_lifecycle.suppress`.
        Closing a finding requires ``retest_evidence`` (a real ``olympus.evidence``
        custody id or SHA-256 digest) and goes through
        :func:`olympus.core.finding_lifecycle.close_after_retest`: a finding is
        never recorded as resolved without the proof of a retest (``VAL-2``).
        """
        web.check_csrf(session, csrf_token)
        web.rate_limit(session)
        if findings_directory is None:
            raise HTTPException(status_code=400, detail=msg("no findings directory is configured"))
        if findings_database is None:
            raise HTTPException(
                status_code=400,
                detail=msg("no finding lifecycle store is configured on this server"),
            )
        try:
            catalogue = load_findings_from(findings_directory)
        except FindingsUnavailable as exc:
            raise HTTPException(status_code=503, detail=exc.detail) from exc
        base = next((item for item in catalogue if item.finding_id == finding_id), None)
        if base is None:
            return web.page(request, "not_found.html", {"job_id": safe(finding_id)}, code=404)

        target_status = _as_finding_status(target)
        if target_status is None:
            raise HTTPException(status_code=422, detail=msg("unknown target status"))
        if target_status in SUPPRESSED_STATUSES and not reason.strip():
            raise HTTPException(
                status_code=422,
                detail=msg("a reason is required to accept or dismiss a finding"),
            )
        if target_status is FindingStatus.CLOSED and not retest_evidence.strip():
            raise HTTPException(
                status_code=422,
                detail=msg(
                    "closing a finding requires retest evidence: an olympus.evidence "
                    "custody id (EVD-YYYY-NNNNN) or a SHA-256 digest"
                ),
            )

        store = open_transition_store(findings_database)
        assert store is not None  # noqa: S101 - guarded by the findings_database check above
        try:
            finding = effective_finding(base, store)
            try:
                if target_status is FindingStatus.CLOSED:
                    _, built = close_after_retest(
                        finding,
                        actor=session.identity_id,
                        retest_evidence=retest_evidence.strip(),
                        reason=reason.strip(),
                    )
                else:
                    _, built = record_transition(
                        finding,
                        target_status,
                        actor=session.identity_id,
                        reason=reason.strip(),
                    )
            except (FindingTransitionError, ValidationError) as exc:
                raise HTTPException(status_code=422, detail=safe(str(exc))) from exc
            # ``new_id`` restarts its counter per process, so a restarted worker
            # would regenerate ids already in this append-only ledger. append_next
            # allocates a store-unique id and inserts it in one transaction (with a
            # bounded retry on the primary key), so concurrent requests stay
            # collision-free without a surfaced duplicate error.
            try:
                store.append_next(built)
            except FindingTransitionStoreError as exc:
                raise HTTPException(status_code=409, detail=safe(str(exc))) from exc
        finally:
            store.close()
        return RedirectResponse(
            f"/findings/{finding.finding_id}", status_code=status.HTTP_303_SEE_OTHER
        )
