"""Overview, incidents, engagements and the tool catalogue."""

from __future__ import annotations

import sqlite3
from typing import cast

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse
from starlette.responses import Response

from olympus import __version__
from olympus.core.i18n import msg
from olympus.core.models import Engagement
from olympus.core.output import when
from olympus.engagements.resolve import EngagementStoreError, load_engagements, require_engagement
from olympus.integrations.capabilities import Capability, CapabilityState, inventory
from olympus.minerva.triage import incident_status_breakdown
from olympus.themis.jobs import TERMINAL_STATES, JobState
from olympus.themis.web_context import WebContext, WebSession, safe
from olympus.themis.web_views.catalogue import (
    FindingsUnavailable,
    load_findings_from,
    load_incidents_catalogue,
)
from olympus.themis.web_views.presentation import engine_preflight_summary, present_job
from olympus.vulcan.aggregate import asset_breakdown, severity_breakdown, source_breakdown
from olympus.vulcan.attack import ATTACK_MAP_VERSION, associate_all, tactic_counts, technique_counts

#: Advanced-mode tool catalogue (WEB-7): grouped entry points for expert operators, each a
#: link to an endpoint that is *already* scope-gated server-side. The page only reads the
#: session's scopes to show what the identity may reach; it enforces nothing itself and adds
#: no security logic to the frontend. Tuple shape: (label, href, required_scope, description).
_ADVANCED_TOOLS: tuple[tuple[str, tuple[tuple[str, str, str, str], ...]], ...] = (
    (
        msg("Analysis"),
        (
            (
                msg("Correlations"),
                "/correlations",
                "findings:read",
                msg("Correlate findings and leads, each with its epistemic class."),
            ),
            (
                msg("Explain a finding"),
                "/explain",
                "findings:read",
                msg("Shared risk explanation for a single finding."),
            ),
            (
                msg("ATT&CK coverage"),
                "/findings/attack",
                "findings:read",
                msg("CWE→ATT&CK mapping with Navigator export."),
            ),
            (
                msg("Scan diff"),
                "/findings/diff",
                "findings:read",
                msg("Compare two scans to see what changed."),
            ),
        ),
    ),
    (
        msg("Execution"),
        (
            (
                msg("New assessment"),
                "/assessments/new",
                "jobs:write",
                msg("Launch a guided assessment on the shared engine."),
            ),
            (msg("Jobs"), "/jobs", "jobs:read", msg("Monitor, interpret and cancel jobs.")),
            (
                msg("Schedules"),
                "/schedules",
                "jobs:read",
                msg("Repeat several tools in order and compare the runs."),
            ),
        ),
    ),
    (
        msg("Detection & CTI"),
        (
            (msg("Apollo"), "/apollo", "apollo:read", msg("Offline detection evaluation.")),
            (msg("Metis"), "/metis", "metis:read", msg("Extract and normalize IOCs offline.")),
            (
                msg("Minerva"),
                "/minerva",
                "minerva:read",
                msg("Verify custody-ledger integrity offline."),
            ),
        ),
    ),
)


def _present_engagement(engagement: Engagement) -> dict[str, object]:
    """Project one engagement into a redacted, interface-agnostic view.

    Scope entries, name and client originate from the operator, not a target,
    but they still pass through :func:`safe` so the engagement list cannot be
    used to smuggle control bytes into the operator's terminal or page.
    """
    return {
        "engagement_id": engagement.engagement_id,
        "name": safe(engagement.name),
        "client": safe(engagement.client),
        "status": engagement.status.value,
        "included": [safe(entry) for entry in engagement.scope.included],
        "excluded": [safe(entry) for entry in engagement.scope.excluded],
        "authorization_reference": safe(engagement.authorization_reference),
        "tags": [safe(tag) for tag in engagement.tags],
        "digest": engagement.digest(),
        "created_at": when(engagement.created_at),
        "updated_at": when(engagement.updated_at),
    }


#: Human, non-alarming labels for each operational readiness state. The state
#: itself is computed by the capability system, never by the GUI, so the page
#: cannot make a non-adapted scanner look executable.
_CAPABILITY_STATE_LABELS: dict[CapabilityState, str] = {
    CapabilityState.READY: msg("Ready"),
    CapabilityState.ADAPTER_MISSING: msg("No Olympus adapter"),
    CapabilityState.DEPENDENCY_MISSING: msg("Engine not installed"),
    CapabilityState.CONFIGURATION_MISSING: msg("Not configured"),
}


def _present_capability(capability: Capability) -> dict[str, object]:
    """Project one capability record into an interface-agnostic view for the UI.

    Every field is taken verbatim from the capability/registry system
    (:func:`olympus.integrations.capabilities.inventory`) — the same source the
    CLI (``olympus themis capabilities``) and the API (``/api/v1/capabilities``)
    read. Nothing is hardcoded in the GUI, so an engine that is catalogued but
    not adapted is shown with its honest state and never as runnable.
    """
    return {
        "name": capability.name,
        "category": capability.category,
        "purpose": capability.purpose,
        "kind": capability.kind,
        "licence": capability.licence,
        "adapted": capability.adapted,
        "available": capability.available,
        "ready": capability.ready,
        "state": capability.state.value,
        "state_label": _CAPABILITY_STATE_LABELS.get(capability.state, capability.state.value),
        "missing": list(capability.missing),
        "maturity": capability.maturity.value,
        "evidence": capability.evidence,
        "blocker": capability.blocker,
        "distribution": capability.distribution,
        "version": capability.version,
    }


def register(router: APIRouter, web: WebContext) -> None:
    """Add the routes of this area over the shared web context."""
    reads_engagements = web.requires("engagements:read")
    reads_capabilities = web.requires("capabilities:read")
    reads_incidents = web.requires("incidents:read")
    opens_dashboard = cast(WebSession, Depends(web.dashboard_session))
    store = web.store
    engagements_database = web.settings.engagements_database
    findings_directory = web.settings.findings_directory
    findings_database = web.settings.findings_database
    baseline_findings_directory = web.settings.baseline_findings_directory
    incidents_directory = web.settings.incidents_directory
    apollo_rules_directory = web.settings.apollo_rules_directory

    @router.get("/", response_class=HTMLResponse, include_in_schema=False)
    def dashboard(request: Request, session: WebSession = opens_dashboard) -> Response:
        jobs = store.list(limit=200)
        histogram = store.counts_by_state()
        total_jobs = sum(histogram.values())
        recent = [present_job(job) for job in jobs[:10]]
        # Assessment progress uses database aggregates so older jobs beyond the
        # recent-jobs page are included. TERMINAL_STATES remains the authoritative
        # partition for completed jobs; the widget is absent when there are no jobs.
        assessment_progress: dict[str, object] | None = None
        if total_jobs:
            done = sum(histogram[state.value] for state in TERMINAL_STATES)
            clean = histogram[JobState.SUCCEEDED.value]
            assessment_progress = {
                "total": total_jobs,
                "done": done,
                "active": total_jobs - done,
                "clean": clean,
                "percent": round(done * 100 / total_jobs),
            }
        # Findings-by-severity widget (WEB-G): only for an identity that may read
        # findings, and only when a findings directory is configured and readable —
        # otherwise the card is simply absent (the Findings page surfaces errors).
        findings_summary: dict[str, object] | None = None
        findings_unavailable = False
        if findings_directory is not None and "findings:read" in session.scopes:
            try:
                catalogue = load_findings_from(findings_directory)
            except FindingsUnavailable:
                findings_unavailable = True
            else:
                breakdown = severity_breakdown(catalogue)
                sources = source_breakdown(catalogue)
                # Top assets by exposure (WEB-G asset aggregation): worst-exposed
                # first, capped so the card stays compact. The drill-down uses the
                # exact asset filter so it shows only that asset's findings.
                assets = asset_breakdown(catalogue)[:5]
                attack_overlays = associate_all(catalogue)
                tactics = tactic_counts(attack_overlays)
                findings_summary = {
                    "total": len(catalogue),
                    "attack_mapped": sum(bool(item.associations) for item in attack_overlays),
                    "attack_techniques": len(technique_counts(attack_overlays)),
                    "attack_tactics": [
                        {"tactic": tactic, "techniques": count}
                        for tactic, count in sorted(
                            tactics.items(), key=lambda item: (-item[1], item[0])
                        )
                    ],
                    "levels": [
                        {"severity": level, "count": breakdown[level]}
                        for level in ("critical", "high", "medium", "low", "info")
                    ],
                    "sources": [
                        {"source": source, "count": count} for source, count in sources.items()
                    ],
                    "assets": [
                        {
                            "asset_id": exposure.asset_id,
                            "count": exposure.finding_count,
                            "severity": exposure.highest_severity.value,
                        }
                        for exposure in assets
                    ],
                }
        # Scanner-readiness widget (WEB-G): only for an identity that may read
        # capabilities. It is a faithful projection of the capability inventory
        # (the same source the Tools page and ``olympus themis capabilities`` use),
        # answering "which adapted scanners can actually run on this host now?".
        scanner_readiness: dict[str, object] | None = None
        if "capabilities:read" in session.scopes:
            capabilities = list(inventory())
            adapted = [item for item in capabilities if item.adapted]
            scanner_readiness = {
                "catalogued": len(capabilities),
                "adapted": len(adapted),
                "ready": sum(1 for item in adapted if item.ready),
                "available": sum(1 for item in adapted if item.available),
            }
        # Incidents-by-status widget (WEB-G): only for an identity that may read
        # incidents, and only when an incident directory is configured and
        # readable — otherwise the card is simply absent. "open" is the one
        # not-yet-worked status; the rest of the lifecycle is shown for context.
        incident_summary: dict[str, object] | None = None
        incidents_unavailable = False
        if incidents_directory is not None and "incidents:read" in session.scopes:
            incidents = load_incidents_catalogue(incidents_directory)
            if incidents is None:
                incidents_unavailable = True
            else:
                status_counts = incident_status_breakdown(incidents)
                incident_summary = {
                    "total": len(incidents),
                    "open": status_counts["open"],
                    "statuses": [
                        {"status": status, "count": status_counts[status]}
                        for status in (
                            "open",
                            "triaged",
                            "contained",
                            "eradicated",
                            "recovered",
                            "closed",
                        )
                    ],
                }
        # System-status card (WEB-4): platform version, the versioned ATT&CK map
        # in use, and an honest per-subsystem configuration status. Each row
        # reflects server configuration (which optional stores/inputs are wired
        # up), the same flags the runtime docs describe — never a secret or a
        # target. The job store is always active (the dashboard just read it).
        subsystems = [
            {"name": msg("Job store"), "detail": msg("SQLite (always on)"), "ready": True},
            {
                "name": msg("Findings catalogue"),
                "detail": "--findings-directory",
                "ready": findings_directory is not None,
            },
            {
                "name": msg("Findings lifecycle store"),
                "detail": "--findings-storage",
                "ready": findings_database is not None,
            },
            {
                "name": msg("Baseline findings"),
                "detail": "--baseline-findings-directory",
                "ready": baseline_findings_directory is not None,
            },
            {
                "name": msg("Engagements store"),
                "detail": "--engagement-storage",
                "ready": engagements_database is not None,
            },
            {
                "name": msg("Incidents"),
                "detail": "--incidents-directory",
                "ready": incidents_directory is not None,
            },
            {
                "name": msg("Apollo rule pack"),
                "detail": "--apollo-rules",
                "ready": apollo_rules_directory is not None,
            },
        ]
        system_status = {
            "version": __version__,
            "attack_map_version": ATTACK_MAP_VERSION,
            "configured": sum(1 for item in subsystems if item["ready"]),
            "subsystems": subsystems,
        }
        return web.page(
            request,
            "dashboard.html",
            {
                "identity_id": session.identity_id,
                "scopes": session.scopes,
                "total": total_jobs,
                "histogram": histogram,
                "recent": recent,
                "assessment_progress": assessment_progress,
                "findings_summary": findings_summary,
                "findings_unavailable": findings_unavailable,
                "scanner_readiness": scanner_readiness,
                "incident_summary": incident_summary,
                "incidents_unavailable": incidents_unavailable,
                "system_status": system_status,
                "csrf_token": web.csrf_token(session.nonce),
            },
        )

    @router.get("/incidents", response_class=HTMLResponse, include_in_schema=False)
    def incidents_page(request: Request, session: WebSession = reads_incidents) -> Response:
        """Render read-only Minerva incident artifacts with explicit store state."""
        if incidents_directory is None:
            return web.page(request, "incidents.html", {"configured": False})
        incidents = load_incidents_catalogue(incidents_directory)
        if incidents is None:
            return web.page(
                request,
                "incidents.html",
                {"configured": True, "unavailable": True, "incidents": []},
            )
        ordered = sorted(
            incidents, key=lambda item: (item.updated_at, item.incident_id), reverse=True
        )
        return web.page(
            request,
            "incidents.html",
            {"configured": True, "unavailable": False, "incidents": ordered, "when": when},
        )

    @router.get("/engagements", response_class=HTMLResponse, include_in_schema=False)
    def engagements_page(request: Request, session: WebSession = reads_engagements) -> Response:
        if engagements_database is None:
            return web.page(
                request,
                "engagements.html",
                {"configured": False, "unavailable": False, "engagements": []},
            )
        try:
            engagements = [
                _present_engagement(item) for item in load_engagements(engagements_database)
            ]
        except (EngagementStoreError, OSError, sqlite3.Error):
            return web.page(
                request,
                "engagements.html",
                {"configured": True, "unavailable": True, "engagements": []},
            )
        return web.page(
            request,
            "engagements.html",
            {"configured": True, "unavailable": False, "engagements": engagements},
        )

    @router.get(
        "/engagements/{engagement_id}", response_class=HTMLResponse, include_in_schema=False
    )
    def engagement_detail(
        request: Request, engagement_id: str, session: WebSession = reads_engagements
    ) -> Response:
        if engagements_database is None:
            return web.page(request, "engagements.html", {"configured": False, "engagements": []})
        try:
            engagement = require_engagement(engagements_database, engagement_id)
        except EngagementStoreError:
            return web.page(request, "not_found.html", {"job_id": safe(engagement_id)}, code=404)
        return web.page(
            request,
            "engagement_detail.html",
            {"engagement": _present_engagement(engagement)},
        )

    @router.get("/tools", response_class=HTMLResponse, include_in_schema=False)
    def tools_page(request: Request, session: WebSession = reads_capabilities) -> Response:
        """Render the tool catalogue straight from the real capability inventory.

        The page is a faithful projection of
        :func:`olympus.integrations.capabilities.inventory`; it never hardcodes a
        tool list, so it reflects exactly what Themis has adapted, what is
        installed/configured on this host, and what is therefore runnable.
        """
        del session
        capabilities = [_present_capability(item) for item in inventory()]
        summary = {
            "catalogued": len(capabilities),
            "adapted": sum(1 for item in capabilities if item["adapted"]),
            "available": sum(1 for item in capabilities if item["available"]),
            "ready": sum(1 for item in capabilities if item["ready"]),
        }
        # Web parity for the versioned engine preflight (TOOLS-4.1). This is a
        # read-only GET because it changes no state and performs no target/network
        # I/O. Only manifest-backed names are accepted; a crafted query cannot turn
        # an unknown engine into an apparently ready result.
        from olympus.engines.loader import load_all

        manifests = load_all()
        engine_options = sorted(
            name for name, manifest in manifests.items() if manifest.engine.distribution != "api"
        )
        preflight_requested = "preflight" in request.query_params
        selected_engine = request.query_params.get("engine", "").strip()
        allow_missing = request.query_params.get("allow_missing", "").lower() in {
            "1",
            "true",
            "yes",
            "on",
        }
        preflight_error: str | None = None
        preflight_report: dict[str, object] | None = None
        if preflight_requested:
            if selected_engine and selected_engine not in manifests:
                preflight_error = msg(
                    "Unknown governed engine; choose one from the manifest registry."
                )
            else:
                preflight_report = engine_preflight_summary(
                    selected_engine or None, allow_missing=allow_missing
                )
                if preflight_report is None:
                    preflight_error = msg("Engine readiness could not be checked on this node.")
        return web.page(
            request,
            "tools.html",
            {
                "capabilities": capabilities,
                "summary": summary,
                "engine_options": engine_options,
                "selected_engine": selected_engine,
                "allow_missing": allow_missing,
                "preflight_requested": preflight_requested,
                "preflight_error": preflight_error,
                "preflight_report": preflight_report,
            },
        )

    @router.get("/advanced", response_class=HTMLResponse, include_in_schema=False)
    def advanced_page(request: Request, session: WebSession = reads_capabilities) -> Response:
        """Advanced mode (WEB-7): a dense hub of expert tools on the same gated backend.

        Each entry links to an endpoint that is already scope-gated server-side; this page
        only reflects which ones the current identity may reach (so an operator sees what is
        available and what scope a locked tool needs). It holds no security logic of its own —
        following a link to a tool the identity lacks still returns 403 from that endpoint.
        """
        groups = [
            {
                "name": name,
                "tools": [
                    {
                        "label": label,
                        "href": href,
                        "scope": scope,
                        "description": description,
                        "accessible": scope in session.scopes,
                    }
                    for (label, href, scope, description) in tools
                ],
            }
            for (name, tools) in _ADVANCED_TOOLS
        ]
        return web.page(request, "advanced.html", {"groups": groups})
