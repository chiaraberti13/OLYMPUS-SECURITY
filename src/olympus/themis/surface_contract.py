"""The versioned description of what the API and the Web offer, read from the real routes.

``olympus.api-surface`` lists every operation of both interfaces: method, path, the scope it
requires and, for the API, the versioned contracts it accepts and returns. Each Web page that
does the same work as an API operation names it, so the two cannot drift apart unnoticed: the
binding is checked against the live routes, and both sides must require the same scope.

The committed copy is ``docs/api-surface.json``. Changing an operation changes that file,
which makes a change of the public surface visible in review.
"""

from __future__ import annotations

import json
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Literal

from fastapi import FastAPI
from fastapi.dependencies.models import Dependant
from fastapi.routing import APIRoute
from pydantic import BaseModel, ConfigDict

from olympus.core.models import OlympusModel

#: Web page -> the API operation that does the same work.
WEB_TO_API: dict[str, str] = {
    "POST /apollo/evaluate": "POST /api/v1/apollo/evaluate",
    "POST /argus/ct-subdomains": "POST /api/v1/argus/ct-subdomains",
    "POST /artemis/fingerprint": "POST /api/v1/artemis/fingerprint",
    "POST /athena/plan": "POST /api/v1/athena/plan",
    "GET /athena": "GET /api/v1/athena/profiles",
    "POST /correlations": "POST /api/v1/vulcan/correlate",
    "GET /engagements": "GET /api/v1/engagements",
    "GET /engagements/{engagement_id}": "GET /api/v1/engagements/{engagement_id}",
    "POST /explain": "POST /api/v1/vulcan/explain",
    "POST /helios/identify": "POST /api/v1/helios/identify-service",
    "POST /hermes/scan": "POST /api/v1/hermes/scan-text",
    "GET /jobs": "GET /api/v1/jobs",
    "POST /jobs": "POST /api/v1/jobs",
    "GET /jobs/{job_id}": "GET /api/v1/jobs/{job_id}",
    "POST /jobs/{job_id}/cancel": "POST /api/v1/jobs/{job_id}/cancel",
    "POST /metis/extract": "POST /api/v1/metis/extract",
    "POST /minerva/verify": "POST /api/v1/minerva/verify-ledger",
    "POST /proteus/validate": "POST /api/v1/proteus/validate-campaign",
    "GET /jobs/{job_id}/findings/{finding_id}": (
        "GET /api/v1/jobs/{job_id}/findings/{finding_id}/explanation"
    ),
    "GET /schedules": "GET /api/v1/schedules",
    "POST /schedules": "POST /api/v1/schedules",
    "GET /schedules/{schedule_id}": "GET /api/v1/schedules/{schedule_id}",
    "POST /schedules/{schedule_id}/delete": "DELETE /api/v1/schedules/{schedule_id}",
    "POST /schedules/{schedule_id}/pause": "POST /api/v1/schedules/{schedule_id}/pause",
    "POST /schedules/{schedule_id}/resume": "POST /api/v1/schedules/{schedule_id}/resume",
    "GET /tools": "GET /api/v1/capabilities",
}

#: Web pages with no API operation, and why. A new page must appear here or above.
WEB_ONLY: dict[str, str] = {
    "GET /": "dashboard over data that each area also offers on its own",
    "GET /advanced": "directory of pages",
    "GET /ai": "empty form",
    "POST /ai": "offline read-back of a recorded AI workflow; it stores nothing",
    "GET /apollo": "empty form",
    "POST /apollo/sigma-import": "offline Sigma-to-Apollo conversion; it stores nothing",
    "POST /apollo/honeytoken-gen": "offline honeytoken generation; it stores nothing",
    "POST /apollo/honeytoken-scan": "offline honeytoken log correlation; it stores nothing",
    "GET /argus": "empty form",
    "POST /argus/archive": "offline web-archive URL parsing; it stores nothing",
    "POST /argus/asn": "offline ASN/BGP parsing; it stores nothing",
    "POST /argus/breach": "offline breach-exposure parsing; it stores nothing",
    "POST /argus/device-exposure": "offline exposed-device analysis; it stores nothing",
    "POST /argus/graph-export": "offline deterministic graph conversion; it stores nothing",
    "POST /argus/metadata": "offline response-metadata parsing; it stores nothing",
    "POST /argus/reputation": "offline IP-reputation parsing; it stores nothing",
    "GET /artemis": "empty form",
    "POST /artemis/snapshot-gallery": "offline snapshot-gallery viewer; it stores nothing",
    "GET /assessments/new": "empty form",
    "GET /assessments/smart": "empty form",
    "GET /correlations": "empty form",
    "GET /explain": "empty form",
    "GET /helios": "empty form",
    "POST /helios/attack-paths": "offline AD attack-path analysis; it stores nothing",
    "GET /hermes": "empty form",
    "POST /hermes/exposure": "offline exposure analysis of recorded responses; it stores nothing",
    "GET /metis": "empty form",
    "POST /metis/screen": "offline sanctions screening; it stores nothing",
    "GET /minerva": "empty form",
    "GET /proteus": "empty form",
    "POST /assessments/preview": "summary before the job is sent; it stores nothing",
    "POST /assessments/smart/plan": "suggests engines; each job is then sent like any other",
    "GET /findings": "findings file of the operator, read on the server (planned: API-4)",
    "GET /findings/attack": "findings file of the operator, read on the server (planned: API-4)",
    "GET /findings/diff": "findings file of the operator, read on the server (planned: API-4)",
    "GET /findings/report": "findings file of the operator, read on the server (planned: API-4)",
    "GET /findings/{finding_id}": "findings file of the operator, read on the server "
    "(planned: API-4)",
    "POST /findings/{finding_id}/transition": "review recorded by a signed-in person",
    "GET /incidents": "incidents file of the operator, read on the server (planned: API-4)",
    "GET /jobs/{job_id}/events": "live progress of the page",
    "GET /jobs/{job_id}/report": "report for people; the API returns the findings as data",
    "GET /health": "liveness probe",
    "GET /login": "browser session",
    "POST /login": "browser session",
    "POST /logout": "browser session",
    "POST /language": "language of the browser",
}


class SurfaceOperation(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    method: str
    path: str
    #: Scope the identity must hold; ``None`` for the few operations open to anyone.
    scope: str | None
    request: str | None = None
    response: str | None = None
    #: Web only: the API operation that does the same work.
    api_operation: str | None = None

    @property
    def key(self) -> str:
        return f"{self.method} {self.path}"


class ApiSurface(OlympusModel):
    schema_name: Literal["olympus.api-surface"] = "olympus.api-surface"
    schema_version: Literal["1.0.0"] = "1.0.0"
    api: list[SurfaceOperation]
    web: list[SurfaceOperation]


def _scopes(dependant: Dependant) -> Iterator[str]:
    scope = getattr(dependant.call, "required_scope", None)
    if isinstance(scope, str):
        yield scope
    for inner in dependant.dependencies:
        yield from _scopes(inner)


def _contract(model: object) -> str | None:
    """``olympus.<name> <version>`` for a published contract, else the model's own name."""
    fields = getattr(model, "model_fields", None)
    if fields is None:
        return None
    name, version = (fields.get(item) for item in ("schema_name", "schema_version"))
    if name is not None and version is not None:
        return f"{name.default} {version.default}"
    return str(getattr(model, "__name__", None))


def operations(app: FastAPI) -> list[SurfaceOperation]:
    """Every operation the application really serves, in a stable order."""
    found: list[SurfaceOperation] = []
    for route in app.routes:
        if not isinstance(route, APIRoute):
            continue
        body = route.body_field
        for method in sorted((route.methods or set()) - {"HEAD"}):
            key = f"{method} {route.path}"
            found.append(
                SurfaceOperation(
                    method=method,
                    path=route.path,
                    scope=next(_scopes(route.dependant), None),
                    request=_contract(body.field_info.annotation) if body is not None else None,
                    response=_contract(route.response_model),
                    api_operation=None if route.path.startswith("/api/") else WEB_TO_API.get(key),
                )
            )
    return sorted(found, key=lambda item: (item.path, item.method))


def build_surface() -> ApiSurface:
    """Describe both applications, built on a throwaway store; nothing is executed."""
    from olympus.themis.api import ApiSettings, create_app
    from olympus.themis.web import create_web_app

    with tempfile.TemporaryDirectory(prefix="olympus-surface-") as temporary:
        root = Path(temporary)
        (root / "scopes").mkdir()
        settings = ApiSettings(
            database=root / "themis.sqlite3",
            scope_directory=root / "scopes",
            api_key="api-surface-description-key-32chars",
        )
        return ApiSurface(
            api=operations(create_app(settings)), web=operations(create_web_app(settings))
        )


def render_surface() -> str:
    return json.dumps(build_surface().model_dump(mode="json"), indent=2, sort_keys=True) + "\n"
