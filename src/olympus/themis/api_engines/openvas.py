"""OpenVAS API engine: drive the Greenbone ``openvasd`` daemon over its REST API.

Olympus speaks the contract the OpenVAS manifest declares — ``THEMIS_OPENVAS_URL``
and ``THEMIS_OPENVAS_API_KEY`` — authenticating every request with the
``X-API-KEY`` header the ``openvasd`` OpenAPI spec requires. The scan lifecycle is
the real one documented by that spec: ``POST /scans`` creates a scan (the body is
``{"target": {"hosts": [...]}, "vts": [...]}`` and the response is the scan-id
string), ``POST /scans/{id}`` with ``{"action": "start"}`` starts it,
``GET /scans/{id}/status`` is polled until a terminal phase
(``succeeded``/``stopped``/``failed``), and ``GET /scans/{id}/results`` returns
``{"items": [...]}``. The target is validated against scope *before* the daemon is
ever asked to scan it (see :class:`ApiScanEngine`), so ``openvasd`` is never
pointed off-scope.

openvasd result objects carry ``type`` (``alarm``/``log``/``error``/
``host_start``/``host_stop``/``host_detail``), ``oid`` (the VT identifier),
``ip_address``, ``hostname``, ``port`` and ``protocol`` — but **no per-result
CVSS/severity** (severity lives in the VT feed metadata, not in the result). So
each ``alarm`` becomes one finding at a deliberately conservative default
severity, with the VT ``oid`` recorded as evidence; non-``alarm`` records are not
vulnerabilities and are summarised, never promoted to findings.

Grammar grounded in the upstream OpenAPI spec (greenbone/openvas-scanner,
``rust/api/``). Live promotion needs a real Greenbone GVM stack + NVT feed and is
tracked under TOOLS-3/QA-3; this engine is offline-tested on the spec's own
recorded example payloads.

openvasd API: https://greenbone.github.io/scanner-api/
"""

from __future__ import annotations

import json
import time
from collections import Counter
from collections.abc import Callable

from olympus.core.enums import Severity, Source
from olympus.core.execution import CancellationRequested, redact_text
from olympus.core.models import Finding
from olympus.themis.api_engines.engine import ApiScanEngine
from olympus.themis.api_engines.ports import (
    ApiEngineError,
    ApiEngineRequest,
    ApiEngineUnavailable,
    HttpRequester,
    HttpResponse,
)
from olympus.themis.base import check_json_depth

#: Seconds between scan-status polls. Injectable sleep keeps tests instant.
_POLL_INTERVAL = 5.0
#: Bound on any single text field copied out of a result into a Finding.
_FIELD_LIMIT = 2_000
#: Terminal scan phases from the openvasd status enum.
_TERMINAL = {"succeeded", "stopped", "failed"}
#: openvasd has no per-result CVSS; an alarm is a real finding but its severity
#: lives in the VT feed, so we report a conservative default and record the OID.
_ALARM_SEVERITY = Severity.MEDIUM


class OpenvasScanEngine(ApiScanEngine):
    """Drive Greenbone ``openvasd`` through its REST API."""

    name = "openvas"

    def __init__(
        self,
        transport: HttpRequester,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        super().__init__(transport, clock=clock, sleep=sleep)
        #: Narrower, header/POST-capable view of the same transport.
        self._requester = transport

    def detect_version(self, request: ApiEngineRequest, *, timeout: float) -> str:
        response = self._send(request, "GET", "/health/ready", timeout=timeout)
        if response.status != 200:
            # The host answered but not like a ready openvasd daemon; treat it as
            # unreachable so the run is UNAVAILABLE, never a fabricated empty scan.
            raise ApiEngineUnavailable(f"openvasd /health/ready returned HTTP {response.status}")
        api_version = response.headers.get("api-version", "")
        feed_version = response.headers.get("feed-version", "")
        parts = ["openvasd"]
        if api_version:
            parts.append(f"api={api_version}")
        if feed_version:
            parts.append(f"feed={feed_version}")
        return " ".join(parts)

    def _scan(
        self, request: ApiEngineRequest, host: str, *, deadline: Callable[[], float]
    ) -> tuple[list[Finding], str]:
        scan_id = self._create_scan(request, host, deadline=deadline)
        self._action(request, scan_id, "start", deadline=deadline)
        status = self._await_terminal(request, scan_id, deadline=deadline)
        if status == "failed":
            raise ApiEngineError(f"openvasd reported the scan as failed (id={scan_id[:64]})")
        items = self._results(request, scan_id, deadline=deadline)
        return self._findings_from_items(items, host, request, scan_id, status)

    # --- lifecycle steps -------------------------------------------------------

    def _create_scan(
        self, request: ApiEngineRequest, host: str, *, deadline: Callable[[], float]
    ) -> str:
        # VT selection is a live/lab concern (it needs the NVT feed); the request
        # body is the real spec shape, with the validated host as the only target.
        body = {"target": {"hosts": [host]}, "vts": []}
        response = self._send(
            request, "POST", "/scans", body=body, deadline=deadline, expected=(201,)
        )
        check_json_depth(response.body, scanner="openvas")
        try:
            scan_id = json.loads(response.body)
        except json.JSONDecodeError as exc:
            raise ApiEngineError(f"openvasd POST /scans returned invalid JSON: {exc}") from exc
        if not isinstance(scan_id, str) or not scan_id:
            raise ApiEngineError("openvasd POST /scans did not return a scan-id string")
        return scan_id

    def _action(
        self, request: ApiEngineRequest, scan_id: str, action: str, *, deadline: Callable[[], float]
    ) -> None:
        self._send(
            request,
            "POST",
            f"/scans/{scan_id}",
            body={"action": action},
            deadline=deadline,
            expected=(200, 202, 204),
        )

    def _await_terminal(
        self, request: ApiEngineRequest, scan_id: str, *, deadline: Callable[[], float]
    ) -> str:
        while True:
            if request.cancellation.is_cancelled():
                raise CancellationRequested("operation cancelled")
            deadline()  # raises TimeoutError once the overall deadline is spent
            data = self._json(request, "GET", f"/scans/{scan_id}/status", deadline=deadline)
            status = str(data.get("status", ""))
            if status in _TERMINAL:
                return status
            self._sleep(_POLL_INTERVAL)

    def _results(
        self, request: ApiEngineRequest, scan_id: str, *, deadline: Callable[[], float]
    ) -> list[object]:
        data = self._json(request, "GET", f"/scans/{scan_id}/results", deadline=deadline)
        items = data.get("items")
        if not isinstance(items, list):
            raise ApiEngineError("openvasd results response had no 'items' list")
        return items

    # --- parsing ---------------------------------------------------------------

    def _findings_from_items(
        self,
        items: list[object],
        host: str,
        request: ApiEngineRequest,
        scan_id: str,
        status: str,
    ) -> tuple[list[Finding], str]:
        asset_id = self.asset_id(host)
        findings: list[Finding] = []
        by_type: Counter[str] = Counter()
        for item in items:
            if not isinstance(item, dict):
                continue
            kind = str(item.get("type", ""))
            by_type[kind or "unknown"] += 1
            if kind != "alarm":
                continue  # only alarms are vulnerabilities; the rest are operational
            self.add_finding(findings, self._finding_from_alarm(item, asset_id), request)
        summary = {
            "engine": "openvas",
            "scan_id": scan_id[:64],
            "status": status,
            "result_count": sum(by_type.values()),
            "alarm_count": len(findings),
            "by_type": dict(sorted(by_type.items())),
        }
        return findings, json.dumps(summary, sort_keys=True)

    def _finding_from_alarm(self, item: dict[str, object], asset_id: str) -> Finding:
        oid = self._text(item.get("oid", ""), 128)
        message = self._text(item.get("message", ""), _FIELD_LIMIT)
        port = self._text(item.get("port", ""), 32)
        protocol = self._text(item.get("protocol", ""), 16)
        ip_address = self._text(item.get("ip_address", ""), 64)
        title = f"OpenVAS VT {oid}" if oid else "OpenVAS alarm"
        evidence = [f"oid={oid}", "tool=openvas"]
        if ip_address:
            evidence.append(f"ip={ip_address}")
        if port:
            evidence.append(f"port={port}")
        if protocol:
            evidence.append(f"protocol={protocol}")
        return Finding(
            asset_id=asset_id,
            source=Source.THEMIS,
            title=title,
            description=message
            or "OpenVAS raised an alarm for this VT; consult the VT feed for severity and detail.",
            severity=_ALARM_SEVERITY,
            evidence=evidence,
            references=[f"urn:oid:{oid}"] if oid else [],
            tags=["openvas"],
        )

    # --- transport helpers -----------------------------------------------------

    @staticmethod
    def _text(value: object, limit: int) -> str:
        return str(value).replace("\x00", "").strip()[:limit]

    def _headers(self, request: ApiEngineRequest, *, body: bool) -> dict[str, str]:
        headers = {"X-API-KEY": request.api_key, "Accept": "application/json"}
        if body:
            headers["Content-Type"] = "application/json"
        return headers

    def _send(
        self,
        request: ApiEngineRequest,
        method: str,
        path: str,
        *,
        body: object | None = None,
        timeout: float | None = None,
        deadline: Callable[[], float] | None = None,
        expected: tuple[int, ...] = (200,),
    ) -> HttpResponse:
        if timeout is not None:
            budget = timeout
        elif deadline is not None:
            budget = min(request.timeout_seconds, deadline())
        else:
            budget = request.timeout_seconds
        encoded = json.dumps(body).encode("utf-8") if body is not None else None
        url = f"{request.base_url.rstrip('/')}{path}"
        response = self._requester.send(
            method,
            url,
            headers=self._headers(request, body=encoded is not None),
            body=encoded,
            timeout=budget,
            max_bytes=request.max_response_bytes,
        )
        if method == "GET" and path == "/health/ready":
            return response  # caller classifies the status itself
        if response.status not in expected:
            raise ApiEngineError(
                f"openvasd {method} {path} returned HTTP {response.status} "
                f"(expected {', '.join(map(str, expected))}): {redact_text(response.body)[:200]}"
            )
        return response

    def _json(
        self,
        request: ApiEngineRequest,
        method: str,
        path: str,
        *,
        deadline: Callable[[], float] | None = None,
    ) -> dict[str, object]:
        response = self._send(request, method, path, deadline=deadline)
        check_json_depth(response.body, scanner="openvas")
        try:
            data = json.loads(response.body)
        except json.JSONDecodeError as exc:
            raise ApiEngineError(f"openvasd {method} {path} returned invalid JSON: {exc}") from exc
        if not isinstance(data, dict):
            raise ApiEngineError(f"openvasd {method} {path} did not return a JSON object")
        return data


__all__ = ["OpenvasScanEngine"]
