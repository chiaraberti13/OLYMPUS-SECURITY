"""OWASP ZAP API engine: drive the ZAP daemon over its REST API.

Olympus speaks the contract the ZAP manifest declares — ``THEMIS_ZAP_URL`` and
``THEMIS_ZAP_API_KEY`` — spiders the authorized target, drains the passive queue,
optionally runs a bounded active scan, then maps ZAP alerts onto the shared
:class:`~olympus.core.models.Finding` contract. The target is validated against
scope *before* ZAP is ever asked to fetch it (see :class:`ApiScanEngine`), so the
daemon is never pointed off-scope.

ZAP REST API: https://www.zaproxy.org/docs/api/
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable
from typing import Any
from urllib.parse import urlencode

from olympus.core.enums import Source
from olympus.core.execution import CancellationRequested, redact_url
from olympus.core.models import Finding
from olympus.themis.api_engines.engine import (
    ApiScanEngine,
    confidence_from_label,
    severity_from_label,
)
from olympus.themis.api_engines.ports import ApiEngineError, ApiEngineRequest, ApiEngineUnavailable
from olympus.themis.base import check_json_depth

#: Seconds between scan-status polls. Injectable sleep keeps tests instant.
_POLL_INTERVAL = 3.0
#: Bound on any single text field copied out of a ZAP alert into a Finding.
_FIELD_LIMIT = 2_000


class ZapScanEngine(ApiScanEngine):
    """Drive OWASP ZAP in daemon mode through its REST API."""

    name = "zap"

    def detect_version(self, request: ApiEngineRequest, *, timeout: float) -> str:
        data = self._api(request, "/JSON/core/view/version/", timeout=timeout)
        version = data.get("version")
        if not isinstance(version, str) or not version:
            # The host answered but not like a ZAP daemon; treat it as unreachable
            # so the run is UNAVAILABLE, never a fabricated empty "live" scan.
            raise ApiEngineUnavailable("endpoint did not return a ZAP version")
        return version

    def _scan(
        self, request: ApiEngineRequest, host: str, *, deadline: Callable[[], float]
    ) -> tuple[list[Finding], str]:
        target = request.target
        # Spider learns the site; passive rules fire as it crawls.
        spider_id = str(
            self._api(request, "/JSON/spider/action/scan/", {"url": target}, deadline=deadline)[
                "scan"
            ]
        )
        self._await(
            request, "/JSON/spider/view/status/", "status", "100", deadline, {"scanId": spider_id}
        )
        self._await(request, "/JSON/pscan/view/recordsToScan/", "recordsToScan", "0", deadline, {})
        if request.active_scan:
            # Active scanning sends attack payloads; it only ever reaches the
            # already scope-validated target.
            ascan_id = str(
                self._api(
                    request,
                    "/JSON/ascan/action/scan/",
                    {"url": target, "recurse": "true"},
                    deadline=deadline,
                )["scan"]
            )
            self._await(
                request, "/JSON/ascan/view/status/", "status", "100", deadline, {"scanId": ascan_id}
            )

        raw = self._api(request, "/JSON/core/view/alerts/", {"baseurl": target}, deadline=deadline)
        alerts = raw.get("alerts")
        if not isinstance(alerts, list):
            raise ApiEngineError("ZAP alerts response was not a list")
        asset_id = self.asset_id(host)
        findings: list[Finding] = []
        risk_counts: Counter[str] = Counter()
        for alert in alerts:
            if not isinstance(alert, dict):
                continue
            finding = self._finding_from_alert(alert, asset_id)
            risk_counts[str(alert.get("risk", "")).casefold() or "unknown"] += 1
            self.add_finding(findings, finding, request)
        summary = {
            "engine": "zap",
            "target": redact_url(target),
            "alert_count": len(findings),
            "by_risk": dict(sorted(risk_counts.items())),
            "names": sorted({f.title for f in findings}),
            "active_scan": request.active_scan,
        }
        return findings, json.dumps(summary, sort_keys=True)

    # --- helpers ---------------------------------------------------------------

    def _finding_from_alert(self, alert: dict[str, Any], asset_id: str) -> Finding:
        name = self._text(alert.get("alert") or alert.get("name") or "ZAP alert", 300)
        url = self._text(alert.get("url", ""), 1_024)
        evidence = [f"risk={self._text(alert.get('risk', ''), 32)}"]
        if url:
            evidence.append(f"url={redact_url(url)}")
        for key in ("method", "param", "attack", "evidence"):
            value = self._text(alert.get(key, ""), 500)
            if value:
                evidence.append(f"{key}={value}")
        cwe = self._cwe(alert.get("cweid"))
        references = [
            self._text(line, 500)
            for line in str(alert.get("reference", "")).splitlines()
            if line.strip()
        ][:20]
        confidence = confidence_from_label(str(alert.get("confidence", "")))
        return Finding(
            asset_id=asset_id,
            source=Source.THEMIS,
            title=f"ZAP: {name}",
            description=self._text(alert.get("description", ""), _FIELD_LIMIT),
            severity=severity_from_label(str(alert.get("risk", ""))),
            confidence=confidence,
            cwe=cwe,
            evidence=evidence,
            remediation=self._text(alert.get("solution", ""), _FIELD_LIMIT),
            references=references,
            tags=["zap"],
        )

    @staticmethod
    def _text(value: object, limit: int) -> str:
        text = str(value).replace("\x00", "").strip()
        return text[:limit]

    @staticmethod
    def _cwe(value: object) -> list[str]:
        try:
            number = int(str(value))
        except (TypeError, ValueError):
            return []
        return [f"CWE-{number}"] if number > 0 else []

    def _url(self, request: ApiEngineRequest, path: str, params: dict[str, str]) -> str:
        query = urlencode({"apikey": request.api_key, **params})
        return f"{request.base_url.rstrip('/')}{path}?{query}"

    def _api(
        self,
        request: ApiEngineRequest,
        path: str,
        params: dict[str, str] | None = None,
        *,
        timeout: float | None = None,
        deadline: Callable[[], float] | None = None,
    ) -> dict[str, Any]:
        if timeout is not None:
            budget = timeout
        elif deadline is not None:
            budget = min(request.timeout_seconds, deadline())
        else:
            budget = request.timeout_seconds
        response = self._transport.get(
            self._url(request, path, params or {}),
            timeout=budget,
            max_bytes=request.max_response_bytes,
        )
        if response.status not in (0, 200):
            raise ApiEngineError(f"ZAP API {path} returned HTTP {response.status}")
        check_json_depth(response.body, scanner="zap")
        try:
            data = json.loads(response.body)
        except json.JSONDecodeError as exc:
            raise ApiEngineError(f"ZAP API {path} returned invalid JSON: {exc}") from exc
        if not isinstance(data, dict):
            raise ApiEngineError(f"ZAP API {path} did not return a JSON object")
        return data

    def _await(
        self,
        request: ApiEngineRequest,
        path: str,
        field: str,
        want: str,
        deadline: Callable[[], float],
        params: dict[str, str],
    ) -> None:
        while True:
            if request.cancellation.is_cancelled():
                raise CancellationRequested("operation cancelled")
            deadline()  # raises TimeoutError once the overall deadline is spent
            value = str(self._api(request, path, params, deadline=deadline).get(field, ""))
            if value == want or (want == "0" and value.isdigit() and int(value) == 0):
                return
            self._sleep(_POLL_INTERVAL)


__all__ = ["ZapScanEngine"]
