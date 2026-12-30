"""Unit tests for the API/daemon engine subsystem and the ZAP engine.

Everything here is offline: a fake :class:`HttpTransport` stands in for the ZAP
daemon, so the scope-safe execution spine, the alert->Finding mapping and the
registry are exercised with no network and no container. The live daemon run is
pinned separately by ``tests/unit/test_api_zap_lab.py``.
"""

from __future__ import annotations

import json

import pytest

from olympus.core.enums import Confidence, Severity, Source
from olympus.core.execution import CancellationRequested
from olympus.themis.api_engines import (
    ApiEngineNotAvailableError,
    ApiEngineRequest,
    ZapScanEngine,
    api_engine_names,
    confidence_from_label,
    get_api_engine,
    severity_from_label,
)
from olympus.themis.api_engines.ports import ApiEngineUnavailable, HttpResponse
from olympus.themis.base import NotAuthorizedError
from olympus.themis.scope import OutOfScopeError, SsrfBlockedError
from olympus.themis.states import ExecutionState

pytestmark = pytest.mark.unit

_XSS = {
    "alert": "Cross Site Scripting (Reflected)",
    "risk": "High",
    "confidence": "Medium",
    "url": "http://t.lab/search?q=x",
    "param": "q",
    "method": "GET",
    "cweid": "79",
    "description": "Reflected XSS",
    "solution": "Encode output",
    "reference": "https://owasp.org\nhttps://cwe.mitre.org",
}
_SQLI = {
    "alert": "SQL Injection",
    "risk": "High",
    "confidence": "High",
    "url": "http://t.lab/item?id=1",
    "param": "id",
    "cweid": "89",
    "description": "SQLi",
}


class FakeZap:
    """An in-memory ZAP daemon answering by API path; records the paths hit."""

    def __init__(self, alerts: list[dict[str, object]], *, version: str = "2.17.1") -> None:
        self._alerts = alerts
        self._version = version
        self.paths: list[str] = []

    def get(self, url: str, *, timeout: float, max_bytes: int) -> HttpResponse:
        path = url.split("?", 1)[0]
        self.paths.append(path)

        def ok(data: object) -> HttpResponse:
            return HttpResponse(200, json.dumps(data))

        if path.endswith("/core/view/version/"):
            return ok({"version": self._version} if self._version else {})
        if path.endswith("/spider/action/scan/"):
            return ok({"scan": "0"})
        if path.endswith("/spider/view/status/"):
            return ok({"status": "100"})
        if path.endswith("/pscan/view/recordsToScan/"):
            return ok({"recordsToScan": "0"})
        if path.endswith("/ascan/action/scan/"):
            return ok({"scan": "1"})
        if path.endswith("/ascan/view/status/"):
            return ok({"status": "100"})
        if path.endswith("/core/view/alerts/"):
            return ok({"alerts": self._alerts})
        return ok({})


def _engine(alerts: list[dict[str, object]], **kwargs: object) -> ZapScanEngine:
    engine = ZapScanEngine(FakeZap(alerts, **kwargs), sleep=lambda _s: None)  # type: ignore[arg-type]
    engine.resolve = lambda host: ("93.184.216.34",)  # a global address, in scope
    return engine


def _request(**overrides: object) -> ApiEngineRequest:
    base = {
        "scanner": "zap",
        "target": "http://t.lab/",
        "base_url": "http://zap:8090",
        "api_key": "secret-key",
        "allowed": ("t.lab",),
        "authorized": True,
        "live_enabled": True,
    }
    base.update(overrides)
    return ApiEngineRequest(**base)  # type: ignore[arg-type]


# --- request validation --------------------------------------------------------


@pytest.mark.parametrize(
    "field,value",
    [
        ("base_url", "ftp://zap:8090"),
        ("target", "has space"),
        ("api_key", ""),
        ("timeout_seconds", 0.0),
    ],
)
def test_request_rejects_invalid_fields(field: str, value: object) -> None:
    with pytest.raises(ValueError):
        _request(**{field: value})


# --- label mapping -------------------------------------------------------------


def test_severity_and_confidence_mapping() -> None:
    assert severity_from_label("High") is Severity.HIGH
    assert severity_from_label("Informational") is Severity.INFO
    assert severity_from_label("nonsense") is Severity.MEDIUM
    assert confidence_from_label("Confirmed") is Confidence.HIGH
    assert confidence_from_label("low") is Confidence.LOW
    assert confidence_from_label("??") is None


def test_zap_parser_maps_a_recorded_alert() -> None:
    """Pin the alert->Finding parser directly (the 'offline-tested' regression lock)."""
    from olympus.core.ids import new_id

    engine = _engine([])
    asset_id = new_id("asset")
    finding = engine._finding_from_alert(_XSS, asset_id)
    assert finding.title == "ZAP: Cross Site Scripting (Reflected)"
    assert finding.severity is Severity.HIGH
    assert finding.confidence is Confidence.MEDIUM
    assert finding.cwe == ["CWE-79"]
    assert finding.source is Source.THEMIS
    assert finding.references == ["https://owasp.org", "https://cwe.mitre.org"]
    assert any(item.startswith("url=") for item in finding.evidence)


# --- the execution spine -------------------------------------------------------


def test_live_scan_maps_alerts_to_findings() -> None:
    engine = _engine([_XSS, _SQLI])
    result = engine.run(_request())
    assert result.state is ExecutionState.LIVE
    assert result.version == "2.17.1"
    titles = sorted(f.title for f in result.findings)
    assert titles == ["ZAP: Cross Site Scripting (Reflected)", "ZAP: SQL Injection"]
    xss = next(f for f in result.findings if "Cross Site" in f.title)
    assert xss.severity is Severity.HIGH
    assert xss.confidence is Confidence.MEDIUM
    assert xss.cwe == ["CWE-79"]
    assert xss.source is Source.THEMIS
    assert xss.references == ["https://owasp.org", "https://cwe.mitre.org"]
    assert any(item.startswith("url=") for item in xss.evidence)


def test_live_result_serialises_to_a_themis_document() -> None:
    result = _engine([_XSS]).run(_request())
    document = result.to_document()
    assert document.real_execution is True
    assert document.finding_count == 1
    assert document.scanner == "zap"


def test_no_active_scan_skips_the_active_scan_endpoints() -> None:
    engine = _engine([_XSS])
    engine.run(_request(active_scan=False))
    transport = engine._transport
    assert isinstance(transport, FakeZap)
    assert not any("/ascan/" in path for path in transport.paths)


def test_active_scan_hits_the_active_scan_endpoints() -> None:
    engine = _engine([_XSS])
    engine.run(_request(active_scan=True))
    transport = engine._transport
    assert isinstance(transport, FakeZap)
    assert any(path.endswith("/ascan/action/scan/") for path in transport.paths)


def test_unauthorized_request_is_refused() -> None:
    with pytest.raises(NotAuthorizedError):
        _engine([_XSS]).run(_request(authorized=False))


def test_live_disabled_yields_disabled_state() -> None:
    result = _engine([_XSS]).run(_request(live_enabled=False))
    assert result.state is ExecutionState.DISABLED
    assert not result.findings


def test_simulate_is_clearly_labelled_and_contacts_no_daemon() -> None:
    engine = _engine([_XSS])
    result = engine.run(_request(simulate=True))
    assert result.state is ExecutionState.SIMULATION
    assert "[SIMULATION]" in result.findings[0].title
    assert isinstance(engine._transport, FakeZap)
    assert engine._transport.paths == []  # no API call at all


def test_unreachable_daemon_is_unavailable_not_fabricated() -> None:
    class Dead:
        def get(self, url: str, *, timeout: float, max_bytes: int) -> HttpResponse:
            raise ApiEngineUnavailable("connection refused")

    engine = ZapScanEngine(Dead(), sleep=lambda _s: None)
    engine.resolve = lambda host: ("93.184.216.34",)
    result = engine.run(_request())
    assert result.state is ExecutionState.UNAVAILABLE
    assert not result.findings
    assert result.dependency is not None


def test_out_of_scope_target_is_blocked_before_any_call() -> None:
    engine = _engine([_XSS])
    with pytest.raises(OutOfScopeError):
        engine.run(_request(target="http://evil.example/", allowed=("t.lab",)))
    assert isinstance(engine._transport, FakeZap)
    assert engine._transport.paths == []


def test_private_resolution_is_ssrf_blocked() -> None:
    engine = _engine([_XSS])
    engine.resolve = lambda host: ("127.0.0.1",)  # non-global, not in any allowed CIDR
    with pytest.raises(SsrfBlockedError):
        engine.run(_request())


def test_finding_cap_is_enforced() -> None:
    result = _engine([_XSS, _SQLI]).run(_request(max_findings=1))
    assert result.state is ExecutionState.FAILED
    assert "finding limit" in (result.error or "")


def test_malformed_alerts_response_fails_cleanly() -> None:
    class Bad(FakeZap):
        def get(self, url: str, *, timeout: float, max_bytes: int) -> HttpResponse:
            if url.split("?", 1)[0].endswith("/core/view/alerts/"):
                return HttpResponse(200, json.dumps({"alerts": "not-a-list"}))
            return super().get(url, timeout=timeout, max_bytes=max_bytes)

    engine = ZapScanEngine(Bad([]), sleep=lambda _s: None)
    engine.resolve = lambda host: ("93.184.216.34",)
    result = engine.run(_request())
    assert result.state is ExecutionState.FAILED


def test_api_key_never_leaks_into_evidence_or_error() -> None:
    result = _engine([_XSS, _SQLI]).run(_request())
    blob = json.dumps(result.to_dict())
    assert "secret-key" not in blob


def test_cancellation_is_observed_during_polling() -> None:
    class Cancelled:
        def is_cancelled(self) -> bool:
            return True

    with pytest.raises(CancellationRequested):
        _engine([_XSS]).run(_request(cancellation=Cancelled()))


# --- registry ------------------------------------------------------------------


def test_registry_lists_only_implemented_engines() -> None:
    assert api_engine_names() == ["openvas", "zap"]


def test_get_api_engine_builds_zap() -> None:
    assert isinstance(get_api_engine("zap"), ZapScanEngine)


def test_declared_but_unimplemented_engine_is_an_honest_error() -> None:
    with pytest.raises(ApiEngineNotAvailableError, match="not implemented"):
        get_api_engine("nessus")


def test_unknown_engine_is_rejected() -> None:
    with pytest.raises(ApiEngineNotAvailableError):
        get_api_engine("not-a-real-engine")


# --- committed live evidence ---------------------------------------------------


def test_committed_olympus_zap_result_is_signed_and_live() -> None:
    """Pin the signed result of the real ``olympus themis api-scan zap`` lab run."""
    from pathlib import Path

    from olympus.core.signing import verify

    directory = Path(__file__).resolve().parents[2] / "docs/verify/2026-12-28-api-zap-olympus"
    data = (directory / "olympus-zap-result.json").read_bytes()
    signature = (directory / "olympus-zap-result.json.sig").read_text(encoding="utf-8")
    public_pem = (directory / "evidence_pub.pem").read_text(encoding="utf-8")
    assert verify(data, signature, public_pem=public_pem) is True

    document = json.loads(data)
    assert document["schema_name"] == "olympus.themis-result"
    assert document["scanner"] == "zap"
    assert document["state"] == "live" and document["real_execution"] is True
    titles = " | ".join(f["title"] for f in document["findings"])
    assert "ZAP: Cross Site Scripting (Reflected)" in titles
    assert "ZAP: SQL Injection" in titles
    # The engine mapped ZAP risk onto the shared severity scale.
    assert {f["severity"] for f in document["findings"]} <= {
        "info",
        "low",
        "medium",
        "high",
        "critical",
    }
