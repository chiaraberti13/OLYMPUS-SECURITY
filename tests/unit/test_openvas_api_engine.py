"""Offline tests for the OpenVAS (openvasd) API engine (TOOLS-2).

A fake ``openvasd`` daemon (implementing the header/POST-capable ``HttpRequester``)
stands in for the real service, so the scope-safe spine, the real create/start/
poll/results lifecycle and the result->Finding mapping are exercised with no
network and no GVM stack. The result payload fixture is taken verbatim from the
upstream OpenAPI spec's own recorded example (greenbone/openvas-scanner
``rust/api/components/examples/results.yml``), so the parser is tested against the
real result grammar. The live run against a real GVM stack + NVT feed is tracked
under TOOLS-3/QA-3.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from olympus.core.enums import Severity, Source
from olympus.core.execution import CancellationRequested
from olympus.themis.api_engines import ApiEngineRequest, get_api_engine
from olympus.themis.api_engines.openvas import OpenvasScanEngine
from olympus.themis.api_engines.ports import ApiEngineUnavailable, HttpResponse
from olympus.themis.api_engines.registry import api_engine_names
from olympus.themis.base import NotAuthorizedError
from olympus.themis.scope import OutOfScopeError
from olympus.themis.states import ExecutionState

pytestmark = pytest.mark.unit

_RESULTS = json.loads(
    (
        Path(__file__).resolve().parents[1] / "fixtures/themis/api_engines/openvas-results.json"
    ).read_text(encoding="utf-8")
)


class FakeOpenvasd:
    """In-memory openvasd answering by (method, path); records the calls made."""

    def __init__(
        self,
        results: dict[str, object],
        *,
        ready_status: int = 200,
        statuses: list[str] | None = None,
    ) -> None:
        self._results = results
        self._ready_status = ready_status
        self._statuses = list(statuses or ["running", "succeeded"])
        self.calls: list[tuple[str, str]] = []

    def get(self, url: str, *, timeout: float, max_bytes: int) -> HttpResponse:
        return self.send("GET", url, headers={}, body=None, timeout=timeout, max_bytes=max_bytes)

    def send(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str],
        body: bytes | None,
        timeout: float,
        max_bytes: int,
    ) -> HttpResponse:
        path = url.split("://", 1)[-1].split("/", 1)[-1]
        path = "/" + path if not path.startswith("/") else path
        self.calls.append((method, path))
        if path == "/health/ready":
            return HttpResponse(
                self._ready_status, "", {"api-version": "1.0", "feed-version": "20231201"}
            )
        if method == "POST" and path == "/scans":
            return HttpResponse(201, json.dumps("scan-abc-123"))
        if method == "POST" and path.startswith("/scans/"):
            return HttpResponse(204, "")
        if path.endswith("/status"):
            phase = self._statuses.pop(0) if len(self._statuses) > 1 else self._statuses[0]
            return HttpResponse(200, json.dumps({"status": phase}))
        if path.endswith("/results"):
            return HttpResponse(200, json.dumps(self._results))
        return HttpResponse(200, "{}")


def _engine(results: dict[str, object] | None = None, **kwargs: object) -> OpenvasScanEngine:
    daemon = FakeOpenvasd(results if results is not None else _RESULTS, **kwargs)  # type: ignore[arg-type]
    engine = OpenvasScanEngine(daemon, sleep=lambda _s: None)  # type: ignore[arg-type]
    engine.resolve = lambda host: ("93.184.216.34",)  # a global address, in scope
    return engine


def _request(**overrides: object) -> ApiEngineRequest:
    base: dict[str, object] = {
        "scanner": "openvas",
        "target": "scan.lab",
        "target_kind": "host",
        "base_url": "http://openvasd:3000",
        "api_key": "secret-key",
        "allowed": ("scan.lab",),
        "authorized": True,
        "live_enabled": True,
    }
    base.update(overrides)
    return ApiEngineRequest(**base)  # type: ignore[arg-type]


def test_openvas_parser_maps_alarms_to_findings() -> None:
    result = _engine().run(_request())
    assert result.state is ExecutionState.LIVE
    # Only the two 'alarm' records become findings; log/error/host_* are skipped.
    assert len(result.findings) == 2
    oids = sorted(item for f in result.findings for item in f.evidence if item.startswith("oid="))
    assert oids == ["oid=1.3.6.1.4.1.25623.1.0.10330", "oid=1.3.6.1.4.1.25623.1.0.147696"]
    alarm = next(f for f in result.findings if "147696" in " ".join(f.evidence))
    assert alarm.severity is Severity.MEDIUM  # openvasd results carry no per-result CVSS
    assert alarm.source is Source.THEMIS
    assert any(e == "port=443" for e in alarm.evidence)
    assert "urn:oid:1.3.6.1.4.1.25623.1.0.147696" in alarm.references


def test_version_is_read_from_daemon_headers() -> None:
    result = _engine().run(_request())
    assert result.version is not None
    assert "openvasd" in result.version and "api=1.0" in result.version


def test_lifecycle_creates_starts_polls_and_reads_results() -> None:
    engine = _engine()
    engine.run(_request())
    daemon = engine._requester
    assert isinstance(daemon, FakeOpenvasd)
    methods_paths = daemon.calls
    assert ("POST", "/scans") in methods_paths
    assert ("POST", "/scans/scan-abc-123") in methods_paths  # start action
    assert ("GET", "/scans/scan-abc-123/status") in methods_paths
    assert ("GET", "/scans/scan-abc-123/results") in methods_paths
    # status was polled more than once (running -> succeeded).
    assert sum(1 for m, p in methods_paths if p.endswith("/status")) >= 2


def test_unreachable_daemon_is_unavailable_not_fabricated() -> None:
    result = _engine(ready_status=503).run(_request())
    assert result.state is ExecutionState.UNAVAILABLE
    assert not result.findings
    assert result.dependency is not None


def test_connection_error_is_unavailable() -> None:
    class Dead:
        def get(self, url: str, *, timeout: float, max_bytes: int) -> HttpResponse:
            raise ApiEngineUnavailable("connection refused")

        def send(self, *a: object, **k: object) -> HttpResponse:
            raise ApiEngineUnavailable("connection refused")

    engine = OpenvasScanEngine(Dead(), sleep=lambda _s: None)  # type: ignore[arg-type]
    engine.resolve = lambda host: ("93.184.216.34",)
    result = engine.run(_request())
    assert result.state is ExecutionState.UNAVAILABLE


def test_failed_scan_status_is_a_failed_result() -> None:
    result = _engine(statuses=["failed"]).run(_request())
    assert result.state is ExecutionState.FAILED
    assert "failed" in (result.error or "")


def test_malformed_results_fail_cleanly() -> None:
    result = _engine(results={"items": "not-a-list"}).run(_request())  # type: ignore[dict-item]
    assert result.state is ExecutionState.FAILED


def test_unauthorized_request_is_refused() -> None:
    with pytest.raises(NotAuthorizedError):
        _engine().run(_request(authorized=False))


def test_live_disabled_yields_disabled_state() -> None:
    result = _engine().run(_request(live_enabled=False))
    assert result.state is ExecutionState.DISABLED
    assert not result.findings


def test_simulate_contacts_no_daemon() -> None:
    engine = _engine()
    result = engine.run(_request(simulate=True))
    assert result.state is ExecutionState.SIMULATION
    assert "[SIMULATION]" in result.findings[0].title
    daemon = engine._requester
    assert isinstance(daemon, FakeOpenvasd)
    assert daemon.calls == []


def test_out_of_scope_target_is_blocked_before_any_call() -> None:
    engine = _engine()
    with pytest.raises(OutOfScopeError):
        engine.run(_request(target="evil.example", allowed=("scan.lab",)))
    daemon = engine._requester
    assert isinstance(daemon, FakeOpenvasd)
    assert daemon.calls == []


def test_finding_cap_is_enforced() -> None:
    result = _engine().run(_request(max_findings=1))
    assert result.state is ExecutionState.FAILED
    assert "finding limit" in (result.error or "")


def test_cancellation_is_observed_during_polling() -> None:
    class Cancelled:
        def is_cancelled(self) -> bool:
            return True

    with pytest.raises(CancellationRequested):
        _engine().run(_request(cancellation=Cancelled()))


def test_api_key_never_leaks_into_the_result_document() -> None:
    result = _engine().run(_request())
    assert "secret-key" not in json.dumps(result.to_dict())


def test_registry_lists_openvas_and_builds_it() -> None:
    assert "openvas" in api_engine_names()
    assert isinstance(get_api_engine("openvas"), OpenvasScanEngine)
