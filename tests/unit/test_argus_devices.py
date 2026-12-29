"""Scope-gated exposed-device enumeration (ROADMAP OSINT-7).

These tests exercise the pure, offline logic against recorded host-search
responses with an in-memory client double: the scope gate keeps only hosts in
authorized networks/domains, device content is never read, authorization is
required before any query, and a per-query failure is recorded, not fatal.
"""

from __future__ import annotations

import json

import pytest

from olympus.argus.devices import (
    DeviceScopeError,
    assess_devices,
    build_queries,
    load_scope,
    parse_host_search,
)
from olympus.core.enums import Severity, Source
from olympus.core.execution import AuthorizationRequiredError

_SCOPE_JSON = json.dumps({"networks": ["192.0.2.0/24"], "domains": ["acme.example"]})

_PAYLOAD = json.dumps(
    {
        "matches": [
            {
                "ip_str": "192.0.2.10",
                "port": 554,
                "transport": "tcp",
                "product": "Hikvision",
                "devicetype": "webcam",
                "hostnames": ["cam1.acme.example"],
                "data": "RTSP/1.0 200 OK SECRET-BANNER-CONTENT",
                "_shodan": {"module": "rtsp"},
            },
            {
                "ip_str": "198.51.100.5",
                "port": 80,
                "hostnames": ["unrelated.example"],
                "data": "third-party content",
            },
            {
                "ip_str": "203.0.113.9",
                "port": 8080,
                "hostnames": ["portal.acme.example"],
                "_shodan": {"module": "http"},
            },
        ]
    }
)


class _FakeSearch:
    def __init__(self, payload: str = _PAYLOAD) -> None:
        self.payload = payload
        self.queries: list[str] = []

    def search(self, query: str) -> str:
        self.queries.append(query)
        return self.payload


def test_scope_requires_a_target_and_normalizes() -> None:
    scope = load_scope(_SCOPE_JSON)
    assert build_queries(scope) == ["net:192.0.2.0/24", "hostname:acme.example"]
    with pytest.raises(DeviceScopeError, match="at least one"):
        load_scope(json.dumps({"networks": [], "domains": []}))
    with pytest.raises(DeviceScopeError, match="invalid network"):
        load_scope(json.dumps({"networks": ["not-a-cidr"]}))


def test_parse_is_scope_gated_by_network_and_domain() -> None:
    scope = load_scope(_SCOPE_JSON)
    devices = parse_host_search(scope, _PAYLOAD)
    addresses = {(d.ip, d.port) for d in devices}
    assert addresses == {("192.0.2.10", 554), ("203.0.113.9", 8080)}  # in by net / by domain
    # The third-party host is never reported.
    assert all(d.ip != "198.51.100.5" for d in devices)


def test_no_device_content_is_ever_read() -> None:
    scope = load_scope(_SCOPE_JSON)
    rendered = json.dumps([d.to_dict() for d in parse_host_search(scope, _PAYLOAD)])
    assert "SECRET-BANNER-CONTENT" not in rendered
    assert "third-party content" not in rendered


def test_risky_service_is_high_severity() -> None:
    scope = load_scope(_SCOPE_JSON)
    devices = {d.port: d for d in parse_host_search(scope, _PAYLOAD)}
    assert devices[554].severity is Severity.HIGH  # rtsp / 554
    assert devices[8080].severity is Severity.LOW


def test_assess_requires_authorization() -> None:
    scope = load_scope(_SCOPE_JSON)
    with pytest.raises(AuthorizationRequiredError):
        assess_devices(scope, client=_FakeSearch(), authorized=False)


def test_assess_dedupes_and_builds_findings() -> None:
    scope = load_scope(_SCOPE_JSON)
    search = _FakeSearch()
    run = assess_devices(scope, client=search, authorized=True)
    # Two queries both return the same payload; devices are de-duped by ip:port.
    assert search.queries == ["net:192.0.2.0/24", "hostname:acme.example"]
    assert run.total == 2
    assert run.risky == 1
    findings = run.findings(asset_id="ASSET-1", engagement_id="ENG-2026-00001")
    assert len(findings) == 2
    assert all(f.source is Source.ARGUS for f in findings)
    assert all("exposed-device" in f.tags for f in findings)
    assert "SECRET-BANNER-CONTENT" not in json.dumps([f.model_dump(mode="json") for f in findings])


def test_assess_records_query_failure() -> None:
    scope = load_scope(_SCOPE_JSON)

    class _Broken:
        def search(self, query: str) -> str:
            raise RuntimeError("provider down")

    run = assess_devices(scope, client=_Broken(), authorized=True)
    assert run.total == 0
    assert len(run.errors) == 2  # one per query
    assert "query failed" in run.errors[0][1]


def test_parse_rejects_malformed_payloads() -> None:
    scope = load_scope(_SCOPE_JSON)
    with pytest.raises(DeviceScopeError, match="valid JSON"):
        parse_host_search(scope, "{nope")
    with pytest.raises(DeviceScopeError, match="must be a JSON object"):
        parse_host_search(scope, "[]")
    with pytest.raises(DeviceScopeError, match="'matches' must be"):
        parse_host_search(scope, json.dumps({"matches": {}}))


def test_manifest_is_serializable_and_stable() -> None:
    scope = load_scope(_SCOPE_JSON)
    run = assess_devices(scope, client=_FakeSearch(), authorized=True)
    manifest = run.manifest()
    assert manifest["schema_name"] == "olympus.argus-device-exposure"
    assert manifest["devices_found"] == 2
    assert manifest["risky_devices"] == 1
    assert manifest["limitations"]
    assert json.loads(json.dumps(manifest))


def test_deeply_nested_host_search_is_rejected_before_decoding() -> None:
    # A depth-bomb must be rejected by the shared guard, never handed to the
    # recursive JSON decoder (RecursionError / stack abuse).
    scope = load_scope(_SCOPE_JSON)
    bomb = '{"matches":' + "[" * 400 + "]" * 400 + "}"
    with pytest.raises(DeviceScopeError, match="depth limit"):
        parse_host_search(scope, bomb)


def test_shodan_client_error_never_leaks_the_api_key() -> None:
    # A transport error whose message echoes the request URL would expose the
    # key (it travels in the query string); the adapter must sanitize it.
    from olympus.argus.devices import ShodanHostSearchClient

    fake_key = "aaaa-shodan-value-bbbb"

    class _LeakyHttp:
        def get(self, url: str, *, headers: dict[str, str] | None = None) -> object:
            raise RuntimeError(f"HTTP GET failed for {url}")  # url carries ?key=<secret>

    client = ShodanHostSearchClient(http=_LeakyHttp(), api_key=fake_key)
    with pytest.raises(DeviceScopeError) as caught:
        client.search("net:192.0.2.0/24")
    assert fake_key not in str(caught.value)
    # And the same holds once recorded by assess_devices into the run manifest.
    run = assess_devices(load_scope(_SCOPE_JSON), client=client, authorized=True)
    assert fake_key not in json.dumps(run.manifest())


# -- CLI --------------------------------------------------------------------- #

from pathlib import Path  # noqa: E402

from typer.testing import CliRunner  # noqa: E402

from olympus.cli import app  # noqa: E402

_runner = CliRunner()


def test_devices_cli_requires_authorization(tmp_path: Path) -> None:
    scope = tmp_path / "scope.json"
    scope.write_text(json.dumps({"networks": ["192.0.2.0/24"]}), encoding="utf-8")
    result = _runner.invoke(app, ["argus", "devices", "--scope", str(scope), "--api-key", "dummy"])
    assert result.exit_code == 4  # NOT_AUTHORIZED


def test_devices_cli_requires_api_key(tmp_path: Path) -> None:
    scope = tmp_path / "scope.json"
    scope.write_text(json.dumps({"networks": ["192.0.2.0/24"]}), encoding="utf-8")
    result = _runner.invoke(app, ["argus", "devices", "--scope", str(scope), "--i-am-authorized"])
    assert result.exit_code == 2  # USAGE


def test_devices_cli_rejects_empty_scope(tmp_path: Path) -> None:
    scope = tmp_path / "scope.json"
    scope.write_text(json.dumps({"networks": [], "domains": []}), encoding="utf-8")
    result = _runner.invoke(
        app, ["argus", "devices", "--scope", str(scope), "--i-am-authorized", "--api-key", "x"]
    )
    assert result.exit_code == 2  # USAGE
