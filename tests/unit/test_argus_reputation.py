"""Unit, contract, CLI and web-parity tests for Argus IP reputation (INTEL-1)."""

from __future__ import annotations

import json
import re
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from olympus.argus.reputation import (
    AbuseIpdbSource,
    Classification,
    GreyNoiseCommunitySource,
    ReputationCache,
    ReputationError,
    ReputationObservation,
    aggregate_verdict,
    build_reputation_findings,
    build_reputation_intel,
    enrich_ip,
    parse_abuseipdb,
    parse_greynoise_community,
)
from olympus.cli import app
from olympus.core.http import HttpRequestError, HttpResponse
from olympus.core.models import Asset, Finding
from olympus.themis.api import ApiSettings
from olympus.themis.identity import SCOPES
from olympus.themis.web import create_web_app

pytestmark = pytest.mark.unit
runner = CliRunner()

_IP = "192.0.2.10"
_GN_MAL = json.dumps(
    {"ip": _IP, "noise": True, "classification": "malicious", "last_seen": "2026-01-01"}
)
_GN_BENIGN = json.dumps({"ip": _IP, "noise": False, "classification": "benign"})
_ABUSE_MAL = json.dumps(
    {
        "data": {
            "ipAddress": _IP,
            "abuseConfidenceScore": 90,
            "totalReports": 42,
            "isWhitelisted": False,
        }
    }
)
_ABUSE_LOW = json.dumps({"data": {"ipAddress": _IP, "abuseConfidenceScore": 10, "totalReports": 1}})


# --- offline parsers --------------------------------------------------------- #


def test_parse_greynoise_classifications() -> None:
    assert parse_greynoise_community(_IP, _GN_MAL).classification is Classification.MALICIOUS
    assert parse_greynoise_community(_IP, _GN_BENIGN).classification is Classification.BENIGN
    noise = json.dumps({"ip": _IP, "noise": True, "classification": "unknown"})
    assert parse_greynoise_community(_IP, noise).classification is Classification.SUSPICIOUS


def test_parse_abuseipdb_score_bands_and_provenance() -> None:
    mal = parse_abuseipdb(_IP, _ABUSE_MAL)
    assert mal.classification is Classification.MALICIOUS
    assert mal.score == 90
    assert any("abuseConfidenceScore=90" in p for p in mal.provenance)
    assert parse_abuseipdb(_IP, _ABUSE_LOW).classification is Classification.UNKNOWN


def test_parsers_reject_bad_payloads() -> None:
    with pytest.raises(ReputationError):
        parse_greynoise_community(_IP, "not json")
    with pytest.raises(ReputationError):
        parse_greynoise_community(_IP, json.dumps([1, 2]))
    with pytest.raises(ReputationError):
        parse_abuseipdb(_IP, json.dumps({"no": "data"}))
    with pytest.raises(ReputationError):
        parse_greynoise_community("bad-ip", _GN_MAL)


# --- aggregation (observed vs hypothesis) ------------------------------------ #


def test_aggregate_takes_worst_and_marks_derived() -> None:
    obs = [parse_greynoise_community(_IP, _GN_BENIGN), parse_abuseipdb(_IP, _ABUSE_MAL)]
    verdict = aggregate_verdict(_IP, obs)
    assert verdict.classification is Classification.MALICIOUS  # worst wins
    assert verdict.derived is True
    assert all(o.to_dict()["observed"] is True for o in verdict.observations)


# --- injectable sources + cache ---------------------------------------------- #


class _FakeHttp:
    def __init__(self, status: int = 200, body: str = _GN_MAL, raise_error: bool = False) -> None:
        self._status = status
        self._body = body
        self._raise = raise_error
        self.calls = 0

    def get(self, url: str, *, headers: dict[str, str] | None = None) -> HttpResponse:
        self.calls += 1
        if self._raise:
            raise HttpRequestError("unreachable")
        return HttpResponse(status_code=self._status, body=self._body)


def test_greynoise_source_404_is_unknown_and_errors_map() -> None:
    assert (
        GreyNoiseCommunitySource(_FakeHttp(status=404)).lookup(_IP).classification
        is Classification.UNKNOWN
    )
    with pytest.raises(ReputationError):
        GreyNoiseCommunitySource(_FakeHttp(status=500)).lookup(_IP)
    with pytest.raises(ReputationError):
        AbuseIpdbSource(_FakeHttp(raise_error=True)).lookup(_IP)


def test_cache_prevents_repeat_lookups() -> None:
    http = _FakeHttp()
    source = GreyNoiseCommunitySource(http)
    cache = ReputationCache(ttl_seconds=1000.0, clock=lambda: 0.0)
    enrich_ip(_IP, [source], cache=cache)
    enrich_ip(_IP, [source], cache=cache)
    assert http.calls == 1  # second enrich served from cache


def test_cache_expires() -> None:
    now = {"t": 0.0}
    http = _FakeHttp()
    cache = ReputationCache(ttl_seconds=10.0, clock=lambda: now["t"])
    enrich_ip(_IP, [GreyNoiseCommunitySource(http)], cache=cache)
    now["t"] = 20.0
    enrich_ip(_IP, [GreyNoiseCommunitySource(http)], cache=cache)
    assert http.calls == 2


# --- findings + contract ----------------------------------------------------- #


def test_findings_only_for_suspicious_or_worse() -> None:
    mal = aggregate_verdict(_IP, [parse_abuseipdb(_IP, _ABUSE_MAL)])
    assert build_reputation_findings("AST-2026-00001", mal)[0].severity.value == "medium"
    benign = aggregate_verdict(_IP, [parse_greynoise_community(_IP, _GN_BENIGN)])
    assert build_reputation_findings("AST-2026-00001", benign) == []


@pytest.mark.contract
def test_asset_and_findings_conform_to_contract() -> None:
    intel = build_reputation_intel(aggregate_verdict(_IP, [parse_abuseipdb(_IP, _ABUSE_MAL)]))
    assert intel.asset.asset_type.value == "ip"
    assert _IP in intel.asset.ip_addresses
    assert Asset.model_validate_json(intel.asset.model_dump_json()) == intel.asset
    for finding in intel.findings:
        assert Finding.model_validate_json(finding.model_dump_json()) == finding
        assert finding.asset_id == intel.asset.asset_id


def test_observation_is_immutable_value() -> None:
    obs = ReputationObservation(
        source="x",
        ip=_IP,
        classification=Classification.UNKNOWN,
        score=None,
        last_seen="",
        provenance=(),
    )
    with pytest.raises(FrozenInstanceError):
        obs.ip = "1.1.1.1"  # type: ignore[misc]


# --- CLI --------------------------------------------------------------------- #


def _write(tmp_path: Path, name: str, body: str) -> Path:
    path = tmp_path / name
    path.write_text(body)
    return path


def test_cli_offline_two_sources_reports_finding(tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        [
            "argus",
            "reputation",
            "--ip",
            _IP,
            "--greynoise",
            str(_write(tmp_path, "gn.json", _GN_BENIGN)),
            "--abuseipdb",
            str(_write(tmp_path, "abuse.json", _ABUSE_MAL)),
        ],
    )
    assert result.exit_code == 1, result.output
    assert json.loads(result.stdout)["verdict"]["classification"] == "malicious"


def test_cli_benign_exits_ok(tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        [
            "argus",
            "reputation",
            "--ip",
            _IP,
            "--greynoise",
            str(_write(tmp_path, "gn.json", _GN_BENIGN)),
        ],
    )
    assert result.exit_code == 0, result.output


def test_cli_requires_exactly_one_mode(tmp_path: Path) -> None:
    both = runner.invoke(
        app,
        [
            "argus",
            "reputation",
            "--ip",
            _IP,
            "--greynoise",
            str(_write(tmp_path, "gn.json", _GN_MAL)),
            "--fetch",
        ],
    )
    assert both.exit_code == 2
    neither = runner.invoke(app, ["argus", "reputation", "--ip", _IP])
    assert neither.exit_code == 2


def test_cli_bad_ip_is_usage(tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        [
            "argus",
            "reputation",
            "--ip",
            "notanip",
            "--greynoise",
            str(_write(tmp_path, "g.json", _GN_MAL)),
        ],
    )
    assert result.exit_code == 2


def test_cli_export_owner_only(tmp_path: Path) -> None:
    out = tmp_path / "rep.json"
    result = runner.invoke(
        app,
        [
            "argus",
            "reputation",
            "--ip",
            _IP,
            "--abuseipdb",
            str(_write(tmp_path, "abuse.json", _ABUSE_MAL)),
            "--output",
            str(out),
        ],
    )
    assert result.exit_code == 1
    assert (out.stat().st_mode & 0o777) == 0o600


# --- web parity -------------------------------------------------------------- #

_API_KEY = "a" * 32
_BASE = "https://testserver"


def _web_client(tmp_path: Path) -> TestClient:
    scopes = tmp_path / "scopes"
    scopes.mkdir(parents=True, exist_ok=True)
    (scopes / "engagement.json").write_text(
        json.dumps(
            {
                "schema_name": "olympus.themis-scope",
                "schema_version": "1.0.0",
                "allowed_hosts": ["127.0.0.1"],
                "allowed_cidrs": ["127.0.0.0/8"],
            }
        )
    )
    settings = ApiSettings(
        database=tmp_path / "jobs.sqlite3",
        scope_directory=scopes,
        api_key=_API_KEY,
        api_key_scopes=SCOPES,
        audit_path=tmp_path / "audit.log",
    )
    client = TestClient(create_web_app(settings), base_url=_BASE)
    assert (
        client.post("/login", data={"api_key": _API_KEY}, follow_redirects=False).status_code == 303
    )
    return client


def _argus_csrf(client: TestClient) -> str:
    page = client.get("/argus")
    assert page.status_code == 200
    assert "IP reputation enrichment" in page.text
    match = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text)
    assert match is not None
    return match.group(1)


def test_web_reputation_shows_hypothesis(tmp_path: Path) -> None:
    client = _web_client(tmp_path)
    csrf = _argus_csrf(client)
    response = client.post(
        "/argus/reputation",
        data={"csrf_token": csrf, "ip": _IP, "greynoise": _GN_BENIGN, "abuseipdb": _ABUSE_MAL},
    )
    assert response.status_code == 200, response.text
    assert "malicious" in response.text
    assert "<code>abuseipdb</code>" in response.text


def test_web_reputation_requires_a_source(tmp_path: Path) -> None:
    client = _web_client(tmp_path)
    csrf = _argus_csrf(client)
    response = client.post(
        "/argus/reputation", data={"csrf_token": csrf, "ip": _IP, "greynoise": "", "abuseipdb": ""}
    )
    assert response.status_code == 422


def test_web_reputation_rejects_forged_csrf(tmp_path: Path) -> None:
    client = _web_client(tmp_path)
    _argus_csrf(client)
    response = client.post(
        "/argus/reputation", data={"csrf_token": "forged", "ip": _IP, "greynoise": _GN_MAL}
    )
    assert response.status_code == 403
