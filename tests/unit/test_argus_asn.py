"""Unit, contract, CLI and web-parity tests for Argus ASN mapping (OSINT-5)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from olympus.argus.asn import (
    AsnError,
    AsnParseError,
    RipeStatAsnResolver,
    asn_number,
    build_asn_findings,
    build_asn_intel,
    normalize_asn,
    parse_announced_prefixes,
)
from olympus.argus.asn_scope import (
    AsnOutOfScopeError,
    AsnScopeError,
    enforce_asn_scope,
    load_asn_scope,
)
from olympus.cli import app
from olympus.core.http import HttpRequestError, HttpResponse
from olympus.core.models import Asset, Finding
from olympus.themis.api import ApiSettings
from olympus.themis.identity import SCOPES
from olympus.themis.web import create_web_app

pytestmark = pytest.mark.unit
runner = CliRunner()

_PAYLOAD = json.dumps(
    {
        "data": {
            "resource": "13335",
            "prefixes": [
                {"prefix": "104.16.0.0/13"},
                {"prefix": "1.1.1.0/24"},
                {"prefix": "2606:4700::/32"},
                {"prefix": "not-a-prefix"},
                {"prefix": "104.16.0.0/13"},  # duplicate
            ],
        }
    }
)


# --- normalisation ----------------------------------------------------------- #


def test_normalize_asn_accepts_both_forms() -> None:
    assert normalize_asn("AS13335") == "AS13335"
    assert normalize_asn("13335") == "AS13335"
    assert normalize_asn("as13335") == "AS13335"
    assert asn_number("AS13335") == "13335"


def test_normalize_asn_rejects_bad_input() -> None:
    for bad in ("NOPE", "AS", "AS-1", "4294967296"):
        with pytest.raises(AsnParseError):
            normalize_asn(bad)


# --- offline parser ---------------------------------------------------------- #


def test_parse_dedups_validates_and_splits_versions() -> None:
    report = parse_announced_prefixes("13335", _PAYLOAD, holder="Example")
    assert report.asn == "AS13335"
    assert report.holder == "Example"
    assert report.source == "ripestat"
    assert report.prefixes == ("1.1.1.0/24", "104.16.0.0/13", "2606:4700::/32")
    assert report.ipv4 == ("1.1.1.0/24", "104.16.0.0/13")
    assert report.ipv6 == ("2606:4700::/32",)


def test_parse_rejects_malformed_payloads() -> None:
    with pytest.raises(AsnError):
        parse_announced_prefixes("13335", "not json")
    with pytest.raises(AsnError):
        parse_announced_prefixes("13335", "[]")
    with pytest.raises(AsnError):
        parse_announced_prefixes("13335", json.dumps({"data": {}}))


# --- live resolver (injectable port, offline test) --------------------------- #


class _FakeHttp:
    def __init__(self, status: int = 200, body: str = _PAYLOAD, raise_error: bool = False) -> None:
        self._status = status
        self._body = body
        self._raise = raise_error
        self.urls: list[str] = []

    def get(self, url: str, *, headers: dict[str, str] | None = None) -> HttpResponse:
        if self._raise:
            raise HttpRequestError("unreachable")
        self.urls.append(url)
        return HttpResponse(status_code=self._status, body=self._body)


def test_resolver_fetches_and_parses() -> None:
    http = _FakeHttp()
    report = RipeStatAsnResolver(http).resolve("AS13335")
    assert report.prefixes[0] == "1.1.1.0/24"
    assert http.urls == ["https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS13335"]


def test_resolver_maps_transport_and_http_errors() -> None:
    with pytest.raises(AsnError):
        RipeStatAsnResolver(_FakeHttp(raise_error=True)).resolve("AS13335")
    with pytest.raises(AsnError):
        RipeStatAsnResolver(_FakeHttp(status=503)).resolve("AS13335")


# --- findings + contract ----------------------------------------------------- #


def test_findings_present_for_prefixes_and_absent_when_empty() -> None:
    report = parse_announced_prefixes("13335", _PAYLOAD)
    intel = build_asn_intel(report)
    assert [f.title for f in intel.findings] == ["ASN announces routable prefixes"]
    empty = parse_announced_prefixes("64500", json.dumps({"data": {"prefixes": []}}))
    assert build_asn_findings("AST-2026-00001", empty) == []


@pytest.mark.contract
def test_asset_and_findings_conform_to_contract() -> None:
    intel = build_asn_intel(parse_announced_prefixes("13335", _PAYLOAD))
    assert Asset.model_validate_json(intel.asset.model_dump_json()) == intel.asset
    for finding in intel.findings:
        assert Finding.model_validate_json(finding.model_dump_json()) == finding
        assert finding.asset_id == intel.asset.asset_id


# --- scope ------------------------------------------------------------------- #


def _scope_file(tmp_path: Path, *asns: str) -> Path:
    path = tmp_path / "asn-scope.json"
    path.write_text(json.dumps({"engagement": "ENG-2026-00001", "allowed_asns": list(asns)}))
    return path


def test_scope_covers_and_enforces(tmp_path: Path) -> None:
    scope = load_asn_scope(_scope_file(tmp_path, "AS13335"))
    assert scope.covers("13335") and not scope.covers("AS64500")
    log = tmp_path / "blk.log"
    enforce_asn_scope("AS13335", _scope_file(tmp_path, "AS13335"), log)  # no raise
    with pytest.raises(AsnOutOfScopeError):
        enforce_asn_scope("AS64500", _scope_file(tmp_path, "AS13335"), log)
    assert "AS64500" in log.read_text()


def test_scope_file_errors(tmp_path: Path) -> None:
    with pytest.raises(AsnScopeError):
        load_asn_scope(tmp_path / "missing.json")
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"engagement": "E", "allowed_asns": ["not-an-asn"]}))
    with pytest.raises(AsnScopeError):
        load_asn_scope(bad)


# --- CLI --------------------------------------------------------------------- #


def _input(tmp_path: Path) -> Path:
    path = tmp_path / "ripestat.json"
    path.write_text(_PAYLOAD)
    return path


def test_cli_offline_parse_reports_findings(tmp_path: Path) -> None:
    result = runner.invoke(
        app, ["argus", "asn", "--asn", "AS13335", "--input", str(_input(tmp_path))]
    )
    assert result.exit_code == 1, result.output
    payload = json.loads(result.stdout)
    assert payload["report"]["prefix_count"] == 3


def test_cli_requires_exactly_one_mode(tmp_path: Path) -> None:
    both = runner.invoke(
        app, ["argus", "asn", "--asn", "AS13335", "--input", str(_input(tmp_path)), "--fetch"]
    )
    assert both.exit_code == 2
    neither = runner.invoke(app, ["argus", "asn", "--asn", "AS13335"])
    assert neither.exit_code == 2


def test_cli_fetch_requires_scope() -> None:
    result = runner.invoke(app, ["argus", "asn", "--asn", "AS13335", "--fetch"])
    assert result.exit_code == 4, result.output


def test_cli_out_of_scope_blocked(tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        [
            "argus",
            "asn",
            "--asn",
            "AS13335",
            "--input",
            str(_input(tmp_path)),
            "--scope",
            str(_scope_file(tmp_path, "AS64500")),
            "--log",
            str(tmp_path / "blk.log"),
        ],
    )
    assert result.exit_code == 3, result.output


def test_cli_bad_asn_is_usage_error(tmp_path: Path) -> None:
    result = runner.invoke(app, ["argus", "asn", "--asn", "NOPE", "--input", str(_input(tmp_path))])
    assert result.exit_code == 2


def test_cli_export_is_owner_only(tmp_path: Path) -> None:
    out = tmp_path / "asn.json"
    result = runner.invoke(
        app,
        [
            "argus",
            "asn",
            "--asn",
            "AS13335",
            "--input",
            str(_input(tmp_path)),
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
    login = client.post("/login", data={"api_key": _API_KEY}, follow_redirects=False)
    assert login.status_code == 303
    return client


def _argus_csrf(client: TestClient) -> str:
    page = client.get("/argus")
    assert page.status_code == 200
    assert "ASN announced prefixes" in page.text
    match = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text)
    assert match is not None
    return match.group(1)


def test_web_asn_parse_shows_prefixes(tmp_path: Path) -> None:
    client = _web_client(tmp_path)
    csrf = _argus_csrf(client)
    response = client.post(
        "/argus/asn", data={"csrf_token": csrf, "asn": "AS13335", "payload": _PAYLOAD}
    )
    assert response.status_code == 200, response.text
    assert "104.16.0.0/13" in response.text
    assert "2606:4700::/32" in response.text


def test_web_asn_bad_payload_is_422(tmp_path: Path) -> None:
    client = _web_client(tmp_path)
    csrf = _argus_csrf(client)
    response = client.post(
        "/argus/asn", data={"csrf_token": csrf, "asn": "AS13335", "payload": "not json"}
    )
    assert response.status_code == 422


def test_web_asn_rejects_forged_csrf(tmp_path: Path) -> None:
    client = _web_client(tmp_path)
    _argus_csrf(client)
    response = client.post(
        "/argus/asn", data={"csrf_token": "forged", "asn": "AS13335", "payload": _PAYLOAD}
    )
    assert response.status_code == 403
