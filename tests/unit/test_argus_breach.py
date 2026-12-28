"""Unit, contract, CLI and web-parity tests for Argus breach exposure (OSINT-3)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from olympus.argus.breach import (
    BreachError,
    HibpBreachSource,
    build_breach_findings,
    build_breach_intel,
    parse_breach_response,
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
    [
        {
            "Name": "Adobe",
            "Domain": "adobe.com",
            "BreachDate": "2013-10-04",
            "PwnCount": 152445165,
            "DataClasses": ["Email addresses", "Password hints", "Passwords", "Usernames"],
        },
        {
            "Name": "Forum",
            "Domain": "forum.example.com",
            "BreachDate": "2016-01-01",
            "PwnCount": 1000,
            "DataClasses": ["Email addresses", "Usernames"],
        },
    ]
)


# --- offline parser ---------------------------------------------------------- #


def test_parse_sorts_and_flags_credentials() -> None:
    report = parse_breach_response("jdoe@example.com", _PAYLOAD)
    assert report.subject == "jdoe@example.com"
    assert [b.name for b in report.breaches] == ["Adobe", "Forum"]
    assert report.breaches[0].exposes_credentials is True
    assert report.breaches[1].exposes_credentials is False
    assert len(report.credential_breaches) == 1


def test_parser_keeps_only_category_labels_never_secrets() -> None:
    hostile = json.dumps(
        [{"Name": "X", "DataClasses": ["Passwords"], "Password": "hunter2", "Hashes": ["abcd"]}]
    )
    report = parse_breach_response("example.com", hostile)
    dumped = json.dumps(report.to_dict())
    assert "hunter2" not in dumped and "abcd" not in dumped
    assert report.breaches[0].data_classes == ("Passwords",)


def test_parse_rejects_bad_payloads() -> None:
    with pytest.raises(BreachError):
        parse_breach_response("example.com", "not json")
    with pytest.raises(BreachError):
        parse_breach_response("example.com", json.dumps({"not": "a list"}))
    with pytest.raises(BreachError):
        parse_breach_response("", _PAYLOAD)


def test_entries_without_a_name_are_skipped() -> None:
    report = parse_breach_response("example.com", json.dumps([{"Domain": "x"}, {"Name": "Ok"}]))
    assert [b.name for b in report.breaches] == ["Ok"]


# --- live source (injectable, offline) --------------------------------------- #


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


def test_source_lookup_email_vs_domain_endpoint() -> None:
    http = _FakeHttp()
    HibpBreachSource(http).lookup("jdoe@example.com")
    HibpBreachSource(http).lookup("example.com")
    assert "breachedaccount/jdoe@example.com" in http.urls[0]
    assert "breacheddomain/example.com" in http.urls[1]


def test_source_404_is_no_breaches_and_errors_map() -> None:
    assert HibpBreachSource(_FakeHttp(status=404)).lookup("example.com").breaches == ()
    with pytest.raises(BreachError):
        HibpBreachSource(_FakeHttp(status=500)).lookup("example.com")
    with pytest.raises(BreachError):
        HibpBreachSource(_FakeHttp(raise_error=True)).lookup("example.com")


# --- findings + contract ----------------------------------------------------- #


def test_findings_scale_with_credential_exposure() -> None:
    intel = build_breach_intel(parse_breach_response("example.com", _PAYLOAD))
    titles = [f.title for f in intel.findings]
    assert "Subject appears in known data breaches" in titles
    assert "Breaches exposed credential-category data" in titles
    none = parse_breach_response("example.com", json.dumps([]))
    assert build_breach_findings("AST-2026-00001", none) == []


@pytest.mark.contract
def test_asset_and_findings_conform_to_contract() -> None:
    intel = build_breach_intel(parse_breach_response("jdoe@example.com", _PAYLOAD))
    assert intel.asset.asset_type.value == "account"
    assert Asset.model_validate_json(intel.asset.model_dump_json()) == intel.asset
    for finding in intel.findings:
        assert Finding.model_validate_json(finding.model_dump_json()) == finding
        assert finding.asset_id == intel.asset.asset_id


# --- CLI --------------------------------------------------------------------- #


def _scope(tmp_path: Path, *domains: str) -> Path:
    path = tmp_path / "scope.json"
    path.write_text(json.dumps({"engagement": "ENG-2026-00001", "allowed_domains": list(domains)}))
    return path


def _input(tmp_path: Path) -> Path:
    path = tmp_path / "breach.json"
    path.write_text(_PAYLOAD)
    return path


def test_cli_offline_parse_reports_findings(tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        [
            "argus",
            "breach",
            "--subject",
            "jdoe@example.com",
            "--input",
            str(_input(tmp_path)),
            "--scope",
            str(_scope(tmp_path, "example.com")),
            "--log",
            str(tmp_path / "blk.log"),
        ],
    )
    assert result.exit_code == 1, result.output
    assert json.loads(result.stdout)["report"]["credential_breach_count"] == 1


def test_cli_email_gated_on_domain_out_of_scope(tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        [
            "argus",
            "breach",
            "--subject",
            "x@evil.test",
            "--input",
            str(_input(tmp_path)),
            "--scope",
            str(_scope(tmp_path, "example.com")),
            "--log",
            str(tmp_path / "blk.log"),
        ],
    )
    assert result.exit_code == 3, result.output


def test_cli_requires_exactly_one_mode(tmp_path: Path) -> None:
    both = runner.invoke(
        app,
        [
            "argus",
            "breach",
            "--subject",
            "example.com",
            "--input",
            str(_input(tmp_path)),
            "--fetch",
            "--scope",
            str(_scope(tmp_path, "example.com")),
        ],
    )
    assert both.exit_code == 2


def test_cli_export_owner_only(tmp_path: Path) -> None:
    out = tmp_path / "brc.json"
    result = runner.invoke(
        app,
        [
            "argus",
            "breach",
            "--subject",
            "example.com",
            "--input",
            str(_input(tmp_path)),
            "--scope",
            str(_scope(tmp_path, "example.com")),
            "--log",
            str(tmp_path / "blk.log"),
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
    assert "Data-breach exposure" in page.text
    match = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text)
    assert match is not None
    return match.group(1)


def test_web_breach_shows_categories_not_secrets(tmp_path: Path) -> None:
    client = _web_client(tmp_path)
    csrf = _argus_csrf(client)
    hostile = json.dumps([{"Name": "Adobe", "DataClasses": ["Passwords"], "Password": "hunter2"}])
    response = client.post(
        "/argus/breach", data={"csrf_token": csrf, "subject": "example.com", "payload": hostile}
    )
    assert response.status_code == 200, response.text
    assert "<code>Adobe</code>" in response.text
    assert "hunter2" not in response.text  # never echo a secret value


def test_web_breach_bad_payload_is_422(tmp_path: Path) -> None:
    client = _web_client(tmp_path)
    csrf = _argus_csrf(client)
    response = client.post(
        "/argus/breach", data={"csrf_token": csrf, "subject": "example.com", "payload": "x"}
    )
    assert response.status_code == 422


def test_web_breach_rejects_forged_csrf(tmp_path: Path) -> None:
    client = _web_client(tmp_path)
    _argus_csrf(client)
    response = client.post(
        "/argus/breach",
        data={"csrf_token": "forged", "subject": "example.com", "payload": _PAYLOAD},
    )
    assert response.status_code == 403
