"""Unit, contract, CLI and web-parity tests for Argus web-archive discovery (OSINT-2)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from olympus.argus.archive import (
    ArchiveError,
    WaybackCdxClient,
    build_archive_findings,
    build_archive_intel,
    parse_cdx_response,
)
from olympus.cli import app
from olympus.core.http import HttpRequestError, HttpResponse
from olympus.core.models import Asset, Finding
from olympus.themis.api import ApiSettings
from olympus.themis.identity import SCOPES
from olympus.themis.web import create_web_app

pytestmark = pytest.mark.unit
runner = CliRunner()

_FULL = json.dumps(
    [
        ["urlkey", "timestamp", "original", "mimetype", "statuscode", "digest", "length"],
        [
            "com,example)/old",
            "20200101",
            "https://www.example.com/old?a=1",
            "text/html",
            "200",
            "X",
            "1",
        ],
        [
            "com,example)/login",
            "20200102",
            "http://example.com/login",
            "text/html",
            "200",
            "Y",
            "1",
        ],
        ["test,evil)/x", "20200103", "https://evil.test/x", "text/html", "200", "Z", "1"],
        [
            "com,example)/old",
            "20200104",
            "https://www.example.com/old?a=1",
            "text/html",
            "200",
            "X",
            "1",
        ],
    ]
)
_SINGLE = json.dumps(
    [
        ["original"],
        ["https://www.example.com/old?a=1"],
        ["http://example.com/login"],
        ["https://evil.test/x"],
    ]
)


# --- offline parser ---------------------------------------------------------- #


def test_parse_full_cdx_rows_filters_dedups_sorts() -> None:
    report = parse_cdx_response("example.com", _FULL)
    assert report.domain == "example.com"
    assert report.source == "wayback-cdx"
    assert report.urls == ("http://example.com/login", "https://www.example.com/old?a=1")


def test_parse_single_column_format() -> None:
    report = parse_cdx_response("example.com", _SINGLE)
    assert report.urls == ("http://example.com/login", "https://www.example.com/old?a=1")


def test_parse_excludes_out_of_domain_and_malformed() -> None:
    report = parse_cdx_response("example.com", _FULL)
    assert all("evil.test" not in u for u in report.urls)
    junk = json.dumps([["original"], ["not a url"], [""], [12345], ["ftp://example.com/x"]])
    assert parse_cdx_response("example.com", junk).urls == ()


def test_parse_rejects_bad_payloads() -> None:
    with pytest.raises(ArchiveError):
        parse_cdx_response("example.com", "not json")
    with pytest.raises(ArchiveError):
        parse_cdx_response("example.com", json.dumps({"not": "a list"}))
    with pytest.raises(ArchiveError):
        parse_cdx_response("", _FULL)


# --- live client (injectable, offline test) ---------------------------------- #


class _FakeHttp:
    def __init__(self, status: int = 200, body: str = _SINGLE, raise_error: bool = False) -> None:
        self._status = status
        self._body = body
        self._raise = raise_error
        self.urls: list[str] = []

    def get(self, url: str, *, headers: dict[str, str] | None = None) -> HttpResponse:
        if self._raise:
            raise HttpRequestError("unreachable")
        self.urls.append(url)
        return HttpResponse(status_code=self._status, body=self._body)


def test_client_fetches_and_parses() -> None:
    http = _FakeHttp()
    report = WaybackCdxClient(http).discover("example.com")
    assert report.urls[0] == "http://example.com/login"
    assert "web.archive.org/cdx" in http.urls[0]


def test_client_maps_errors() -> None:
    with pytest.raises(ArchiveError):
        WaybackCdxClient(_FakeHttp(raise_error=True)).discover("example.com")
    with pytest.raises(ArchiveError):
        WaybackCdxClient(_FakeHttp(status=502)).discover("example.com")


# --- findings + contract ----------------------------------------------------- #


def test_findings_present_and_absent() -> None:
    intel = build_archive_intel(parse_cdx_response("example.com", _FULL))
    assert [f.title for f in intel.findings] == ["Historical URLs recovered from web archive"]
    empty = parse_cdx_response("example.com", json.dumps([["original"]]))
    assert build_archive_findings("AST-2026-00001", empty) == []


@pytest.mark.contract
def test_asset_and_findings_conform_to_contract() -> None:
    intel = build_archive_intel(parse_cdx_response("example.com", _FULL))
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
    path = tmp_path / "cdx.json"
    path.write_text(_FULL)
    return path


def test_cli_offline_parse_reports_findings(tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        [
            "argus",
            "archive",
            "--domain",
            "example.com",
            "--input",
            str(_input(tmp_path)),
            "--scope",
            str(_scope(tmp_path, "example.com")),
            "--log",
            str(tmp_path / "blk.log"),
        ],
    )
    assert result.exit_code == 1, result.output
    assert json.loads(result.stdout)["report"]["url_count"] == 2


def test_cli_requires_exactly_one_mode(tmp_path: Path) -> None:
    both = runner.invoke(
        app,
        [
            "argus",
            "archive",
            "--domain",
            "example.com",
            "--input",
            str(_input(tmp_path)),
            "--fetch",
            "--scope",
            str(_scope(tmp_path, "example.com")),
        ],
    )
    assert both.exit_code == 2


def test_cli_out_of_scope_blocked(tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        [
            "argus",
            "archive",
            "--domain",
            "evil.test",
            "--input",
            str(_input(tmp_path)),
            "--scope",
            str(_scope(tmp_path, "example.com")),
            "--log",
            str(tmp_path / "blk.log"),
        ],
    )
    assert result.exit_code == 3, result.output


def test_cli_export_owner_only(tmp_path: Path) -> None:
    out = tmp_path / "arc.json"
    result = runner.invoke(
        app,
        [
            "argus",
            "archive",
            "--domain",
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
    assert "Web archive URLs" in page.text
    match = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text)
    assert match is not None
    return match.group(1)


def test_web_archive_parse_shows_urls(tmp_path: Path) -> None:
    client = _web_client(tmp_path)
    csrf = _argus_csrf(client)
    response = client.post(
        "/argus/archive", data={"csrf_token": csrf, "domain": "example.com", "payload": _FULL}
    )
    assert response.status_code == 200, response.text
    # The result table lists the in-domain URLs and never the out-of-domain one
    # (it may still appear echoed inside the submitted payload textarea).
    assert "<code>http://example.com/login</code>" in response.text
    assert "<code>https://evil.test/x</code>" not in response.text


def test_web_archive_bad_payload_is_422(tmp_path: Path) -> None:
    client = _web_client(tmp_path)
    csrf = _argus_csrf(client)
    response = client.post(
        "/argus/archive", data={"csrf_token": csrf, "domain": "example.com", "payload": "not json"}
    )
    assert response.status_code == 422


def test_web_archive_rejects_forged_csrf(tmp_path: Path) -> None:
    client = _web_client(tmp_path)
    _argus_csrf(client)
    response = client.post(
        "/argus/archive", data={"csrf_token": "forged", "domain": "example.com", "payload": _FULL}
    )
    assert response.status_code == 403
