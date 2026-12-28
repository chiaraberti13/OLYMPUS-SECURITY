"""Unit and CLI tests for abuse.ch ThreatFox/URLhaus feed import (INTEL-1)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from olympus.cli import app
from olympus.metis.abusech import (
    AbuseChError,
    parse_threatfox,
    parse_urlhaus,
)
from olympus.metis.models import IndicatorType

pytestmark = pytest.mark.unit
runner = CliRunner()

_THREATFOX = json.dumps(
    {
        "query_status": "ok",
        "data": [
            {"ioc": "evil.tld", "ioc_type": "domain", "threat_type": "botnet_cc"},
            {"ioc": "185.100.87.202:443", "ioc_type": "ip:port"},
            {"ioc": "2001:db8::1", "ioc_type": "ip:port"},
            {"ioc": "http://bad.example/x", "ioc_type": "url"},
            {"ioc": "44d88612fea8a8f36de82e1278abb02f", "ioc_type": "md5_hash"},
            {"ioc": "junk", "ioc_type": "email"},
            {"ioc": "evil.tld", "ioc_type": "domain"},
            {"ioc": "not-an-ip:x", "ioc_type": "ip:port"},
        ],
    }
)
_URLHAUS = json.dumps(
    {
        "query_status": "ok",
        "urls": [
            {"url": "http://malware.example/a.exe", "url_status": "online"},
            {"url": "https://malware.example/b.bin"},
            {"url": "ftp://nope/x"},
            {"url": "http://malware.example/a.exe"},
        ],
    }
)


# --- ThreatFox parser -------------------------------------------------------- #


def test_threatfox_maps_faithful_subset_and_dedups() -> None:
    feed = parse_threatfox(_THREATFOX)
    pairs = {(i.indicator_type, i.value) for i in feed.indicators}
    assert (IndicatorType.DOMAIN, "evil.tld") in pairs
    assert (IndicatorType.IPV4, "185.100.87.202") in pairs  # port stripped
    assert (IndicatorType.IPV6, "2001:db8::1") in pairs
    assert (IndicatorType.URL, "http://bad.example/x") in pairs
    assert (IndicatorType.MD5, "44d88612fea8a8f36de82e1278abb02f") in pairs
    assert len(feed.indicators) == 5  # duplicate domain collapsed


def test_threatfox_skips_unmapped_and_bad_ip_with_reason() -> None:
    feed = parse_threatfox(_THREATFOX)
    reasons = {(s.ioc_type, s.value) for s in feed.skipped}
    assert ("email", "junk") in reasons
    assert ("ip:port", "not-an-ip:x") in reasons


def test_threatfox_rejects_bad_json_and_status() -> None:
    with pytest.raises(AbuseChError):
        parse_threatfox("not json")
    with pytest.raises(AbuseChError):
        parse_threatfox(json.dumps({"query_status": "no_result"}))
    with pytest.raises(AbuseChError):
        parse_threatfox(json.dumps({"query_status": "ok"}))  # no data array


def test_threatfox_accepts_bare_array() -> None:
    feed = parse_threatfox(json.dumps([{"ioc": "a.tld", "ioc_type": "domain"}]))
    assert feed.indicators[0].value == "a.tld"


# --- URLhaus parser ---------------------------------------------------------- #


def test_urlhaus_keeps_http_urls_and_dedups() -> None:
    feed = parse_urlhaus(_URLHAUS)
    values = [i.value for i in feed.indicators]
    assert values == ["http://malware.example/a.exe", "https://malware.example/b.bin"]
    assert all(i.indicator_type is IndicatorType.URL for i in feed.indicators)


def test_urlhaus_skips_non_http_scheme() -> None:
    feed = parse_urlhaus(_URLHAUS)
    assert any(s.value == "ftp://nope/x" for s in feed.skipped)


def test_urlhaus_rejects_bad_payload() -> None:
    with pytest.raises(AbuseChError):
        parse_urlhaus(json.dumps({"query_status": "ok", "urls": "nope"}))


# --- CLI import -------------------------------------------------------------- #


def _new_case(tmp_path: Path) -> tuple[Path, str]:
    database = tmp_path / "metis.sqlite3"
    result = runner.invoke(app, ["metis", "case", "create", str(database), "abuse.ch feed"])
    assert result.exit_code == 0, result.output
    return database, result.stdout.strip()


def test_cli_threatfox_import_into_case(tmp_path: Path) -> None:
    database, case_id = _new_case(tmp_path)
    export = tmp_path / "tf.json"
    export.write_text(_THREATFOX)
    result = runner.invoke(
        app,
        ["metis", "case", "threatfox-import", str(database), case_id, str(export)],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["imported"] == 5
    assert payload["inserted"] == 5
    assert payload["skipped"] == 2
    assert "unmapped ThreatFox ioc_type" in result.stderr


def test_cli_urlhaus_import_into_case(tmp_path: Path) -> None:
    database, case_id = _new_case(tmp_path)
    export = tmp_path / "uh.json"
    export.write_text(_URLHAUS)
    result = runner.invoke(
        app,
        ["metis", "case", "urlhaus-import", str(database), case_id, str(export)],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["imported"] == 2
    assert payload["inserted"] == 2
    assert payload["skipped"] == 1


def test_cli_threatfox_import_rejects_bad_json(tmp_path: Path) -> None:
    database, case_id = _new_case(tmp_path)
    export = tmp_path / "bad.json"
    export.write_text("not json")
    result = runner.invoke(
        app,
        ["metis", "case", "threatfox-import", str(database), case_id, str(export)],
    )
    assert result.exit_code == 2
