"""Authorized public-exposure assessment (ROADMAP EXPO-1).

These tests exercise the pure, offline logic against recorded responses with
in-memory client doubles: the scope gate drops out-of-scope results, retrieved
secrets are only ever masked (never leaked), authorization is required before
any client is called, and a per-source failure is recorded rather than fatal.
"""

from __future__ import annotations

import json

import pytest

from olympus.core.enums import Severity, Source
from olympus.core.execution import AuthorizationRequiredError
from olympus.hermes.exposure import (
    ExposureError,
    assess_exposure,
    build_code_queries,
    load_scope,
    parse_github_code_search,
    parse_s3_bucket_listing,
)

#: Synthetic JWT fixture (not a live credential) to exercise masked redaction.
_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJvbHkifQ.c3ludGhzaWduYXR1cmU"

_SCOPE_JSON = json.dumps(
    {
        "github_owners": ["AcmeCorp"],
        "domains": ["acme.example"],
        "buckets": ["acme-backups"],
    }
)

_CODE_PAYLOAD = json.dumps(
    {
        "items": [
            {
                "repository": {"full_name": "acmecorp/app"},
                "path": "config/prod.env",
                "html_url": "https://github.com/acmecorp/app/blob/main/config/prod.env",
                "text_matches": [{"fragment": f"TOKEN={_JWT}"}],
            },
            {
                "repository": {"full_name": "attacker/mirror"},
                "path": "leak.txt",
                "html_url": "https://github.com/attacker/mirror/blob/main/leak.txt",
            },
        ]
    }
)

_BUCKET_XML = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
    "<Name>acme-backups</Name>"
    "<Contents><Key>db/dump.sql</Key><Size>4096</Size></Contents>"
    "<Contents><Key>notes.txt</Key><Size>12</Size></Contents>"
    "</ListBucketResult>"
)


class _FakeCode:
    def __init__(self, payload: str = _CODE_PAYLOAD) -> None:
        self.payload = payload
        self.queries: list[str] = []

    def search_code(self, query: str) -> str:
        self.queries.append(query)
        return self.payload


class _FakeBucket:
    def __init__(self, body: str = _BUCKET_XML) -> None:
        self.body = body

    def list_bucket(self, name: str) -> str:
        return self.body


def test_scope_normalizes_and_requires_a_source() -> None:
    scope = load_scope(_SCOPE_JSON)
    assert scope.github_owners == ["acmecorp"]
    assert build_code_queries(scope) == ["org:acmecorp"]
    with pytest.raises(ExposureError, match="at least one"):
        load_scope(json.dumps({"github_owners": [], "buckets": []}))
    with pytest.raises(ExposureError, match="invalid github owner"):
        load_scope(json.dumps({"github_owners": ["bad owner!"]}))


def test_code_search_is_scope_gated_and_masked() -> None:
    scope = load_scope(_SCOPE_JSON)
    hits = parse_github_code_search(scope, _CODE_PAYLOAD)
    assert [h.repo for h in hits] == ["acmecorp/app"]  # attacker/mirror dropped
    assert hits[0].severity is Severity.HIGH
    rendered = json.dumps(hits[0].to_dict())
    assert _JWT not in rendered  # raw value never rendered
    assert hits[0].secrets[0].rule == "jwt"
    assert hits[0].secrets[0].masked.startswith("eyJh")  # masked keeps only the prefix
    assert _JWT not in hits[0].secrets[0].masked


def test_deeply_nested_code_search_is_rejected_before_decoding() -> None:
    # A depth-bomb must be rejected by the shared guard, never handed to the
    # recursive JSON decoder (RecursionError / stack abuse). Covers the offline
    # web-viewer path too, which has no surrounding try/except of its own.
    scope = load_scope(_SCOPE_JSON)
    bomb = '{"items":' + "[" * 400 + "]" * 400 + "}"
    with pytest.raises(ExposureError, match="depth limit"):
        parse_github_code_search(scope, bomb)


def test_bucket_listing_parsed_and_scope_enforced() -> None:
    scope = load_scope(_SCOPE_JSON)
    objects = parse_s3_bucket_listing(scope, "acme-backups", _BUCKET_XML)
    assert {o.key for o in objects} == {"db/dump.sql", "notes.txt"}
    assert objects[0].url == "https://acme-backups.s3.amazonaws.com/db/dump.sql"
    with pytest.raises(ExposureError, match="not in scope"):
        parse_s3_bucket_listing(scope, "someone-else", _BUCKET_XML)


def test_assess_requires_authorization() -> None:
    scope = load_scope(_SCOPE_JSON)
    with pytest.raises(AuthorizationRequiredError):
        assess_exposure(scope, code_client=_FakeCode(), authorized=False)


def test_assess_collects_findings_and_correlates() -> None:
    scope = load_scope(_SCOPE_JSON)
    run = assess_exposure(
        scope, code_client=_FakeCode(), bucket_client=_FakeBucket(), authorized=True
    )
    assert run.total == 3
    assert run.with_secrets == 1
    assert run.errors == ()
    findings = run.findings(asset_id="ASSET-1", engagement_id="ENG-2026-00001")
    assert len(findings) == 3
    assert all(f.source is Source.HERMES for f in findings)
    assert all(f.engagement_id == "ENG-2026-00001" for f in findings)
    code_finding = next(f for f in findings if "code exposure" in f.title.lower())
    assert code_finding.severity is Severity.HIGH
    assert "exposure" in code_finding.tags
    # No raw secret anywhere in the serialized finding.
    assert _JWT not in json.dumps(code_finding.model_dump(mode="json"))


def test_assess_records_source_failure_without_aborting() -> None:
    scope = load_scope(_SCOPE_JSON)

    class _Broken:
        def search_code(self, query: str) -> str:
            raise RuntimeError("rate limited")

    run = assess_exposure(
        scope, code_client=_Broken(), bucket_client=_FakeBucket(), authorized=True
    )
    assert run.with_secrets == 0
    assert len(run.buckets) == 2  # the bucket source still ran
    assert len(run.errors) == 1
    assert "query failed" in run.errors[0][1]


def test_parse_rejects_malformed_payloads() -> None:
    scope = load_scope(_SCOPE_JSON)
    with pytest.raises(ExposureError, match="valid JSON"):
        parse_github_code_search(scope, "{not json")
    with pytest.raises(ExposureError, match="must be a JSON object"):
        parse_github_code_search(scope, "[]")
    with pytest.raises(ExposureError, match="valid XML"):
        parse_s3_bucket_listing(scope, "acme-backups", "<not-xml")


def test_manifest_shape_is_stable() -> None:
    scope = load_scope(_SCOPE_JSON)
    run = assess_exposure(scope, code_client=_FakeCode(), authorized=True)
    manifest = run.manifest()
    assert manifest["schema_name"] == "olympus.hermes-exposure"
    assert manifest["schema_version"] == "1.0.0"
    assert manifest["exposures"] == 1
    assert manifest["limitations"]
    assert json.loads(json.dumps(manifest))  # fully JSON-serializable


def test_load_scope_rejects_non_object() -> None:
    with pytest.raises(ExposureError, match="JSON object"):
        load_scope("[]")
    with pytest.raises(ExposureError, match="valid JSON"):
        load_scope("{nope")
