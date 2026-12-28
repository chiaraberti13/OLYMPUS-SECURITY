from __future__ import annotations

import json
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from olympus.cli import app
from olympus.core.models import Engagement, EngagementScope
from olympus.core.signing import generate_keypair, sign
from olympus.engagements.manifest import EngagementManifest, SignedEngagementManifest
from olympus.engagements.store import ENGAGEMENTS_DB_NAME, SqliteEngagementStore
from olympus.engines.evidence import attempt_evidence_path
from olympus.themis.api import ApiSettings, create_app
from olympus.themis.application import ThemisApplicationService, ThemisRunRequest
from olympus.themis.identity import SCOPES
from olympus.themis.jobs import JobState, ThemisJobStore

API_KEY = "a" * 32
AUTH = {"X-Olympus-API-Key": API_KEY}


def _seed_engagement(tmp_path: Path) -> Engagement:
    """Persist one engagement in the shared store and return it."""
    engagement = Engagement(
        name="Acme web",
        client="Acme",
        scope=EngagementScope(included=("acme.test",), excluded=("vpn.acme.test",)),
    )
    store = SqliteEngagementStore(tmp_path / ENGAGEMENTS_DB_NAME)
    try:
        store.save(engagement)
    finally:
        store.close()
    return engagement


def _engagements_client(tmp_path: Path) -> tuple[TestClient, Engagement]:
    scopes = tmp_path / "scopes"
    _scope(scopes)
    engagement = _seed_engagement(tmp_path)
    client = TestClient(
        create_app(
            ApiSettings(
                database=tmp_path / "jobs.sqlite3",
                scope_directory=scopes,
                api_key=API_KEY,
                api_key_scopes=SCOPES,
                engagements_database=tmp_path / ENGAGEMENTS_DB_NAME,
            )
        )
    )
    return client, engagement


def _scope(directory: Path, name: str = "engagement") -> Path:
    directory.mkdir(parents=True)
    path = directory / f"{name}.json"
    path.write_text(
        json.dumps(
            {
                "schema_name": "olympus.themis-scope",
                "schema_version": "1.0.0",
                "allowed_hosts": ["127.0.0.1"],
                "allowed_cidrs": ["127.0.0.0/8"],
            }
        ),
        encoding="utf-8",
    )
    return path


def _client(tmp_path: Path) -> TestClient:
    scopes = tmp_path / "scopes"
    _scope(scopes)
    return TestClient(
        create_app(
            ApiSettings(
                database=tmp_path / "jobs.sqlite3",
                scope_directory=scopes,
                api_key=API_KEY,
                api_key_scopes=SCOPES,
            )
        )
    )


def test_job_evidence_endpoint_returns_only_pinned_key_verified_evidence(tmp_path: Path) -> None:
    from olympus.vulcan.application import VulcanApplicationService, VulcanReportRequest

    scopes = tmp_path / "scopes"
    scope = _scope(scopes)
    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir()
    private_pem, public_pem = generate_keypair()
    auth_private, auth_public = generate_keypair()
    now = datetime.now(UTC)
    manifest = EngagementManifest(
        engagement_id="ENG-2026-00001",
        client="Test",
        owner="Owner",
        approver="Approver",
        contract_id="TEST-01",
        scope=EngagementScope(included=("127.0.0.1",)),
        valid_from=now - timedelta(minutes=1),
        expires_at=now + timedelta(hours=1),
        allowed_techniques=("nmap",),
    )
    signed = SignedEngagementManifest.sign_manifest(manifest, private_key_pem=auth_private)
    auth_path = tmp_path / "authorization.json"
    auth_path.write_text(signed.model_dump_json(), encoding="utf-8")
    audit_path = tmp_path / "audit.ndjson"
    result_path = tmp_path / "result.json"
    database = tmp_path / "jobs.sqlite3"
    store = ThemisJobStore(database)
    queued = store.submit(
        scanner="nmap",
        target="127.0.0.1",
        target_kind="host",
        scope_path=scope,
        authorized=True,
        manifest_sha256=signed.manifest_sha256,
    )
    claimed = store.claim_next("worker-evidence")
    assert claimed is not None and claimed.attempts == 1
    evidence_path = attempt_evidence_path(evidence_dir, queued.job_id, claimed.attempts)
    result = ThemisApplicationService(isolation_verifier=lambda: None).run(
        ThemisRunRequest(
            scanner="nmap",
            target="127.0.0.1",
            target_kind="host",
            scope_path=scope,
            authorized=True,
            live_enabled=False,
            simulate=True,
            job_id=queued.job_id,
            manifest_sha256=signed.manifest_sha256,
            audit_path=audit_path,
            output_path=result_path,
            evidence_path=evidence_path,
            evidence_signer=lambda data: sign(data, private_pem),
        )
    )
    store.complete(
        queued.job_id,
        worker_id="worker-evidence",
        state=JobState.SUCCEEDED,
        result=result.to_dict(),
    )
    client = TestClient(
        create_app(
            ApiSettings(
                database=database,
                scope_directory=scopes,
                api_key=API_KEY,
                api_key_scopes=SCOPES,
                evidence_directory=evidence_dir,
                evidence_public_key_pem=public_pem,
            )
        )
    )

    response = client.get(f"/api/v1/jobs/{queued.job_id}/evidence", headers=AUTH)

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["schema_name"] == "olympus.engine-run-evidence-verification"
    assert body["valid"] is True
    assert body["evidence"]["authorization"]["job_id"] == queued.job_id
    assert body["evidence"]["engine"]["name"] == "nmap"
    audit = [json.loads(line) for line in audit_path.read_text().splitlines()]
    assert any(
        record["execution_id"] == body["evidence"]["run_id"]
        and record["metadata"].get("evidence_sha256") == body["evidence_sha256"]
        for record in audit
    )
    report = (
        VulcanApplicationService()
        .report(
            VulcanReportRequest(
                engagement="synthetic",
                themis_result_paths=(result_path,),
                signed_manifest_paths=(auth_path,),
                trusted_manifest_public_key_pem=auth_public,
            )
        )
        .report
    )
    (provenance,) = report.authorization_provenance
    assert (
        provenance.job_id == queued.job_id and provenance.manifest_sha256 == signed.manifest_sha256
    )

    # The explanation of a finding names the engine run, from the same verified evidence.
    finding_id = result.to_dict()["findings"][0]["finding_id"]
    url = f"/api/v1/jobs/{queued.job_id}/findings/{finding_id}/explanation"
    explained = client.get(url, headers=AUTH).json()
    assert explained["run"]["engine"] == "nmap"
    assert explained["run"]["evidence_sha256"] == body["evidence_sha256"]
    assert any("simulated" in limit for limit in explained["limits"])
    assert client.get(url.replace(finding_id, "FND-2020-00001"), headers=AUTH).status_code == 404
    key_path = tmp_path / "evidence.pem"
    key_path.write_text(public_pem, encoding="utf-8")
    arguments = ["vulcan", "explain", "-i", str(result_path), "--format", "json"]
    arguments += ["--engine-evidence", str(evidence_path)]
    trusted = [*arguments, "--evidence-public-key", str(key_path)]
    shown = CliRunner().invoke(app, trusted)
    assert shown.exit_code == 0, shown.output
    assert json.loads(shown.stdout)[0]["run"] == explained["run"]
    assert "Run (signed" in CliRunner().invoke(app, [*trusted, "--format", "table"]).stdout
    key_path.write_text(auth_public, encoding="utf-8")
    assert CliRunner().invoke(app, trusted).exit_code == 2
    assert CliRunner().invoke(app, arguments).exit_code == 2

    document = json.loads(evidence_path.read_text(encoding="utf-8"))
    document["outcome"]["finding_count"] = 999
    evidence_path.write_text(json.dumps(document), encoding="utf-8")
    rejected = client.get(f"/api/v1/jobs/{queued.job_id}/evidence", headers=AUTH)
    assert rejected.status_code == 409
    assert rejected.json() == {"detail": "signed job evidence failed integrity verification"}


def test_job_evidence_server_configuration_is_paired_and_key_validated(tmp_path: Path) -> None:
    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir()
    scopes = tmp_path / "scopes"
    scopes.mkdir()
    base = {
        "database": tmp_path / "jobs.sqlite3",
        "scope_directory": scopes,
        "api_key": API_KEY,
    }
    _, public_pem = generate_keypair()

    with pytest.raises(ValueError) as directory_only:
        create_app(ApiSettings(**base, evidence_directory=evidence_dir))
    assert str(directory_only.value) == (
        "Themis evidence_directory and evidence_public_key_pem must be configured together"
    )

    with pytest.raises(ValueError) as key_only:
        create_app(ApiSettings(**base, evidence_public_key_pem=public_pem))
    assert str(key_only.value) == (
        "Themis evidence_directory and evidence_public_key_pem must be configured together"
    )

    with pytest.raises(ValueError) as invalid_key:
        create_app(
            ApiSettings(
                **base,
                evidence_directory=evidence_dir,
                evidence_public_key_pem="not-a-public-key",
            )
        )
    assert str(invalid_key.value).startswith("Themis evidence public key is invalid:")

    with pytest.raises(ValueError) as missing_directory:
        create_app(
            ApiSettings(
                **base,
                evidence_directory=tmp_path / "missing",
                evidence_public_key_pem=public_pem,
            )
        )
    expected_directory_error = "Themis evidence directory must be an existing non-symlink directory"
    assert str(missing_directory.value) == expected_directory_error

    evidence_file = tmp_path / "not-a-directory"
    evidence_file.write_text("not a directory", encoding="utf-8")
    with pytest.raises(ValueError) as file_directory:
        create_app(
            ApiSettings(
                **base,
                evidence_directory=evidence_file,
                evidence_public_key_pem=public_pem,
            )
        )
    assert str(file_directory.value) == expected_directory_error

    evidence_link = tmp_path / "evidence-link"
    evidence_link.symlink_to(evidence_dir, target_is_directory=True)
    with pytest.raises(ValueError) as symlink_directory:
        create_app(
            ApiSettings(
                **base,
                evidence_directory=evidence_link,
                evidence_public_key_pem=public_pem,
            )
        )
    assert str(symlink_directory.value) == expected_directory_error

    configured = create_app(
        ApiSettings(
            **base,
            evidence_directory=evidence_dir,
            evidence_public_key_pem=public_pem,
        )
    )
    assert any(route.path == "/api/v1/jobs/{job_id}/evidence" for route in configured.routes)


def _apollo_rules(tmp_path: Path) -> Path:
    directory = tmp_path / "apollo-rules"
    directory.mkdir(parents=True)
    (directory / "suspicious-process.yaml").write_text(
        json.dumps(
            {
                "schema_name": "olympus.apollo-rule",
                "schema_version": "1.0.0",
                "rule_id": "APL-API-TEST",
                "title": "Suspicious process",
                "event_type": "process.start",
                "conditions": {"image": "powershell.exe"},
                "severity": "high",
                "mitre_attack": ["T1059.001"],
            }
        ),
        encoding="utf-8",
    )
    return directory


def _apollo_event() -> dict[str, object]:
    return {
        "schema_name": "olympus.event",
        "schema_version": "1.0.0",
        "event_id": "EVT-2026-00001",
        "event_type": "process.start",
        "source": "apollo",
        "observed_at": "2026-11-01T09:00:00Z",
        "attributes": {"image": "powershell.exe"},
    }


def test_health_is_public_but_operational_routes_require_auth(tmp_path: Path) -> None:
    client = _client(tmp_path)
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert health.headers["cache-control"] == "no-store"
    assert health.headers["x-content-type-options"] == "nosniff"
    assert client.get("/ready").status_code == 401
    ready = client.get("/ready", headers=AUTH)
    assert ready.status_code == 200
    assert ready.json()["control_plane"] is True


def test_apollo_rules_and_evaluation_are_versioned_and_deterministic(tmp_path: Path) -> None:
    scopes = tmp_path / "scopes"
    _scope(scopes)
    client = TestClient(
        create_app(
            ApiSettings(
                database=tmp_path / "jobs.sqlite3",
                scope_directory=scopes,
                api_key=API_KEY,
                api_key_scopes=SCOPES,
                apollo_rules_directory=_apollo_rules(tmp_path),
            )
        )
    )

    listed = client.get("/api/v1/apollo/rules", headers=AUTH)
    assert listed.status_code == 200
    assert listed.json()["schema_name"] == "olympus.apollo-rule-list"
    assert listed.json()["schema_version"] == "1.1.0"
    assert listed.json()["rules"][0]["rule_id"] == "APL-API-TEST"

    evaluated = client.post(
        "/api/v1/apollo/evaluate", headers=AUTH, json={"events": [_apollo_event()]}
    )
    assert evaluated.status_code == 200, evaluated.text
    body = evaluated.json()
    assert body["schema_name"] == "olympus.apollo-evaluation"
    assert body["schema_version"] == "1.0.0"
    assert (body["rule_count"], body["event_count"], body["alert_count"]) == (1, 1, 1)
    assert body["alerts"][0]["alert_id"] == "ALT-A4FABDF3F2910D6C48B3F82F"
    assert body["alerts"][0]["event_id"] == "EVT-2026-00001"


def test_apollo_api_is_fail_closed_when_rule_pack_is_not_configured(tmp_path: Path) -> None:
    client = _client(tmp_path)
    response = client.get("/api/v1/apollo/rules", headers=AUTH)
    assert response.status_code == 503
    assert "not configured" in response.json()["detail"]


def test_metis_extract_is_versioned_offline_and_covers_every_format(tmp_path: Path) -> None:
    client = _client(tmp_path)

    text = client.post(
        "/api/v1/metis/extract",
        headers=AUTH,
        json={
            "source_format": "text",
            "text": "beacon to 203.0.113.9 from evil@bad.example, see CVE-2021-44228",
        },
    )
    assert text.status_code == 200, text.text
    body = text.json()
    assert body["schema_name"] == "olympus.metis-extraction"
    assert body["schema_version"] == "1.0.0"
    assert body["source_format"] == "text"
    kinds = {item["indicator_type"] for item in body["indicators"]}
    assert {"ipv4", "email", "domain", "cve"} <= kinds
    assert body["indicator_count"] == len(body["indicators"])
    assert body["skipped_count"] == 0

    stix_bundle = json.dumps(
        {
            "type": "bundle",
            "id": "bundle--11111111-1111-4111-8111-111111111111",
            "objects": [
                {
                    "type": "indicator",
                    "id": "indicator--22222222-2222-4222-8222-222222222222",
                    "pattern": "[ipv4-addr:value = '198.51.100.7']",
                    "pattern_type": "stix",
                }
            ],
        }
    )
    stix = client.post(
        "/api/v1/metis/extract",
        headers=AUTH,
        json={"source_format": "stix", "text": stix_bundle},
    )
    assert stix.status_code == 200, stix.text
    assert stix.json()["indicators"] == [{"indicator_type": "ipv4", "value": "198.51.100.7"}]

    misp_event = json.dumps(
        {
            "Event": {
                "Attribute": [
                    {"type": "domain", "value": "bad.example"},
                    {"type": "comment", "value": "analyst note"},
                ]
            }
        }
    )
    misp = client.post(
        "/api/v1/metis/extract",
        headers=AUTH,
        json={"source_format": "misp", "text": misp_event},
    )
    assert misp.status_code == 200, misp.text
    misp_body = misp.json()
    assert misp_body["indicators"] == [{"indicator_type": "domain", "value": "bad.example"}]
    assert misp_body["skipped_count"] == 1
    assert "analyst note" in misp_body["skipped"][0]["value"]


def test_metis_extract_rejects_malformed_structured_input(tmp_path: Path) -> None:
    client = _client(tmp_path)
    response = client.post(
        "/api/v1/metis/extract",
        headers=AUTH,
        json={"source_format": "stix", "text": "this is not a STIX bundle"},
    )
    assert response.status_code == 422


def test_metis_extract_requires_the_metis_read_scope(tmp_path: Path) -> None:
    scopes = tmp_path / "scopes"
    _scope(scopes)
    client = TestClient(
        create_app(
            ApiSettings(
                database=tmp_path / "jobs.sqlite3",
                scope_directory=scopes,
                api_key=API_KEY,
                api_key_scopes=("capabilities:read",),
            )
        )
    )
    response = client.post(
        "/api/v1/metis/extract",
        headers=AUTH,
        json={"source_format": "text", "text": "203.0.113.9"},
    )
    assert response.status_code == 403


def test_athena_profiles_are_versioned_and_target_free(tmp_path: Path) -> None:
    client = _client(tmp_path)
    response = client.get("/api/v1/athena/profiles", headers=AUTH)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["schema_name"] == "olympus.athena-profile-list"
    assert body["schema_version"] == "1.0.0"
    by_id = {profile["profile_id"]: profile for profile in body["profiles"]}
    assert {"light", "deep"} <= set(by_id)
    # Light is passive; deep adds the active AEGIS scan step.
    assert by_id["light"]["active"] is False
    assert by_id["deep"]["active"] is True
    assert "themis" in by_id["deep"]["adapters"]
    # Profiles never carry a target of their own.
    assert "targets" not in by_id["light"]


def test_athena_plan_builds_a_signable_plan_from_a_profile(tmp_path: Path) -> None:
    client = _client(tmp_path)
    response = client.post(
        "/api/v1/athena/plan",
        headers=AUTH,
        json={
            "profile": "light",
            "engagement_id": "ENG-2026-001",
            "approval_reference": "RoE-2026-001",
            "targets": [{"kind": "domain", "value": "app.example.com"}],
            "allowed_domains": ["example.com"],
            "report_formats": ["json", "markdown"],
            "confirmed": True,
        },
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["schema_name"] == "olympus.athena-plan"
    assert body["schema_version"] == "1.0.0"
    assert body["profile_id"] == "light"
    assert body["engagement_id"] == "ENG-2026-001"
    assert body["authorized"] is True
    assert body["adapters"] == ["dns", "web-headers", "whois"]
    assert body["targets"] == [{"kind": "domain", "value": "app.example.com"}]
    assert body["allowed_domains"] == ["example.com"]
    assert body["report_formats"] == ["json", "markdown"]
    assert len(body["plan_digest"]) == 64
    assert len(body["scope_digest"]) == 64
    # The returned document is the exact canonical plan and re-digests identically.
    plan_doc = json.loads(body["plan_json"])
    assert plan_doc["schema_name"] == "olympus.athena.plan"
    assert plan_doc["authorization"]["confirmed"] is True


def test_athena_plan_requires_confirmed_authorization(tmp_path: Path) -> None:
    client = _client(tmp_path)
    response = client.post(
        "/api/v1/athena/plan",
        headers=AUTH,
        json={
            "profile": "deep",
            "engagement_id": "ENG-1",
            "approval_reference": "RoE-1",
            "targets": [{"kind": "domain", "value": "app.example.com"}],
            "allowed_domains": ["example.com"],
            "confirmed": False,
        },
    )
    # A profile never self-authorizes a run: an unconfirmed request is rejected.
    assert response.status_code == 422


def test_athena_plan_rejects_an_out_of_scope_or_malformed_target(tmp_path: Path) -> None:
    client = _client(tmp_path)
    response = client.post(
        "/api/v1/athena/plan",
        headers=AUTH,
        json={
            "profile": "light",
            "engagement_id": "ENG-1",
            "approval_reference": "RoE-1",
            "targets": [{"kind": "domain", "value": "has space"}],
            "allowed_domains": ["example.com"],
            "confirmed": True,
        },
    )
    assert response.status_code == 422


def test_athena_endpoints_require_the_athena_read_scope(tmp_path: Path) -> None:
    scopes = tmp_path / "scopes"
    _scope(scopes)
    client = TestClient(
        create_app(
            ApiSettings(
                database=tmp_path / "jobs.sqlite3",
                scope_directory=scopes,
                api_key=API_KEY,
                api_key_scopes=("capabilities:read",),
            )
        )
    )
    assert client.get("/api/v1/athena/profiles", headers=AUTH).status_code == 403
    plan = client.post(
        "/api/v1/athena/plan",
        headers=AUTH,
        json={
            "profile": "light",
            "engagement_id": "ENG-1",
            "approval_reference": "RoE-1",
            "targets": [{"kind": "domain", "value": "app.example.com"}],
            "allowed_domains": ["example.com"],
            "confirmed": True,
        },
    )
    assert plan.status_code == 403


def test_argus_ct_subdomains_are_extracted_offline_and_versioned(tmp_path: Path) -> None:
    client = _client(tmp_path)
    payload = json.dumps(
        [
            {"name_value": "www.example.com\n*.api.example.com"},
            {"name_value": "mail.example.com"},
            {"name_value": "unrelated.test"},
        ]
    )
    response = client.post(
        "/api/v1/argus/ct-subdomains",
        headers=AUTH,
        json={"domain": "example.com", "payload": payload},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["schema_name"] == "olympus.argus-ct-subdomains"
    assert body["schema_version"] == "1.0.0"
    assert body["domain"] == "example.com"
    # In-domain only, wildcard normalized, deduplicated and sorted; out-of-domain dropped.
    assert body["subdomains"] == ["api.example.com", "mail.example.com", "www.example.com"]
    assert body["subdomain_count"] == 3


def test_argus_ct_rejects_a_non_json_payload(tmp_path: Path) -> None:
    client = _client(tmp_path)
    response = client.post(
        "/api/v1/argus/ct-subdomains",
        headers=AUTH,
        json={"domain": "example.com", "payload": "not json at all"},
    )
    assert response.status_code == 422


def test_argus_ct_requires_the_argus_read_scope(tmp_path: Path) -> None:
    scopes = tmp_path / "scopes"
    _scope(scopes)
    client = TestClient(
        create_app(
            ApiSettings(
                database=tmp_path / "jobs.sqlite3",
                scope_directory=scopes,
                api_key=API_KEY,
                api_key_scopes=("capabilities:read",),
            )
        )
    )
    response = client.post(
        "/api/v1/argus/ct-subdomains",
        headers=AUTH,
        json={"domain": "example.com", "payload": "[]"},
    )
    assert response.status_code == 403


def test_artemis_fingerprint_is_offline_and_versioned(tmp_path: Path) -> None:
    client = _client(tmp_path)
    response = client.post(
        "/api/v1/artemis/fingerprint",
        headers=AUTH,
        json={
            "url": "https://app.example.com/",
            "status": 200,
            "headers": {"Server": "nginx/1.25.3", "X-Powered-By": "PHP/8.2.0"},
            "body": "<html></html>",
        },
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["schema_name"] == "olympus.artemis-fingerprint"
    assert body["schema_version"] == "1.0.0"
    assert body["url"] == "https://app.example.com/"
    assert body["status"] == 200
    products = {fp["product"]: fp for fp in body["fingerprints"]}
    assert "nginx" in products and products["nginx"]["version"] == "1.25.3"
    assert "PHP" in products and products["PHP"]["version"] == "8.2.0"
    assert body["fingerprint_count"] == len(body["fingerprints"])


_EXPLAIN_FINDING = {
    "finding_id": "FND-2026-00001",
    "asset_id": "AST-1",
    "source": "artemis",
    "title": "RCE in widget",
    "severity": "high",
    "cvss": 9.8,
    "kev": True,
    "cve": ["CVE-2024-0001"],
    "cwe": ["CWE-89"],
    "evidence": ["ev-1"],
    "remediation": "Upgrade to 2.0",
}


def test_vulcan_explain_returns_the_versioned_contract(tmp_path: Path) -> None:
    client = _client(tmp_path)
    response = client.post("/api/v1/vulcan/explain", headers=AUTH, json=_EXPLAIN_FINDING)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["schema_name"] == "olympus.finding-explanation"
    assert body["schema_version"] == "1.2.0"
    # CVSS 9.8 -> base 98, above the KEV floor (95), no confidence nudge.
    assert body["risk_score"] == 98.0
    # Every claim is epistemically classified; the score is a deterministic result.
    classes = {s["epistemic_class"] for s in body["statements"]}
    assert "observed_evidence" in classes
    score_claim = next(s for s in body["statements"] if "risk score" in s["text"])
    assert score_claim["epistemic_class"] == "deterministic_result"
    # CWE-89 -> T1190 ATT&CK association, carried as a suggested correlation.
    assert body["attack"] and body["attack"][0]["technique"] == "T1190"
    assert all(
        s["epistemic_class"] != "observed_evidence"
        for s in body["statements"]
        if "ATT&CK" in s["text"]
    )


def test_vulcan_explain_requires_the_findings_read_scope(tmp_path: Path) -> None:
    scopes = tmp_path / "scopes"
    _scope(scopes)
    client = TestClient(
        create_app(
            ApiSettings(
                database=tmp_path / "jobs.sqlite3",
                scope_directory=scopes,
                api_key=API_KEY,
                api_key_scopes=("capabilities:read",),
            )
        )
    )
    response = client.post("/api/v1/vulcan/explain", headers=AUTH, json=_EXPLAIN_FINDING)
    assert response.status_code == 403


def test_vulcan_explain_api_matches_the_shared_core_and_cli(tmp_path: Path) -> None:
    # EXPL-2 parity: the API, the CLI and the core all render the same explanation.
    from olympus.core.models import Finding
    from olympus.vulcan.explain import explain_finding

    finding = Finding(**_EXPLAIN_FINDING)  # type: ignore[arg-type]
    expected = explain_finding(finding).to_dict()

    api = (
        _client(tmp_path).post("/api/v1/vulcan/explain", headers=AUTH, json=_EXPLAIN_FINDING).json()
    )
    assert api == expected

    bundle = tmp_path / "f.json"
    bundle.write_text(json.dumps([json.loads(finding.model_dump_json())]), encoding="utf-8")
    cli = CliRunner().invoke(app, ["vulcan", "explain", "-i", str(bundle), "--format", "json"])
    assert cli.exit_code == 0, cli.output
    assert json.loads(cli.stdout) == [expected]


def _correlate_finding(finding_id: str, source: str, asset_id: str = "AST-1") -> dict[str, object]:
    return {
        "finding_id": finding_id,
        "asset_id": asset_id,
        "source": source,
        "title": f"issue {finding_id}",
        "severity": "medium",
    }


def _correlate_indicator(value: str) -> dict[str, object]:
    return {
        "indicator_id": "ioc-" + "a" * 24,
        "indicator_type": "domain",
        "value": value,
        "source": "misp",
        "confidence": 80,
        "first_seen": "2026-01-01T00:00:00Z",
    }


def test_vulcan_correlate_returns_the_versioned_document(tmp_path: Path) -> None:
    client = _client(tmp_path)
    response = client.post(
        "/api/v1/vulcan/correlate",
        headers=AUTH,
        json={
            "findings": [
                _correlate_finding("F1", "argus"),
                _correlate_finding("F2", "themis"),
            ]
        },
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["schema_name"] == "olympus.correlations"
    assert body["schema_version"] == "1.0.0"
    assert body["count"] == 1
    only = body["correlations"][0]
    assert only["kind"] == "asset-overlap"
    assert only["epistemic_class"] == "deterministic_result"


def test_vulcan_correlate_ioc_event_from_indicators_and_events(tmp_path: Path) -> None:
    event = {
        "schema_name": "olympus.event",
        "schema_version": "1.0.0",
        "event_id": "EVT-2026-00009",
        "event_type": "dns.query",
        "source": "apollo",
        "observed_at": "2026-11-01T09:00:00Z",
        "asset_id": "AST-1",
        "attributes": {"query": "bad.example"},
    }
    client = _client(tmp_path)
    response = client.post(
        "/api/v1/vulcan/correlate",
        headers=AUTH,
        json={"indicators": [_correlate_indicator("bad.example")], "events": [event]},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["count"] == 1
    only = body["correlations"][0]
    assert only["kind"] == "ioc-event"
    # A CTI lead is a suggested correlation, never a deterministic fact.
    assert only["epistemic_class"] == "suggested_correlation"


def test_vulcan_correlate_rejects_an_empty_request(tmp_path: Path) -> None:
    client = _client(tmp_path)
    response = client.post("/api/v1/vulcan/correlate", headers=AUTH, json={})
    assert response.status_code == 422


def test_vulcan_correlate_requires_both_indicators_and_events(tmp_path: Path) -> None:
    client = _client(tmp_path)
    response = client.post(
        "/api/v1/vulcan/correlate",
        headers=AUTH,
        json={"indicators": [_correlate_indicator("bad.example")]},
    )
    assert response.status_code == 422


def test_vulcan_correlate_requires_the_findings_read_scope(tmp_path: Path) -> None:
    scopes = tmp_path / "scopes"
    _scope(scopes)
    client = TestClient(
        create_app(
            ApiSettings(
                database=tmp_path / "jobs.sqlite3",
                scope_directory=scopes,
                api_key=API_KEY,
                api_key_scopes=("capabilities:read",),
            )
        )
    )
    response = client.post(
        "/api/v1/vulcan/correlate",
        headers=AUTH,
        json={"findings": [_correlate_finding("F1", "argus")]},
    )
    assert response.status_code == 403


def test_artemis_fingerprint_rejects_an_invalid_status(tmp_path: Path) -> None:
    client = _client(tmp_path)
    response = client.post(
        "/api/v1/artemis/fingerprint",
        headers=AUTH,
        json={"url": "https://x.example/", "status": 999, "headers": {}},
    )
    assert response.status_code == 422


def test_artemis_fingerprint_requires_the_artemis_read_scope(tmp_path: Path) -> None:
    scopes = tmp_path / "scopes"
    _scope(scopes)
    client = TestClient(
        create_app(
            ApiSettings(
                database=tmp_path / "jobs.sqlite3",
                scope_directory=scopes,
                api_key=API_KEY,
                api_key_scopes=("capabilities:read",),
            )
        )
    )
    response = client.post(
        "/api/v1/artemis/fingerprint",
        headers=AUTH,
        json={"url": "https://x.example/", "status": 200, "headers": {}},
    )
    assert response.status_code == 403


def test_shared_key_defaults_to_capabilities_read_only(tmp_path: Path) -> None:
    scopes = tmp_path / "scopes"
    _scope(scopes)
    client = TestClient(
        create_app(
            ApiSettings(
                database=tmp_path / "jobs.sqlite3",
                scope_directory=scopes,
                api_key=API_KEY,
            )
        )
    )
    assert client.get("/api/v1/capabilities", headers=AUTH).status_code == 200
    denied = client.post(
        "/api/v1/jobs",
        headers=AUTH,
        json={
            "scanner": "nmap",
            "target": "127.0.0.1",
            "scope_id": "engagement",
            "authorized": True,
        },
    )
    assert denied.status_code == 403
    assert "jobs:write" in denied.json()["detail"]


def test_api_rejects_excess_concurrent_requests_and_audits_them(
    tmp_path: Path, monkeypatch
) -> None:
    scopes = tmp_path / "scopes"
    _scope(scopes)
    audit_path = tmp_path / "api-audit.jsonl"
    client = TestClient(
        create_app(
            ApiSettings(
                database=tmp_path / "jobs.sqlite3",
                scope_directory=scopes,
                api_key=API_KEY,
                api_key_scopes=SCOPES,
                audit_path=audit_path,
                max_concurrent_requests=1,
            )
        )
    )
    entered = threading.Event()
    release = threading.Event()
    original_submit = ThemisJobStore.submit

    def delayed_submit(self, **kwargs):
        entered.set()
        assert release.wait(timeout=5)
        return original_submit(self, **kwargs)

    monkeypatch.setattr(ThemisJobStore, "submit", delayed_submit)
    payload = {
        "scanner": "nmap",
        "target": "127.0.0.1",
        "scope_id": "engagement",
        "authorized": True,
    }
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(client.post, "/api/v1/jobs", headers=AUTH, json=payload)
        assert entered.wait(timeout=5)
        overloaded = client.post("/api/v1/jobs", headers=AUTH, json=payload)
        assert overloaded.status_code == 503
        assert overloaded.headers["retry-after"] == "1"
        assert overloaded.headers["x-request-id"]
        release.set()
        accepted = first.result(timeout=5)

    assert accepted.status_code == 201
    audit = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
    assert any(record["outcome"] == "503" for record in audit)


def test_api_concurrency_limit_is_bounded_and_rejects_booleans(tmp_path: Path) -> None:
    for invalid in (0, -1, 4_097, True):
        settings = ApiSettings(
            database=tmp_path / "jobs.sqlite3",
            scope_directory=tmp_path,
            api_key=API_KEY,
            max_concurrent_requests=invalid,
        )
        try:
            settings.validate()
        except ValueError as exc:
            assert "max_concurrent_requests" in str(exc)
        else:
            raise AssertionError(f"accepted invalid concurrency limit {invalid!r}")


def test_api_accepts_minimum_concurrency_limit(tmp_path: Path) -> None:
    scope_directory = tmp_path / "scopes"
    scope_directory.mkdir()
    settings = ApiSettings(
        database=tmp_path / "jobs.sqlite3",
        scope_directory=scope_directory,
        api_key=API_KEY,
        max_concurrent_requests=1,
    )
    settings.validate()


@pytest.mark.parametrize(
    "setting_name",
    (
        "scope_directory",
        "findings_directory",
        "baseline_findings_directory",
        "incidents_directory",
        "apollo_rules_directory",
    ),
)
@pytest.mark.parametrize("broken", (False, True))
def test_api_rejects_symlinked_directories(tmp_path: Path, setting_name: str, broken: bool) -> None:
    scope_directory = tmp_path / "scopes"
    scope_directory.mkdir()
    target_directory = tmp_path / "target"
    target_directory.mkdir()
    linked_directory = tmp_path / "linked"
    try:
        linked_directory.symlink_to(
            tmp_path / "missing" if broken else target_directory,
            target_is_directory=True,
        )
    except (NotImplementedError, OSError) as exc:
        pytest.skip(f"directory symlinks are unavailable: {exc}")

    directory_settings = {setting_name: linked_directory}
    if setting_name == "scope_directory":
        scope_directory = linked_directory
        directory_settings = {}
    settings = ApiSettings(
        database=tmp_path / "jobs.sqlite3",
        scope_directory=scope_directory,
        api_key=API_KEY,
        **directory_settings,
    )
    with pytest.raises(ValueError, match="non-symlink directory"):
        settings.validate()


def test_shared_key_scopes_reject_empty_or_unknown_grants(tmp_path: Path) -> None:
    for invalid in ((), ("jobs:admin",), (42,)):
        settings = ApiSettings(
            database=tmp_path / "jobs.sqlite3",
            scope_directory=tmp_path,
            api_key=API_KEY,
            api_key_scopes=invalid,
        )
        try:
            settings.validate()
        except ValueError:
            pass
        else:
            raise AssertionError(f"accepted invalid shared-key scopes {invalid!r}")


def test_authenticated_job_lifecycle_uses_registered_scope(tmp_path: Path) -> None:
    client = _client(tmp_path)
    payload = {
        "scanner": "nmap",
        "target": "127.0.0.1",
        "target_kind": "host",
        "scope_id": "engagement",
        "authorized": True,
    }
    submitted = client.post("/api/v1/jobs", headers=AUTH, json=payload)
    assert submitted.status_code == 201, submitted.text
    job_id = submitted.json()["job_id"]
    listed = client.get("/api/v1/jobs?state=queued", headers=AUTH)
    assert listed.status_code == 200 and listed.json()["count"] == 1
    assert client.get(f"/api/v1/jobs/{job_id}", headers=AUTH).status_code == 200
    cancelled = client.post(f"/api/v1/jobs/{job_id}/cancel", headers=AUTH)
    assert cancelled.status_code == 200
    assert cancelled.json()["state"] == "cancelled"


def test_api_refuses_unconfirmed_or_unregistered_work(tmp_path: Path) -> None:
    client = _client(tmp_path)
    payload = {
        "scanner": "nmap",
        "target": "127.0.0.1",
        "scope_id": "missing",
        "authorized": False,
    }
    assert client.post("/api/v1/jobs", headers=AUTH, json=payload).status_code == 403
    payload["authorized"] = True
    assert client.post("/api/v1/jobs", headers=AUTH, json=payload).status_code == 404
    payload["scope_id"] = "../escape"
    assert client.post("/api/v1/jobs", headers=AUTH, json=payload).status_code == 422


def test_api_rejects_symlink_scope_and_oversized_body(tmp_path: Path) -> None:
    client = _client(tmp_path)
    real = _scope(tmp_path / "outside", "real")
    (tmp_path / "scopes" / "linked.json").symlink_to(real)
    payload = {
        "scanner": "nmap",
        "target": "127.0.0.1",
        "scope_id": "linked",
        "authorized": True,
    }
    assert client.post("/api/v1/jobs", headers=AUTH, json=payload).status_code == 404
    headers = {**AUTH, "Content-Length": str(64 * 1024 + 1)}
    assert client.post("/api/v1/jobs", headers=headers, json=payload).status_code == 413


def test_api_rejects_chunked_body_without_content_length(tmp_path: Path) -> None:
    client = _client(tmp_path)

    def oversized_chunks():  # type: ignore[no-untyped-def]
        for _ in range(65):
            yield b"x" * 1024

    response = client.post(
        "/api/v1/jobs",
        headers={**AUTH, "Content-Type": "application/json"},
        content=oversized_chunks(),
    )
    assert response.status_code == 413
    assert response.json() == {"detail": "request body too large"}


def test_api_rejects_invalid_content_length(tmp_path: Path) -> None:
    client = _client(tmp_path)
    response = client.post(
        "/api/v1/jobs",
        headers={**AUTH, "Content-Length": "-1", "Content-Type": "application/json"},
        content=b"{}",
    )
    assert response.status_code == 413


def test_cli_requires_secret_and_tls_for_remote_bind(tmp_path: Path) -> None:
    runner = CliRunner()
    scopes = tmp_path / "scopes"
    scopes.mkdir()
    missing = runner.invoke(app, ["themis", "api", "--scope-directory", str(scopes)])
    assert missing.exit_code == 2
    assert "OLYMPUS_THEMIS_API_KEY" in missing.output
    assert "--identities" in missing.output
    remote = runner.invoke(
        app,
        ["themis", "api", "--scope-directory", str(scopes), "--host", "0.0.0.0"],  # noqa: S104
        env={"OLYMPUS_AEGIS_API_KEY": API_KEY},
    )
    assert remote.exit_code == 2
    assert "require TLS" in remote.output


def test_resubmitting_with_an_idempotency_key_returns_the_same_job(tmp_path: Path) -> None:
    client = _client(tmp_path)
    payload = {
        "scanner": "nmap",
        "target": "127.0.0.1",
        "scope_id": "engagement",
        "authorized": True,
        "idempotency_key": "ticket-4711",
    }
    first = client.post("/api/v1/jobs", headers=AUTH, json=payload)
    second = client.post("/api/v1/jobs", headers=AUTH, json=payload)
    assert first.status_code == 201 and second.status_code == 201
    assert first.json()["job_id"] == second.json()["job_id"]
    assert client.get("/api/v1/jobs", headers=AUTH).json()["count"] == 1

    conflicting = dict(payload, target="127.0.0.2")
    assert client.post("/api/v1/jobs", headers=AUTH, json=conflicting).status_code == 409


def _cors_client(tmp_path: Path, origins: tuple[str, ...]) -> TestClient:
    scopes = tmp_path / "scopes"
    _scope(scopes)
    return TestClient(
        create_app(
            ApiSettings(
                database=tmp_path / "jobs.sqlite3",
                scope_directory=scopes,
                api_key=API_KEY,
                api_key_scopes=SCOPES,
                cors_allowed_origins=origins,
            )
        )
    )


def test_cors_disabled_by_default_emits_no_header(tmp_path: Path) -> None:
    client = _client(tmp_path)
    response = client.get("/api/v1/jobs", headers={**AUTH, "Origin": "https://app.example.com"})
    assert response.status_code == 200
    assert "access-control-allow-origin" not in response.headers


def test_cors_allows_only_the_listed_origin(tmp_path: Path) -> None:
    allowed = "https://console.example.com"
    client = _cors_client(tmp_path, (allowed,))

    # A browser preflight from the listed origin is cleared with that exact origin.
    preflight = client.options(
        "/api/v1/jobs",
        headers={
            "Origin": allowed,
            "Access-Control-Request-Method": "POST",
        },
    )
    assert preflight.headers.get("access-control-allow-origin") == allowed
    assert preflight.headers["access-control-allow-origin"] != "*"

    # An actual authenticated request echoes the same exact origin, never a wildcard.
    actual = client.get("/api/v1/jobs", headers={**AUTH, "Origin": allowed})
    assert actual.status_code == 200
    assert actual.headers.get("access-control-allow-origin") == allowed


def test_cors_never_reflects_an_unlisted_origin(tmp_path: Path) -> None:
    client = _cors_client(tmp_path, ("https://console.example.com",))
    hostile = "https://evil.example.net"

    preflight = client.options(
        "/api/v1/jobs",
        headers={"Origin": hostile, "Access-Control-Request-Method": "POST"},
    )
    assert preflight.headers.get("access-control-allow-origin") != hostile
    assert "access-control-allow-origin" not in preflight.headers

    actual = client.get("/api/v1/jobs", headers={**AUTH, "Origin": hostile})
    assert actual.status_code == 200
    assert "access-control-allow-origin" not in actual.headers


def test_cors_validation_rejects_wildcard_and_malformed_origins(tmp_path: Path) -> None:
    scopes = tmp_path / "scopes"
    _scope(scopes)
    for invalid in (
        "*",
        "https://app.example.com/",
        "https://app.example.com/path",
        "ftp://app.example.com",
        "https://",
        "app.example.com",
        "https://app.example.com:99999",
        "https://user:pass@app.example.com",
    ):
        settings = ApiSettings(
            database=tmp_path / "jobs.sqlite3",
            scope_directory=scopes,
            api_key=API_KEY,
            api_key_scopes=SCOPES,
            cors_allowed_origins=(invalid,),
        )
        with pytest.raises(ValueError, match="cors_allowed_origins"):
            settings.validate()


def test_cli_rejects_wildcard_cors_origin(tmp_path: Path) -> None:
    runner = CliRunner()
    scopes = tmp_path / "scopes"
    _scope(scopes)
    result = runner.invoke(
        app,
        [
            "themis",
            "api",
            "--scope-directory",
            str(scopes),
            "--database",
            str(tmp_path / "jobs.sqlite3"),
            "--cors-allow-origin",
            "*",
        ],
        env={"OLYMPUS_THEMIS_API_KEY": API_KEY},
    )
    assert result.exit_code == 2
    assert "cors_allowed_origins" in result.output


def test_submission_validates_the_attempt_budget(tmp_path: Path) -> None:
    client = _client(tmp_path)
    payload = {
        "scanner": "nmap",
        "target": "127.0.0.1",
        "scope_id": "engagement",
        "authorized": True,
        "max_attempts": 99,
    }
    assert client.post("/api/v1/jobs", headers=AUTH, json=payload).status_code == 422
    accepted = client.post("/api/v1/jobs", headers=AUTH, json=dict(payload, max_attempts=3))
    assert accepted.status_code == 201
    assert accepted.json()["max_attempts"] == 3


def test_the_api_never_publishes_server_filesystem_paths(tmp_path: Path) -> None:
    client = _client(tmp_path)
    submitted = client.post(
        "/api/v1/jobs",
        headers=AUTH,
        json={
            "scanner": "nmap",
            "target": "127.0.0.1",
            "scope_id": "engagement",
            "authorized": True,
        },
    )
    assert submitted.status_code == 201
    body = submitted.json()
    assert body["scope_name"] == "engagement.json"
    assert "scope_path" not in body
    assert str(tmp_path) not in submitted.text
    listed = client.get("/api/v1/jobs", headers=AUTH)
    assert str(tmp_path) not in listed.text
    assert listed.json()["schema_version"] == "4.0.0"


def test_engagements_are_readable_over_the_api(tmp_path: Path) -> None:
    client, engagement = _engagements_client(tmp_path)
    listed = client.get("/api/v1/engagements", headers=AUTH)
    assert listed.status_code == 200
    body = listed.json()
    assert body["schema_name"] == "olympus.themis-engagement-list"
    assert body["count"] == 1
    assert body["engagements"][0]["engagement_id"] == engagement.engagement_id

    shown = client.get(f"/api/v1/engagements/{engagement.engagement_id}", headers=AUTH)
    assert shown.status_code == 200
    assert shown.json()["schema_name"] == "olympus.engagement"
    assert shown.json()["name"] == "Acme web"
    # An unknown engagement is an honest 404, never a silent empty record.
    assert client.get("/api/v1/engagements/ENG-2000-00000", headers=AUTH).status_code == 404


def test_engagement_routes_report_when_the_store_is_not_configured(tmp_path: Path) -> None:
    client = _client(tmp_path)  # no engagements_database wired
    unavailable = client.get("/api/v1/engagements", headers=AUTH)
    assert unavailable.status_code == 503
    assert "not configured" in unavailable.json()["detail"]


def test_engagement_read_requires_its_own_scope(tmp_path: Path) -> None:
    from olympus.themis.identity import IdentityRegister, add_identity, save_register

    scopes = tmp_path / "scopes"
    _scope(scopes)
    _seed_engagement(tmp_path)
    register = IdentityRegister(identities=[])
    register, secret = add_identity(register, identity_id="runner", scopes=["jobs:write"])
    register_path = tmp_path / "identities.json"
    save_register(register_path, register)
    client = TestClient(
        create_app(
            ApiSettings(
                database=tmp_path / "jobs.sqlite3",
                scope_directory=scopes,
                identities_path=register_path,
                engagements_database=tmp_path / ENGAGEMENTS_DB_NAME,
            )
        )
    )
    denied = client.get("/api/v1/engagements", headers={"X-Olympus-API-Key": secret})
    assert denied.status_code == 403
    assert "engagements:read" in denied.json()["detail"]


def test_submission_is_scope_checked_against_its_engagement(tmp_path: Path) -> None:
    client, engagement = _engagements_client(tmp_path)
    base = {
        "scanner": "nmap",
        "scope_id": "engagement",
        "authorized": True,
        "engagement_id": engagement.engagement_id,
    }
    in_scope = client.post(
        "/api/v1/jobs",
        headers=AUTH,
        json={**base, "target": "www.acme.test", "target_kind": "domain"},
    )
    assert in_scope.status_code == 201, in_scope.text

    out_of_scope = client.post(
        "/api/v1/jobs",
        headers=AUTH,
        json={**base, "target": "evil.test", "target_kind": "domain"},
    )
    assert out_of_scope.status_code == 422
    assert "outside the engagement scope" in out_of_scope.json()["detail"]

    # An explicitly excluded host is refused even though its parent is included.
    excluded = client.post(
        "/api/v1/jobs",
        headers=AUTH,
        json={**base, "target": "https://vpn.acme.test/login", "target_kind": "url"},
    )
    assert excluded.status_code == 422

    # An unknown engagement id is refused before any job is queued.
    unknown = client.post(
        "/api/v1/jobs",
        headers=AUTH,
        json={**base, "engagement_id": "ENG-2000-00000", "target": "www.acme.test"},
    )
    assert unknown.status_code == 404


def test_api_requires_verifies_and_binds_signed_manifest(tmp_path: Path) -> None:
    scopes = tmp_path / "scopes"
    _scope(scopes)
    engagement = _seed_engagement(tmp_path)
    private_key, public_key = generate_keypair()
    now = datetime.now(UTC)
    manifest = EngagementManifest(
        engagement_id=engagement.engagement_id,
        client="Acme",
        owner="Security Owner",
        approver="Authorized Approver",
        contract_id="CONTRACT-API-01",
        scope=engagement.scope,
        valid_from=now - timedelta(minutes=1),
        expires_at=now + timedelta(hours=1),
        allowed_techniques=("nmap",),
    )
    signed = SignedEngagementManifest.sign_manifest(manifest, private_key_pem=private_key)
    client = TestClient(
        create_app(
            ApiSettings(
                database=tmp_path / "jobs.sqlite3",
                scope_directory=scopes,
                api_key=API_KEY,
                api_key_scopes=SCOPES,
                engagements_database=tmp_path / ENGAGEMENTS_DB_NAME,
                trusted_manifest_public_key_pem=public_key,
            )
        )
    )
    payload = {
        "scanner": "nmap",
        "target": "www.acme.test",
        "target_kind": "domain",
        "scope_id": "engagement",
        "authorized": True,
        "engagement_id": engagement.engagement_id,
    }
    missing = client.post("/api/v1/jobs", headers=AUTH, json=payload)
    assert missing.status_code == 403
    accepted = client.post(
        "/api/v1/jobs",
        headers=AUTH,
        json={**payload, "signed_manifest": signed.model_dump(mode="json")},
    )
    assert accepted.status_code == 201, accepted.text
    assert accepted.json()["manifest_sha256"] == signed.manifest_sha256

    revocations = SqliteEngagementStore(tmp_path / ENGAGEMENTS_DB_NAME)
    try:
        retained = revocations.authorize_stored_manifest(
            signed.manifest_sha256,
            trusted_public_key_pem=public_key,
            target="www.acme.test",
            technique="nmap",
            now=datetime.now(UTC),
        )
        assert retained.manifest_id == signed.manifest.manifest_id
        revocations.revoke_manifest(signed, trusted_public_key_pem=public_key)
    finally:
        revocations.close()
    revoked = client.post(
        "/api/v1/jobs",
        headers=AUTH,
        json={**payload, "signed_manifest": signed.model_dump(mode="json")},
    )
    assert revoked.status_code == 403
    assert "revoked" in revoked.json()["detail"]

    wrong_scanner = client.post(
        "/api/v1/jobs",
        headers=AUTH,
        json={**payload, "scanner": "nuclei", "signed_manifest": signed.model_dump(mode="json")},
    )
    assert wrong_scanner.status_code == 403


def test_api_rejects_manifest_when_no_trusted_key_is_configured(tmp_path: Path) -> None:
    client, engagement = _engagements_client(tmp_path)
    private_key, _ = generate_keypair()
    now = datetime.now(UTC)
    signed = SignedEngagementManifest.sign_manifest(
        EngagementManifest(
            engagement_id=engagement.engagement_id,
            client="Acme",
            owner="Owner",
            approver="Approver",
            contract_id="CONTRACT-API-02",
            scope=engagement.scope,
            valid_from=now - timedelta(minutes=1),
            expires_at=now + timedelta(hours=1),
            allowed_techniques=("nmap",),
        ),
        private_key_pem=private_key,
    )
    response = client.post(
        "/api/v1/jobs",
        headers=AUTH,
        json={
            "scanner": "nmap",
            "target": "www.acme.test",
            "target_kind": "domain",
            "scope_id": "engagement",
            "authorized": True,
            "engagement_id": engagement.engagement_id,
            "signed_manifest": signed.model_dump(mode="json"),
        },
    )
    assert response.status_code == 400


# --------------------------------------------------------------------------- #
# API-2: passive offline slices for Helios, Hermes and Proteus
# --------------------------------------------------------------------------- #


def _restricted_client(tmp_path: Path) -> TestClient:
    scopes = tmp_path / "scopes"
    _scope(scopes)
    return TestClient(
        create_app(
            ApiSettings(
                database=tmp_path / "jobs.sqlite3",
                scope_directory=scopes,
                api_key=API_KEY,
                api_key_scopes=("capabilities:read",),
            )
        )
    )


def test_helios_identifies_a_service_from_a_banner_offline(tmp_path: Path) -> None:
    client = _client(tmp_path)
    response = client.post(
        "/api/v1/helios/identify-service",
        headers=AUTH,
        json={"banner": "SSH-2.0-OpenSSH_9.6", "port": 22},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["schema_name"] == "olympus.helios-service-identification"
    assert body["service"] == "ssh"
    assert body["product"] == "OpenSSH_9.6"  # product read from the volunteered banner
    assert body["identified_from"] == "banner"  # the banner is evidence, not the port
    assert body["risky"] is False  # ssh is not in the risky-exposure set


def test_helios_falls_back_to_the_port_and_says_so(tmp_path: Path) -> None:
    client = _client(tmp_path)
    # No banner: the port is a convention, reported honestly as the weaker source.
    response = client.post("/api/v1/helios/identify-service", headers=AUTH, json={"port": 22})
    body = response.json()
    assert body["service"] == "ssh"
    assert body["identified_from"] == "port"
    assert body["product"] is None  # a port never fabricates a product claim


def test_helios_unknown_banner_is_not_upgraded_into_a_claim(tmp_path: Path) -> None:
    client = _client(tmp_path)
    response = client.post(
        "/api/v1/helios/identify-service",
        headers=AUTH,
        json={"banner": "something entirely unrecognised"},
    )
    body = response.json()
    assert body["service"] == "unknown"
    assert body["identified_from"] == "none"


def test_helios_empty_request_is_rejected(tmp_path: Path) -> None:
    client = _client(tmp_path)
    response = client.post("/api/v1/helios/identify-service", headers=AUTH, json={})
    assert response.status_code == 422


def test_helios_requires_the_helios_read_scope(tmp_path: Path) -> None:
    client = _restricted_client(tmp_path)
    response = client.post("/api/v1/helios/identify-service", headers=AUTH, json={"port": 22})
    assert response.status_code == 403


def test_hermes_scan_returns_masked_secrets_offline(tmp_path: Path) -> None:
    client = _client(tmp_path)
    secret = "AKIA" + "Z" * 16  # an AWS-key-shaped token
    response = client.post(
        "/api/v1/hermes/scan-text",
        headers=AUTH,
        json={"text": f"aws_key = {secret}", "path": "config.env"},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["schema_name"] == "olympus.hermes-secret-scan"
    assert body["finding_count"] >= 1
    # The raw secret is never echoed back — only a masked rendering leaves the server.
    assert secret not in response.text
    assert all("…" in f["masked"] or "*" in f["masked"] for f in body["findings"])


def test_hermes_clean_text_reports_no_findings(tmp_path: Path) -> None:
    client = _client(tmp_path)
    response = client.post(
        "/api/v1/hermes/scan-text",
        headers=AUTH,
        json={"text": "just an ordinary line of prose", "path": "notes.txt"},
    )
    assert response.status_code == 200
    assert response.json()["finding_count"] == 0


def test_hermes_requires_the_hermes_read_scope(tmp_path: Path) -> None:
    client = _restricted_client(tmp_path)
    response = client.post(
        "/api/v1/hermes/scan-text", headers=AUTH, json={"text": "x", "path": "p"}
    )
    assert response.status_code == 403


def test_proteus_validates_and_normalizes_campaign_metadata(tmp_path: Path) -> None:
    client = _client(tmp_path)
    response = client.post(
        "/api/v1/proteus/validate-campaign",
        headers=AUTH,
        json={
            "engagement": "ACME Q4",
            "subject": "Security awareness check",
            "sender": "Training@Acme.TEST",
            "landing_url": "https://training.acme.test/learn",
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["schema_name"] == "olympus.proteus-campaign-validation"
    assert body["valid"] is True
    assert body["sender"] == "Training@acme.test"  # domain normalized (lower-cased)


def test_proteus_rejects_malformed_campaign_metadata(tmp_path: Path) -> None:
    client = _client(tmp_path)
    response = client.post(
        "/api/v1/proteus/validate-campaign",
        headers=AUTH,
        json={
            "engagement": "ACME",
            "subject": "hi",
            "sender": "not-an-email",
            "landing_url": "https://training.acme.test/learn",
        },
    )
    assert response.status_code == 422


def test_proteus_requires_the_proteus_read_scope(tmp_path: Path) -> None:
    client = _restricted_client(tmp_path)
    response = client.post(
        "/api/v1/proteus/validate-campaign",
        headers=AUTH,
        json={
            "engagement": "ACME",
            "subject": "hi",
            "sender": "training@acme.test",
            "landing_url": "https://training.acme.test/learn",
        },
    )
    assert response.status_code == 403


def test_engines_preflight_reports_readiness_without_running_a_scan(tmp_path: Path) -> None:
    # Read-only engine readiness (TOOLS-4.1): the mandatory engines are always required and the
    # test sandbox lacks them, so the verdict is "not ready" with exit_code 8 — and no scan runs.
    client = _client(tmp_path)
    response = client.get("/api/v1/engines/preflight", headers=AUTH)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["schema_name"] == "olympus.engine-preflight"
    assert set(body["required"]) >= {"nmap", "nuclei", "httpx"}
    assert body["ready"] is False
    assert body["exit_code"] == 8
    assert body["blocking"]


def test_engines_preflight_adds_a_named_governed_scanner(tmp_path: Path) -> None:
    # A governed, non-mandatory scanner named by the caller is required for that run too.
    client = _client(tmp_path)
    response = client.get("/api/v1/engines/preflight", headers=AUTH, params={"scanner": "nikto"})
    assert response.status_code == 200, response.text
    assert "nikto" in response.json()["required"]


def test_engines_preflight_allow_missing_never_waives_a_named_scanner(tmp_path: Path) -> None:
    # TOOLS-4.1 API parity: ?allow_missing=true is limited to OPTIONAL dependencies. An
    # explicitly-named scanner is always required (as the previous test states), so even with
    # the opt-in nikto and the mandatory baseline both BLOCK (exit_code 8); nothing degrades.
    client = _client(tmp_path)
    response = client.get(
        "/api/v1/engines/preflight",
        headers=AUTH,
        params={"scanner": "nikto", "allow_missing": "true"},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["degraded"] == []  # the named scanner is never degraded
    assert {engine["name"] for engine in body["blocking"]} == {"nmap", "nuclei", "httpx", "nikto"}
    assert body["exit_code"] == 8  # a named/mandatory engine is never waived


def test_engines_preflight_rejects_a_malformed_scanner_name(tmp_path: Path) -> None:
    client = _client(tmp_path)
    response = client.get(
        "/api/v1/engines/preflight", headers=AUTH, params={"scanner": "Invalid Name"}
    )
    assert response.status_code == 422


def test_engines_preflight_requires_the_capabilities_read_scope(tmp_path: Path) -> None:
    scopes = tmp_path / "scopes"
    _scope(scopes)
    client = TestClient(
        create_app(
            ApiSettings(
                database=tmp_path / "jobs.sqlite3",
                scope_directory=scopes,
                api_key=API_KEY,
                api_key_scopes=("jobs:read",),
            )
        )
    )
    response = client.get("/api/v1/engines/preflight", headers=AUTH)
    assert response.status_code == 403


def test_api_preserves_each_blocking_reason(tmp_path, blocking_preflight):
    response = _client(tmp_path).get(
        "/api/v1/engines/preflight?scanner=nmap&allow_missing=true", headers=AUTH
    )
    assert response.status_code == 200
    body = response.json()
    assert body["exit_code"] == 8 and not body["ready"] and not body["degraded"]
    assert body["blocking"][0]["state"] == blocking_preflight.blocking[0].state.value


def test_api_stores_engine_options_and_refuses_those_outside_the_limits(tmp_path: Path) -> None:
    client = _client(tmp_path)
    payload = {
        "scanner": "nuclei",
        "target": "127.0.0.1",
        "scope_id": "engagement",
        "authorized": True,
        "engine_profile": "quick",
        "timeout_seconds": 600,
    }
    created = client.post("/api/v1/jobs", headers=AUTH, json=payload)
    assert created.status_code == 201, created.text
    assert (created.json()["engine_profile"], created.json()["timeout_seconds"]) == ("quick", 600)
    for wrong in ({"engine_profile": "all"}, {"timeout_seconds": 3601}, {"args": ["-x"]}):
        refused = client.post("/api/v1/jobs", headers=AUTH, json={**payload, **wrong})
        assert refused.status_code == 422, refused.text


def test_api_answers_503_when_the_queue_is_full(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("THEMIS_MAX_QUEUED_JOBS", "1")
    client = _client(tmp_path)
    payload = {
        "scanner": "nmap",
        "target": "127.0.0.1",
        "scope_id": "engagement",
        "authorized": True,
        "idempotency_key": "ticket-1",
    }
    assert client.post("/api/v1/jobs", headers=AUTH, json=payload).status_code == 201
    full = client.post("/api/v1/jobs", headers=AUTH, json={**payload, "idempotency_key": "t-2"})
    assert full.status_code == 503
    assert full.headers["retry-after"] == "60"
    assert "queue is full" in full.json()["detail"]
    assert client.post("/api/v1/jobs", headers=AUTH, json=payload).status_code == 201
