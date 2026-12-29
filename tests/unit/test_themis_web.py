"""Web-security and job-lifecycle tests for the native THEMIS web control plane.

The acceptance criterion for ROADMAP ``WEB-A`` is that a job started from the
browser is indistinguishable, by policy and by audit, from one started on the
command line, and that the web-security (headers, CSRF, authz) and the
job-lifecycle/cancellation paths pass. These tests pin exactly that.
"""

from __future__ import annotations

import json
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from olympus.cli import app
from olympus.core.enums import Source
from olympus.core.models import EngagementScope, Finding
from olympus.core.signing import generate_keypair, sign
from olympus.engagements.manifest import EngagementManifest, SignedEngagementManifest
from olympus.engagements.store import ENGAGEMENTS_DB_NAME, SqliteEngagementStore
from olympus.engines.evidence import attempt_evidence_path
from olympus.themis.api import ApiSettings, create_app
from olympus.themis.application import ThemisApplicationService, ThemisRunRequest
from olympus.themis.identity import SCOPES, IdentityRegister, add_identity, save_register
from olympus.themis.jobs import JobState, ThemisJobStore
from olympus.themis.web import SESSION_COOKIE, create_web_app
from olympus.themis.web_nav import NAV_ENTRIES, active_href
from olympus.themis.web_text import human_label

API_KEY = "a" * 32
# A browser speaks to the web app over HTTPS, so the Secure session cookie is
# sent back; an http base_url would silently drop it (which is the point).
BASE = "https://testserver"


def _scope(directory: Path, name: str = "engagement") -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / f"{name}.json").write_text(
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


def _settings(tmp_path: Path, **overrides: object) -> ApiSettings:
    scopes = tmp_path / "scopes"
    _scope(scopes)
    base = {
        "database": tmp_path / "jobs.sqlite3",
        "scope_directory": scopes,
        "api_key": API_KEY,
        "api_key_scopes": SCOPES,
        "audit_path": tmp_path / "audit.log",
    }
    base.update(overrides)
    return ApiSettings(**base)  # type: ignore[arg-type]


def _client(tmp_path: Path, **overrides: object) -> TestClient:
    return TestClient(create_web_app(_settings(tmp_path, **overrides)), base_url=BASE)


def _login(client: TestClient, api_key: str = API_KEY) -> None:
    response = client.post("/login", data={"api_key": api_key}, follow_redirects=False)
    assert response.status_code == 303, response.text


def _csrf(client: TestClient) -> str:
    page = client.get("/assessments/new")
    assert page.status_code == 200, page.text
    match = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text)
    assert match is not None
    return match.group(1)


def _apollo_rules(tmp_path: Path) -> Path:
    directory = tmp_path / "apollo-rules"
    directory.mkdir(parents=True)
    (directory / "web-rule.yaml").write_text(
        json.dumps(
            {
                "schema_name": "olympus.apollo-rule",
                "schema_version": "1.0.0",
                "rule_id": "APL-WEB-TEST",
                "title": "Web test rule",
                "event_type": "process.start",
                "conditions": {"image": "powershell.exe"},
                "severity": "high",
                "mitre_attack": ["T1059.001"],
            }
        ),
        encoding="utf-8",
    )
    return directory


def _apollo_event_json() -> str:
    return json.dumps(
        {
            "schema_name": "olympus.event",
            "schema_version": "1.0.0",
            "event_id": "EVT-2026-00002",
            "event_type": "process.start",
            "source": "apollo",
            "observed_at": "2026-11-01T09:00:00Z",
            "attributes": {"image": "powershell.exe"},
        }
    )


def _submit(client: TestClient, csrf: str, **overrides: str) -> str:
    payload = {
        "scanner": "nmap",
        "target": "127.0.0.1",
        "target_kind": "host",
        "scope_id": "engagement",
        "authorized": "on",
        "csrf_token": csrf,
    }
    payload.update(overrides)
    response = client.post("/jobs", data=payload, follow_redirects=False)
    assert response.status_code == 303, response.text
    return response.headers["location"].rsplit("/", 1)[-1]


def test_pages_require_a_session_and_health_is_public(tmp_path: Path) -> None:
    client = _client(tmp_path)
    assert client.get("/health").status_code == 200
    for route in ("/", "/jobs", "/assessments/new"):
        redirect = client.get(route, follow_redirects=False)
        assert redirect.status_code == 303
        assert redirect.headers["location"] == "/login"


def test_apollo_web_lists_rules_and_evaluates_normalized_events(tmp_path: Path) -> None:
    client = _client(tmp_path, apollo_rules_directory=_apollo_rules(tmp_path))
    _login(client)
    page = client.get("/apollo")
    assert page.status_code == 200
    assert "APL-WEB-TEST" in page.text
    match = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text)
    assert match is not None

    result = client.post(
        "/apollo/evaluate",
        data={"csrf_token": match.group(1), "events": _apollo_event_json()},
    )
    assert result.status_code == 200, result.text
    assert "1 event(s) evaluated · 1 alert(s)" in result.text
    assert "EVT-2026-00002" in result.text
    assert "T1059.001" in result.text


def test_apollo_web_requires_run_scope_for_evaluation(tmp_path: Path) -> None:
    client = _client(
        tmp_path,
        api_key_scopes=("apollo:read",),
        apollo_rules_directory=_apollo_rules(tmp_path),
    )
    _login(client)
    page = client.get("/apollo")
    assert page.status_code == 200
    assert "not granted" in page.text
    assert client.post("/apollo/evaluate", data={"events": _apollo_event_json()}).status_code == 403


def test_metis_web_extracts_indicators_and_reports_skipped_elements(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    page = client.get("/metis")
    assert page.status_code == 200
    assert "Metis CTI extraction workbench" in page.text
    match = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text)
    assert match is not None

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
    result = client.post(
        "/metis/extract",
        data={"csrf_token": match.group(1), "source_format": "misp", "text": misp_event},
    )
    assert result.status_code == 200, result.text
    assert "1 indicator(s)" in result.text
    assert "bad.example" in result.text
    assert "1 skipped" in result.text
    assert "analyst note" in result.text


def test_metis_web_reports_malformed_input_without_crashing(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    page = client.get("/metis")
    match = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text)
    assert match is not None
    result = client.post(
        "/metis/extract",
        data={"csrf_token": match.group(1), "source_format": "stix", "text": "not a bundle"},
    )
    assert result.status_code == 422
    assert "invalid for the selected format" in result.text


def test_metis_web_rejects_a_forged_csrf_token(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    result = client.post(
        "/metis/extract",
        data={"csrf_token": "forged", "source_format": "text", "text": "203.0.113.9"},
    )
    assert result.status_code == 403


def test_athena_web_builds_a_plan_from_a_profile(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    page = client.get("/athena")
    assert page.status_code == 200
    assert "Athena assessment planner" in page.text
    # Both profiles are listed, target-free.
    assert "Light scan" in page.text and "Deep scan" in page.text
    match = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text)
    assert match is not None

    result = client.post(
        "/athena/plan",
        data={
            "csrf_token": match.group(1),
            "profile": "light",
            "engagement": "ENG-2026-001",
            "approval": "RoE-2026-001",
            "targets": "domain:app.example.com\nurl:https://app.example.com/login",
            "allowed_domains": "example.com",
            "report_formats": "json, markdown",
            "confirm": "on",
        },
    )
    assert result.status_code == 200, result.text
    assert "ENG-2026-001" in result.text
    # Plan and scope digests (64 hex) are shown for integrity.
    assert re.search(r"[0-9a-f]{64}", result.text) is not None
    assert "olympus.athena.plan" in result.text  # the embedded plan document


def test_athena_web_refuses_to_build_without_confirmed_authorization(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    page = client.get("/athena")
    match = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text)
    assert match is not None
    result = client.post(
        "/athena/plan",
        data={
            "csrf_token": match.group(1),
            "profile": "light",
            "engagement": "ENG-1",
            "approval": "RoE-1",
            "targets": "domain:app.example.com",
            "allowed_domains": "example.com",
            # confirm omitted: a profile never self-authorizes a run.
        },
    )
    assert result.status_code == 422
    assert "Authorization must be confirmed" in result.text


def test_athena_web_reports_a_malformed_target_with_a_static_message(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    page = client.get("/athena")
    match = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text)
    assert match is not None
    result = client.post(
        "/athena/plan",
        data={
            "csrf_token": match.group(1),
            "profile": "light",
            "engagement": "ENG-1",
            "approval": "RoE-1",
            "targets": "ftp:bad-target",
            "allowed_domains": "example.com",
            "confirm": "on",
        },
    )
    assert result.status_code == 422
    # The error is a static, structural statement; no plan is built.
    assert "target kind must be" in result.text
    assert "Plan document" not in result.text


def test_athena_web_requires_the_athena_read_scope(tmp_path: Path) -> None:
    client = _client(tmp_path, api_key_scopes=("capabilities:read",))
    _login(client)
    assert client.get("/athena").status_code == 403
    assert client.post("/athena/plan", data={"csrf_token": "x"}).status_code == 403


def test_athena_web_rejects_a_forged_csrf_token(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    result = client.post(
        "/athena/plan",
        data={
            "csrf_token": "forged",
            "profile": "light",
            "engagement": "ENG-1",
            "approval": "RoE-1",
            "targets": "domain:app.example.com",
            "allowed_domains": "example.com",
            "confirm": "on",
        },
    )
    assert result.status_code == 403


def test_argus_web_extracts_subdomains_from_a_ct_export(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    page = client.get("/argus")
    assert page.status_code == 200
    assert "Argus Certificate Transparency workbench" in page.text
    match = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text)
    assert match is not None
    payload = json.dumps(
        [
            {"name_value": "www.example.com\n*.api.example.com"},
            {"name_value": "unrelated.test"},
        ]
    )
    result = client.post(
        "/argus/ct-subdomains",
        data={"csrf_token": match.group(1), "domain": "example.com", "payload": payload},
    )
    assert result.status_code == 200, result.text
    assert "2 subdomain(s)" in result.text
    assert "<code>api.example.com</code>" in result.text
    assert "<code>www.example.com</code>" in result.text
    # The out-of-domain name is dropped from the result (the payload textarea
    # legitimately echoes the submitted JSON, so only the result table is checked).
    assert "<code>unrelated.test</code>" not in result.text


def test_argus_web_reports_a_non_json_payload(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    page = client.get("/argus")
    match = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text)
    assert match is not None
    result = client.post(
        "/argus/ct-subdomains",
        data={"csrf_token": match.group(1), "domain": "example.com", "payload": "nope"},
    )
    assert result.status_code == 422
    assert "not a valid Certificate Transparency JSON array" in result.text


def test_argus_web_requires_the_argus_read_scope(tmp_path: Path) -> None:
    client = _client(tmp_path, api_key_scopes=("capabilities:read",))
    _login(client)
    assert client.get("/argus").status_code == 403
    assert client.post("/argus/ct-subdomains", data={"csrf_token": "x"}).status_code == 403


def test_argus_web_rejects_a_forged_csrf_token(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    result = client.post(
        "/argus/ct-subdomains",
        data={"csrf_token": "forged", "domain": "example.com", "payload": "[]"},
    )
    assert result.status_code == 403


def test_artemis_web_fingerprints_a_pasted_response(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    page = client.get("/artemis")
    assert page.status_code == 200
    assert "Artemis response fingerprint workbench" in page.text
    match = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text)
    assert match is not None
    result = client.post(
        "/artemis/fingerprint",
        data={
            "csrf_token": match.group(1),
            "url": "https://app.example.com/",
            "status": "200",
            "headers": "Server: nginx/1.25.3\nX-Powered-By: PHP/8.2.0",
            "body": "<html></html>",
        },
    )
    assert result.status_code == 200, result.text
    assert "nginx" in result.text and "1.25.3" in result.text
    assert "PHP" in result.text


def test_artemis_web_reports_a_malformed_header_line(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    page = client.get("/artemis")
    match = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text)
    assert match is not None
    result = client.post(
        "/artemis/fingerprint",
        data={
            "csrf_token": match.group(1),
            "url": "https://app.example.com/",
            "status": "200",
            "headers": "this-is-not-a-header-line",
        },
    )
    assert result.status_code == 422
    assert "each header line must be" in result.text


def test_artemis_web_requires_the_artemis_read_scope(tmp_path: Path) -> None:
    client = _client(tmp_path, api_key_scopes=("capabilities:read",))
    _login(client)
    assert client.get("/artemis").status_code == 403
    assert client.post("/artemis/fingerprint", data={"csrf_token": "x"}).status_code == 403


def test_artemis_web_rejects_a_forged_csrf_token(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    result = client.post(
        "/artemis/fingerprint",
        data={
            "csrf_token": "forged",
            "url": "https://app.example.com/",
            "status": "200",
            "headers": "Server: nginx",
        },
    )
    assert result.status_code == 403


def test_security_headers_and_csp_are_restrictive(tmp_path: Path) -> None:
    response = _client(tmp_path).get("/login")
    csp = response.headers["content-security-policy"]
    assert "default-src 'none'" in csp
    assert "script-src 'self'" in csp
    assert "'unsafe-inline'" not in csp
    assert "frame-ancestors 'none'" in csp
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["cache-control"] == "no-store"


def test_web_rejects_and_audits_requests_over_the_concurrency_limit(
    tmp_path: Path, monkeypatch
) -> None:
    client = _client(tmp_path, max_concurrent_requests=1)
    _login(client)
    entered = threading.Event()
    release = threading.Event()
    original_list = ThemisJobStore.list

    def delayed_list(self, *, limit=100, state=None):
        entered.set()
        assert release.wait(timeout=5)
        return original_list(self, limit=limit, state=state)

    monkeypatch.setattr(ThemisJobStore, "list", delayed_list)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(client.get, "/jobs")
        assert entered.wait(timeout=5)
        overloaded = client.get("/jobs")
        assert overloaded.status_code == 503
        assert overloaded.headers["retry-after"] == "1"
        assert overloaded.headers["x-request-id"]
        assert "default-src 'none'" in overloaded.headers["content-security-policy"]
        release.set()
        accepted = first.result(timeout=5)

    assert accepted.status_code == 200
    audit = [
        json.loads(line)
        for line in (tmp_path / "audit.log").read_text(encoding="utf-8").splitlines()
    ]
    assert any(record["outcome"] == "503" for record in audit)


def test_login_sets_a_hardened_session_cookie_and_rejects_bad_credentials(
    tmp_path: Path,
) -> None:
    client = _client(tmp_path)
    bad = client.post("/login", data={"api_key": "wrong"}, follow_redirects=False)
    assert bad.status_code == 401
    assert SESSION_COOKIE not in client.cookies

    good = client.post("/login", data={"api_key": API_KEY}, follow_redirects=False)
    assert good.status_code == 303
    cookie_header = good.headers["set-cookie"].lower()
    assert "httponly" in cookie_header
    assert "secure" in cookie_header
    assert "samesite=strict" in cookie_header


def test_logout_revokes_the_session_server_side_and_leaves_others_signed_in(
    tmp_path: Path,
) -> None:
    """A copied cookie must stop working at logout, not at its eight-hour expiry (SEC-6)."""
    app = create_web_app(_settings(tmp_path))
    operator = TestClient(app, base_url=BASE)
    colleague = TestClient(app, base_url=BASE)
    _login(operator)
    _login(colleague)
    stolen = operator.cookies[SESSION_COOKIE]
    assert operator.get("/jobs", follow_redirects=False).status_code == 200

    assert operator.post("/logout", follow_redirects=False).status_code == 303

    thief = TestClient(app, base_url=BASE, cookies={SESSION_COOKIE: stolen})
    replay = thief.get("/jobs", follow_redirects=False)
    assert replay.status_code == 303
    assert replay.headers["location"] == "/login"
    assert colleague.get("/jobs", follow_redirects=False).status_code == 200


def test_sign_in_with_the_default_scope_lands_on_a_usable_page(tmp_path: Path) -> None:
    """``capabilities:read`` is the shared-key default: no 403 loop after login (WEB-10)."""
    client = _client(tmp_path, api_key_scopes=("capabilities:read",))
    _login(client)
    landing = client.get("/", follow_redirects=False)
    assert landing.status_code == 303
    assert landing.headers["location"] == "/tools"
    assert client.get("/tools").status_code == 200

    other = _client(tmp_path, api_key_scopes=("metis:read",))
    _login(other)
    assert other.get("/", follow_redirects=False).status_code == 403


def test_state_changing_posts_require_a_valid_csrf_token(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    _csrf(client)  # establish the session page
    rejected = client.post(
        "/jobs",
        data={
            "scanner": "nmap",
            "target": "127.0.0.1",
            "scope_id": "engagement",
            "authorized": "on",
            "csrf_token": "forged",
        },
        follow_redirects=False,
    )
    assert rejected.status_code == 403


def test_submission_requires_confirmed_authorization(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    csrf = _csrf(client)
    unconfirmed = client.post(
        "/jobs",
        data={
            "scanner": "nmap",
            "target": "127.0.0.1",
            "scope_id": "engagement",
            "csrf_token": csrf,
        },
        follow_redirects=False,
    )
    assert unconfirmed.status_code == 400
    assert "authorization" in unconfirmed.text.lower()


def test_browser_job_is_identical_to_a_cli_or_api_job(tmp_path: Path) -> None:
    """A job queued in the browser is visible and identical through the API."""
    settings = _settings(tmp_path)
    web = TestClient(create_web_app(settings), base_url=BASE)
    api = TestClient(create_app(settings))
    _login(web)
    job_id = _submit(web, _csrf(web))

    through_api = api.get(f"/api/v1/jobs/{job_id}", headers={"X-Olympus-API-Key": API_KEY})
    assert through_api.status_code == 200
    body = through_api.json()
    assert body["scanner"] == "nmap"
    assert body["target"] == "127.0.0.1"
    assert body["scope_name"] == "engagement.json"
    assert body["authorized"] is True
    # The server filesystem path never leaves the store, on either interface.
    assert "scope_path" not in body
    assert str(tmp_path) not in web.get("/jobs").text


def test_job_lifecycle_cancel_and_sse_stream(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    csrf = _csrf(client)
    job_id = _submit(client, csrf)

    assert client.get(f"/jobs/{job_id}").status_code == 200
    cancelled = client.post(
        f"/jobs/{job_id}/cancel", data={"csrf_token": csrf}, follow_redirects=False
    )
    assert cancelled.status_code == 303

    with client.stream("GET", f"/jobs/{job_id}/events") as stream:
        assert stream.status_code == 200
        assert stream.headers["content-type"].startswith("text/event-stream")
        body = "".join(stream.iter_text())
    assert '"state": "cancelled"' in body
    assert '"terminal": true' in body
    assert body.rstrip().endswith("data: terminal")
    # WEB-A-01: each state event carries an id the browser echoes as
    # Last-Event-ID, and a retry hint shortens the reconnect gap.
    assert "id: cancelled" in body
    assert "retry:" in body


def test_sse_resume_from_last_event_id_does_not_replay(tmp_path: Path) -> None:
    # WEB-A-01 visible resume: a reconnect carrying the last delivered state id
    # resumes without replaying the state the client already has.
    client = _client(tmp_path)
    _login(client)
    csrf = _csrf(client)
    job_id = _submit(client, csrf)
    client.post(f"/jobs/{job_id}/cancel", data={"csrf_token": csrf}, follow_redirects=False)
    with client.stream(
        "GET", f"/jobs/{job_id}/events", headers={"Last-Event-ID": "cancelled"}
    ) as stream:
        assert stream.status_code == 200
        body = "".join(stream.iter_text())
    # The already-seen state is not re-sent, but the terminal end still arrives.
    assert '"state": "cancelled"' not in body
    assert body.rstrip().endswith("data: terminal")


def test_sse_reports_a_missing_job_without_leaking(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    with client.stream("GET", "/jobs/THEMIS-00000000000000000000000000000000/events") as stream:
        assert stream.status_code == 200
        body = "".join(stream.iter_text())
    assert "job not found" in body


def test_target_influenced_text_is_defanged_in_the_page(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    csrf = _csrf(client)
    hostile = "example.com\x1b[31m<script>alert(1)</script>"
    job_id = _submit(client, csrf, target=hostile, target_kind="domain")
    page = client.get(f"/jobs/{job_id}")
    assert page.status_code == 200
    # No raw escape byte and no executable markup survive into the page.
    assert "\x1b" not in page.text
    assert "<script>alert(1)</script>" not in page.text
    assert "&lt;script&gt;" in page.text


def test_scope_based_authorization_is_enforced(tmp_path: Path) -> None:
    """A read-only identity can browse but cannot queue or cancel work."""
    register = IdentityRegister(identities=[])
    register, secret = add_identity(register, identity_id="viewer", scopes=["jobs:read"])
    register_path = tmp_path / "identities.json"
    save_register(register_path, register)
    client = TestClient(
        create_web_app(_settings(tmp_path, api_key="", identities_path=register_path)),
        base_url=BASE,
    )
    _login(client, secret)
    assert client.get("/jobs").status_code == 200
    # The write form itself is gated on jobs:write.
    assert client.get("/assessments/new", follow_redirects=False).status_code == 403


def test_oversized_body_is_refused(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    response = client.post(
        "/jobs",
        headers={
            "Content-Length": str(64 * 1024 + 1),
            "Content-Type": "application/x-www-form-urlencoded",
        },
        content=b"x",
    )
    assert response.status_code == 413


def test_cli_web_requires_secret_and_tls_for_remote_bind(tmp_path: Path) -> None:
    runner = CliRunner()
    scopes = tmp_path / "scopes"
    scopes.mkdir()
    missing = runner.invoke(app, ["themis", "web", "--scope-directory", str(scopes)])
    assert missing.exit_code == 2
    assert "OLYMPUS_THEMIS_API_KEY" in missing.output
    remote = runner.invoke(
        app,
        ["themis", "web", "--scope-directory", str(scopes), "--host", "0.0.0.0"],  # noqa: S104
        env={"OLYMPUS_THEMIS_API_KEY": API_KEY},
    )
    assert remote.exit_code == 2
    assert "require TLS" in remote.output

    missing_key = runner.invoke(
        app,
        [
            "themis",
            "web",
            "--scope-directory",
            str(scopes),
            "--engagement-storage",
            str(tmp_path),
            "--manifest-public-key",
            str(tmp_path / "missing-public-key.pem"),
        ],
        env={"OLYMPUS_THEMIS_API_KEY": API_KEY},
    )
    assert missing_key.exit_code == 2
    assert "missing-public-key.pem" in missing_key.output


def _seed_engagement(tmp_path: Path) -> str:
    from olympus.core.models import Engagement, EngagementScope
    from olympus.engagements.store import ENGAGEMENTS_DB_NAME, SqliteEngagementStore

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
    return engagement.engagement_id


def _engagements_client(tmp_path: Path) -> tuple[TestClient, str]:
    engagement_id = _seed_engagement(tmp_path)
    client = _client(tmp_path, engagements_database=tmp_path / ENGAGEMENTS_DB_NAME)
    return client, engagement_id


def _signed_web_client(
    tmp_path: Path,
    *,
    expires_at: datetime | None = None,
    allowed_techniques: tuple[str, ...] = ("nmap",),
) -> tuple[TestClient, SignedEngagementManifest, str, str]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    engagement_id = _seed_engagement(tmp_path)
    private_key, public_key = generate_keypair()
    now = datetime.now(UTC)
    signed = SignedEngagementManifest.sign_manifest(
        EngagementManifest(
            engagement_id=engagement_id,
            client="Acme",
            owner="Security Owner",
            approver="Authorized Approver",
            contract_id="CONTRACT-WEB-01",
            scope=EngagementScope(included=("acme.test",), excluded=("vpn.acme.test",)),
            valid_from=now - timedelta(hours=2),
            expires_at=expires_at or now + timedelta(hours=1),
            allowed_techniques=allowed_techniques,
        ),
        private_key_pem=private_key,
    )
    client = _client(
        tmp_path,
        engagements_database=tmp_path / ENGAGEMENTS_DB_NAME,
        trusted_manifest_public_key_pem=public_key,
    )
    return client, signed, engagement_id, public_key


def test_web_requires_verifies_and_binds_signed_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from olympus.themis.web_views import assessments

    monkeypatch.setattr(assessments, "_ready_scanner_names", lambda: {"nmap"})
    client, signed, engagement_id, public_key = _signed_web_client(tmp_path)
    (tmp_path / "scopes/engagement.json").write_text(
        json.dumps(
            {
                "schema_name": "olympus.themis-scope",
                "schema_version": "1.0.0",
                "allowed_domains": ["acme.test"],
            }
        ),
        encoding="utf-8",
    )
    _login(client)
    csrf = _csrf(client)
    form = client.get("/assessments/new")
    assert 'name="signed_manifest"' in form.text

    base = {
        "scanner": "nmap",
        "target": "www.acme.test",
        "target_kind": "domain",
        "scope_id": "engagement",
        "engagement_id": engagement_id,
        "authorized": "on",
        "csrf_token": csrf,
    }
    missing = client.post("/jobs", data=base, follow_redirects=False)
    assert missing.status_code == 403
    assert "signed engagement manifest is required" in missing.text

    document = signed.model_dump_json()
    preview = _preview(
        client,
        csrf,
        activity="network",
        scanner="nmap",
        target="www.acme.test",
        target_kind="domain",
        engagement_id=engagement_id,
        signed_manifest=document,
    )
    assert preview.status_code == 200, preview.text
    assert signed.manifest_sha256 in preview.text

    accepted = client.post(
        "/jobs", data={**base, "signed_manifest": document}, follow_redirects=False
    )
    assert accepted.status_code == 303, accepted.text
    job_id = accepted.headers["location"].rsplit("/", 1)[-1]
    assert ThemisJobStore(tmp_path / "jobs.sqlite3").get(job_id).manifest_sha256 == (
        signed.manifest_sha256
    )
    audit = (tmp_path / "audit.log").read_text(encoding="utf-8")
    assert "signature_envelope" not in audit
    assert "CONTRACT-WEB-01" not in audit

    retained = SqliteEngagementStore(tmp_path / ENGAGEMENTS_DB_NAME)
    try:
        stored = retained.authorize_stored_manifest(
            signed.manifest_sha256,
            trusted_public_key_pem=public_key,
            target="www.acme.test",
            technique="nmap",
            now=datetime.now(UTC),
        )
    finally:
        retained.close()
    assert stored.manifest_id == signed.manifest.manifest_id


def test_web_manifest_gate_rejects_tampering_expiry_revocation_and_wrong_tool(
    tmp_path: Path,
) -> None:
    client, signed, engagement_id, public_key = _signed_web_client(tmp_path)
    _login(client)
    csrf = _csrf(client)
    base = {
        "scanner": "nmap",
        "target": "www.acme.test",
        "target_kind": "domain",
        "scope_id": "engagement",
        "engagement_id": engagement_id,
        "authorized": "on",
        "csrf_token": csrf,
    }

    tampered = signed.model_dump(mode="json")
    tampered["manifest"]["client"] = "Mallory"
    rejected = client.post("/jobs", data={**base, "signed_manifest": json.dumps(tampered)})
    assert rejected.status_code == 403
    assert "digest" in rejected.text

    wrong_tool = client.post(
        "/jobs",
        data={**base, "scanner": "nuclei", "signed_manifest": signed.model_dump_json()},
    )
    assert wrong_tool.status_code == 403

    outside_scope = client.post(
        "/jobs",
        data={**base, "target": "evil.test", "signed_manifest": signed.model_dump_json()},
    )
    assert outside_scope.status_code == 422
    assert "outside the selected engagement" in outside_scope.text

    store = SqliteEngagementStore(tmp_path / ENGAGEMENTS_DB_NAME)
    try:
        store.revoke_manifest(signed, trusted_public_key_pem=public_key)
    finally:
        store.close()
    revoked = client.post("/jobs", data={**base, "signed_manifest": signed.model_dump_json()})
    assert revoked.status_code == 403
    assert "revoked" in revoked.text

    expired_client, expired, expired_engagement, _ = _signed_web_client(
        tmp_path / "expired", expires_at=datetime.now(UTC) - timedelta(minutes=1)
    )
    _login(expired_client)
    expired_response = expired_client.post(
        "/jobs",
        data={
            **base,
            "engagement_id": expired_engagement,
            "csrf_token": _csrf(expired_client),
            "signed_manifest": expired.model_dump_json(),
        },
    )
    assert expired_response.status_code == 403


def test_web_rejects_manifest_when_no_trusted_key_is_configured(tmp_path: Path) -> None:
    client, signed, engagement_id, _ = _signed_web_client(tmp_path / "signed")
    del client
    untrusted = _client(
        tmp_path,
        engagements_database=tmp_path / "signed" / ENGAGEMENTS_DB_NAME,
    )
    _login(untrusted)
    response = untrusted.post(
        "/jobs",
        data={
            "scanner": "nmap",
            "target": "www.acme.test",
            "target_kind": "domain",
            "scope_id": "engagement",
            "engagement_id": engagement_id,
            "authorized": "on",
            "csrf_token": _csrf(untrusted),
            "signed_manifest": signed.model_dump_json(),
        },
    )
    assert response.status_code == 400
    assert "no trusted approver key" in response.text


def test_engagements_are_browsable_in_the_web_ui(tmp_path: Path) -> None:
    client, engagement_id = _engagements_client(tmp_path)
    _login(client)
    listing = client.get("/engagements")
    assert listing.status_code == 200
    assert engagement_id in listing.text
    assert "acme.test" in listing.text
    detail = client.get(f"/engagements/{engagement_id}")
    assert detail.status_code == 200
    assert "Acme web" in detail.text
    assert "vpn.acme.test" in detail.text  # the excluded entry is shown


def test_engagements_page_states_when_not_configured(tmp_path: Path) -> None:
    client = _client(tmp_path)  # no engagement store wired
    _login(client)
    page = client.get("/engagements")
    assert page.status_code == 200
    assert "No engagement store is configured" in page.text


def test_empty_configured_engagement_store_is_distinct_from_unavailable(tmp_path: Path) -> None:
    from olympus.engagements.store import SqliteEngagementStore

    database = tmp_path / "engagements.db"
    SqliteEngagementStore(database).close()
    client = _client(tmp_path, engagements_database=database)
    _login(client)
    page = client.get("/engagements")
    assert page.status_code == 200
    assert "No engagements yet" in page.text
    assert "store is unavailable" not in page.text


def test_corrupt_engagement_store_is_reported_unavailable_not_empty(tmp_path: Path) -> None:
    database = tmp_path / "engagements.db"
    database.write_bytes(b"not a SQLite database")
    client = _client(tmp_path, engagements_database=database)
    _login(client)
    page = client.get("/engagements")
    assert page.status_code == 200
    assert "configured engagement store is unavailable" in page.text
    assert "No engagements yet" not in page.text
    form = client.get("/assessments/new")
    assert "engagement scope choices cannot be verified" in form.text


def test_new_assessment_offers_engagements_and_enforces_their_scope(tmp_path: Path) -> None:
    client, engagement_id = _engagements_client(tmp_path)
    _login(client)
    form = client.get("/assessments/new")
    assert form.status_code == 200
    assert engagement_id in form.text

    csrf = _csrf(client)
    rejected = client.post(
        "/jobs",
        data={
            "scanner": "nmap",
            "target": "evil.test",
            "target_kind": "domain",
            "scope_id": "engagement",
            "engagement_id": engagement_id,
            "authorized": "on",
            "csrf_token": csrf,
        },
        follow_redirects=False,
    )
    assert rejected.status_code == 422
    assert "outside the selected engagement" in rejected.text

    accepted = client.post(
        "/jobs",
        data={
            "scanner": "nmap",
            "target": "www.acme.test",
            "target_kind": "domain",
            "scope_id": "engagement",
            "engagement_id": engagement_id,
            "authorized": "on",
            "csrf_token": csrf,
        },
        follow_redirects=False,
    )
    assert accepted.status_code == 303, accepted.text


def test_tools_page_reflects_the_real_capability_inventory(tmp_path: Path) -> None:
    """The Tools page is a faithful projection of the capability system."""
    from olympus.integrations.capabilities import CapabilityState, inventory

    client = _client(tmp_path)
    _login(client)
    page = client.get("/tools")
    assert page.status_code == 200

    expected = inventory()
    # Every catalogued engine is rendered — the list is not hardcoded in the GUI.
    for capability in expected:
        assert capability.name in page.text

    ready = sum(1 for item in expected if item.ready)
    adapter_missing = sum(1 for item in expected if item.state is CapabilityState.ADAPTER_MISSING)
    # Exactly the ready engines carry the "runnable here: yes" flag, and every
    # non-adapted engine is labelled as such: a non-adapted scanner can never
    # appear executable (ROADMAP WEB-D acceptance criterion).
    assert page.text.count("cap-flag-yes") == ready
    assert page.text.count("No Olympus adapter") == adapter_missing
    assert ">" + str(len(expected)) + "<" in page.text  # catalogued count tile


def test_tools_page_requires_the_capabilities_scope(tmp_path: Path) -> None:
    register = IdentityRegister(identities=[])
    register, secret = add_identity(register, identity_id="runner", scopes=["jobs:read"])
    register_path = tmp_path / "identities.json"
    save_register(register_path, register)
    client = TestClient(
        create_web_app(_settings(tmp_path, api_key="", identities_path=register_path)),
        base_url=BASE,
    )
    _login(client, secret)
    assert client.get("/tools", follow_redirects=False).status_code == 403


def test_tools_page_exposes_shared_degraded_engine_preflight(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Web renders the same optional-only degraded verdict as CLI/API (TOOLS-4.1)."""
    from olympus.core.exit_codes import ExitCode
    from olympus.engines.doctor import EngineState, EngineStatus
    from olympus.engines.preflight import PreflightVerdict

    missing_optional = EngineStatus(
        name="katana",
        mandatory=False,
        state=EngineState.MISSING,
        detail="katana is not on PATH",
        install_command="go install github.com/projectdiscovery/katana/cmd/katana@v1.4.0",
    )

    def _degraded(env, scanner, *, allow_missing=False):  # type: ignore[no-untyped-def]
        assert scanner is None
        assert allow_missing is True
        return PreflightVerdict(
            exit_code=ExitCode.PARTIAL,
            required=("katana",),
            blocking=(),
            degraded=(missing_optional,),
        )

    monkeypatch.setattr("olympus.engines.preflight.preflight_for_scanner", _degraded)
    client = _client(tmp_path)
    _login(client)
    page = client.get("/tools?preflight=1&allow_missing=true")
    assert page.status_code == 200
    assert "Degraded · exit 5" in page.text
    assert "Coverage is incomplete" in page.text
    assert "katana" in page.text
    assert "allow_missing" in page.text and "checked" in page.text


def test_tools_preflight_rejects_unknown_engine_without_inspection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _must_not_run(*args, **kwargs):  # type: ignore[no-untyped-def]
        raise AssertionError("unknown engine must be rejected before host inspection")

    monkeypatch.setattr("olympus.themis.web_views.overview.engine_preflight_summary", _must_not_run)
    client = _client(tmp_path)
    _login(client)
    page = client.get("/tools?preflight=1&engine=not-governed")
    assert page.status_code == 200
    assert "Unknown governed engine" in page.text


def test_engagement_pages_require_the_engagements_scope(tmp_path: Path) -> None:
    from olympus.engagements.store import ENGAGEMENTS_DB_NAME

    _seed_engagement(tmp_path)
    register = IdentityRegister(identities=[])
    register, secret = add_identity(register, identity_id="runner", scopes=["jobs:read"])
    register_path = tmp_path / "identities.json"
    save_register(register_path, register)
    client = TestClient(
        create_web_app(
            _settings(
                tmp_path,
                api_key="",
                identities_path=register_path,
                engagements_database=tmp_path / ENGAGEMENTS_DB_NAME,
            )
        ),
        base_url=BASE,
    )
    _login(client, secret)
    assert client.get("/engagements", follow_redirects=False).status_code == 403


# --- Guided New Assessment flow (ROADMAP WEB-E) -----------------------------


def _preview(client: TestClient, csrf: str, **overrides: str) -> httpx.Response:
    payload = {
        "activity": "network",
        "target": "127.0.0.1",
        "target_kind": "host",
        "scope_id": "engagement",
        "scanner": "",
        "csrf_token": csrf,
    }
    payload.update(overrides)
    return client.post("/assessments/preview", data=payload, follow_redirects=False)


def test_new_assessment_is_a_guided_flow_with_activities_and_tools(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    page = client.get("/assessments/new")
    assert page.status_code == 200
    # Activity-first wizard, not a single scanner field.
    assert 'name="activity"' in page.text
    assert "Automatic" in page.text
    # Non-native activities are surfaced honestly with a CLI hint, not faked.
    assert "olympus hermes scan" in page.text
    assert "olympus athena run" in page.text
    # The flow previews before launching; no direct queue from this form.
    assert 'action="/assessments/preview"' in page.text


def test_preview_shows_risk_and_does_not_queue_until_launch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from olympus.themis.web_views import assessments

    monkeypatch.setattr(assessments, "_ready_scanner_names", lambda: {"nmap"})
    client = _client(tmp_path)
    _login(client)
    csrf = _csrf(client)
    preview = _preview(client, csrf, activity="network", scanner="")
    assert preview.status_code == 200, preview.text
    assert "Olympus is about to run" in preview.text
    assert "nmap" in preview.text
    assert "Active" in preview.text  # the risk class is shown
    # The redacted planned command (dry-run) is shown before launch (SEC-G).
    assert "Planned command" in preview.text
    assert "127.0.0.1" in preview.text
    # Nothing was queued by previewing.
    jobs = client.get("/jobs")
    assert "nmap" not in jobs.text or "No jobs" in jobs.text
    # The launch form on the preview submits to /jobs and actually queues.
    job_id = _submit(client, csrf, scanner="nmap", target="127.0.0.1")
    assert client.get(f"/jobs/{job_id}").status_code == 200


def test_preview_refuses_a_target_outside_the_registered_scope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "olympus.themis.web_views.assessments._ready_scanner_names", lambda: {"nmap"}
    )
    client = _client(tmp_path)
    _login(client)
    refused = _preview(client, _csrf(client), target="www.example.com", target_kind="domain")
    assert refused.status_code == 422
    assert "The target is NOT covered by the engagement scope" in refused.text
    assert 'action="/assessments/preview"' in refused.text  # back to the form, with its values
    assert 'value="www.example.com"' in refused.text


def test_preview_warns_when_a_governed_engine_is_not_ready(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The adapter is catalogued-ready, but the governed engine binary (nmap) is absent in the
    # test sandbox: the launch preview surfaces that with the pinned install command (TOOLS-4.1),
    # and still lets the operator proceed — the worker is the fail-closed authority.
    monkeypatch.setattr(
        "olympus.themis.web_views.assessments._ready_scanner_names", lambda: {"nmap"}
    )
    client = _client(tmp_path)
    _login(client)
    csrf = _csrf(client)
    preview = _preview(client, csrf, activity="network", scanner="nmap")
    assert preview.status_code == 200, preview.text
    assert "Engine readiness" in preview.text
    assert "A required engine is not ready" in preview.text
    assert "nmap" in preview.text and "git" in preview.text  # pinned install, not @latest/apt
    # Advisory only: the launch form is still present.
    assert 'action="/jobs"' in preview.text


def test_preview_reports_engines_ready_when_the_preflight_passes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from olympus.core.exit_codes import ExitCode
    from olympus.engines.preflight import PreflightVerdict

    monkeypatch.setattr(
        "olympus.themis.web_views.assessments._ready_scanner_names", lambda: {"nmap"}
    )
    # The seam imports the verdict function from its source module, so patch it there.
    monkeypatch.setattr(
        "olympus.engines.preflight.preflight_for_scanner",
        lambda env, scanner, *, allow_missing=False: PreflightVerdict(
            exit_code=ExitCode.OK, required=(scanner,), blocking=()
        ),
    )
    client = _client(tmp_path)
    _login(client)
    csrf = _csrf(client)
    preview = _preview(client, csrf, activity="network", scanner="nmap")
    assert preview.status_code == 200, preview.text
    assert "All required engines are installed and pinned" in preview.text


def test_passive_activity_completes_end_to_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from olympus.themis.web_views import assessments

    monkeypatch.setattr(assessments, "_ready_scanner_names", lambda: {"subfinder"})
    client = _client(tmp_path)
    _login(client)
    csrf = _csrf(client)
    preview = _preview(client, csrf, activity="recon", scanner="")
    assert preview.status_code == 200, preview.text
    assert "subfinder" in preview.text  # automatic picked the ready recon tool
    assert "Passive" in preview.text
    job_id = _submit(client, csrf, scanner="subfinder", target="127.0.0.1")
    assert client.get(f"/jobs/{job_id}").status_code == 200


def test_intrusive_tool_preview_demands_authorization(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from olympus.themis.web_views import assessments

    monkeypatch.setattr(assessments, "_ready_scanner_names", lambda: {"sqlmap"})
    client = _client(tmp_path)
    _login(client)
    csrf = _csrf(client)
    preview = _preview(client, csrf, activity="web", scanner="sqlmap", target="127.0.0.1")
    assert preview.status_code == 200, preview.text
    assert "Intrusive" in preview.text
    assert "documented authorization" in preview.text


def test_preview_refuses_when_no_tool_is_ready(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from olympus.themis.web_views import assessments

    monkeypatch.setattr(assessments, "_ready_scanner_names", lambda: set())
    client = _client(tmp_path)
    _login(client)
    csrf = _csrf(client)
    preview = _preview(client, csrf, activity="network", scanner="")
    assert preview.status_code == 422
    assert "No scanner" in preview.text


def test_preview_rejects_a_tool_outside_the_chosen_activity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from olympus.themis.web_views import assessments

    monkeypatch.setattr(assessments, "_ready_scanner_names", lambda: {"nmap", "nuclei"})
    client = _client(tmp_path)
    _login(client)
    csrf = _csrf(client)
    preview = _preview(client, csrf, activity="web", scanner="nmap")
    assert preview.status_code == 422
    assert "does not belong" in preview.text


def test_preview_rejects_a_not_ready_specific_tool(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from olympus.themis.web_views import assessments

    monkeypatch.setattr(assessments, "_ready_scanner_names", lambda: set())
    client = _client(tmp_path)
    _login(client)
    csrf = _csrf(client)
    preview = _preview(client, csrf, activity="network", scanner="nmap")
    assert preview.status_code == 422
    assert "not ready" in preview.text


def test_preview_rejects_a_non_native_activity(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    csrf = _csrf(client)
    preview = _preview(client, csrf, activity="secret", scanner="")
    assert preview.status_code == 422
    assert "not run from the web" in preview.text


def test_preview_requires_a_valid_csrf_token(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    preview = _preview(client, "deadbeef", activity="network", scanner="")
    assert preview.status_code == 403


def test_preview_enforces_engagement_scope(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from olympus.themis.web_views import assessments

    monkeypatch.setattr(assessments, "_ready_scanner_names", lambda: {"nmap"})
    client, engagement_id = _engagements_client(tmp_path)
    _login(client)
    csrf = _csrf(client)
    preview = _preview(
        client,
        csrf,
        activity="network",
        scanner="nmap",
        target="evil.test",
        target_kind="domain",
        engagement_id=engagement_id,
    )
    assert preview.status_code == 422
    assert "outside the selected engagement" in preview.text


def test_preview_keeps_the_raw_target_but_displays_a_redacted_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The launch form must resubmit the real target; only the display is redacted.

    A URL target carrying a query secret would scan the wrong thing if the
    redacted display value were put into the hidden field (SEC-H must not change
    the operation).
    """
    from olympus.themis.web_views import assessments

    monkeypatch.setattr(assessments, "_ready_scanner_names", lambda: {"nuclei"})
    client = _client(tmp_path)
    _login(client)
    csrf = _csrf(client)
    url = "http://127.0.0.1/?token=supersecretvalue"
    preview = _preview(
        client, csrf, activity="web", scanner="nuclei", target=url, target_kind="url"
    )
    assert preview.status_code == 200, preview.text
    # The secret is redacted wherever the target is shown to the operator.
    assert "supersecretvalue" not in _visible_text(preview.text)
    assert "[REDACTED]" in preview.text
    # But the hidden field that the launch form resubmits carries the real URL.
    assert f'name="target" value="{url}"' in preview.text


def _visible_text(html: str) -> str:
    """Strip hidden input values so a redaction check tests only shown text."""
    return re.sub(r'<input[^>]*type="hidden"[^>]*>', "", html)


# ---------------------------------------------------------------------------
# Smart Scan — proposed pipeline (ROADMAP WEB-F)
# ---------------------------------------------------------------------------


def _smart_plan(client: TestClient, csrf: str, **overrides: str) -> httpx.Response:
    payload = {
        "objective": "full",
        "target": "127.0.0.1",
        "target_kind": "host",
        "scope_id": "engagement",
        "max_risk": "active",
        "csrf_token": csrf,
    }
    payload.update(overrides)
    return client.post("/assessments/smart/plan", data=payload, follow_redirects=False)


def test_smart_scan_page_requires_a_session(tmp_path: Path) -> None:
    client = _client(tmp_path)
    redirect = client.get("/assessments/smart", follow_redirects=False)
    assert redirect.status_code == 303
    assert redirect.headers["location"] == "/login"


def test_smart_scan_form_offers_objectives_and_a_risk_ceiling(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    page = client.get("/assessments/smart")
    assert page.status_code == 200
    assert 'name="objective"' in page.text
    assert 'name="max_risk"' in page.text
    # It proposes, routing execution through the audited preview flow.
    assert 'action="/assessments/smart/plan"' in page.text
    assert "proposes" in page.text.lower()


def test_smart_scan_proposes_a_deterministic_pipeline_without_queueing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from olympus.themis.web_views import assessments

    monkeypatch.setattr(
        assessments, "_ready_scanner_names", lambda: {"subfinder", "nmap", "nuclei"}
    )
    client = _client(tmp_path)
    _login(client)
    csrf = _csrf(client)
    first = _smart_plan(client, csrf)
    assert first.status_code == 200, first.text
    assert "Proposed pipeline" in first.text
    # Each step hands off to the real preview/authorization gate.
    assert 'action="/assessments/preview"' in first.text
    # A reproducible digest is shown.
    digest = re.search(r"Plan digest</dt>\s*<dd><code>([0-9a-f]{64})</code>", first.text)
    assert digest is not None
    # Reproducible: the same inputs render the same digest.
    second = _smart_plan(client, csrf)
    assert digest.group(1) in second.text
    # Nothing was queued by proposing a plan.
    jobs = client.get("/jobs")
    assert "No jobs" in jobs.text or "nmap" not in jobs.text


def test_smart_scan_default_ceiling_drops_intrusive_tools(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from olympus.themis.web_views import assessments

    monkeypatch.setattr(assessments, "_ready_scanner_names", lambda: {"subfinder", "sqlmap"})
    client = _client(tmp_path)
    _login(client)
    csrf = _csrf(client)
    plan = _smart_plan(client, csrf, objective="web-app", max_risk="active")
    assert plan.status_code == 200, plan.text
    # The intrusive web tool is reported as not proposed, never silently chosen.
    assert "Not proposed" in plan.text
    assert "risk ceiling" in plan.text
    # No launch handoff carries sqlmap at the active ceiling.
    assert 'name="scanner" value="sqlmap"' not in plan.text


def test_smart_scan_intrusive_ceiling_allows_intrusive_tools(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from olympus.themis.web_views import assessments

    monkeypatch.setattr(assessments, "_ready_scanner_names", lambda: {"subfinder", "sqlmap"})
    client = _client(tmp_path)
    _login(client)
    csrf = _csrf(client)
    plan = _smart_plan(client, csrf, objective="web-app", max_risk="intrusive")
    assert plan.status_code == 200, plan.text
    assert 'name="scanner" value="sqlmap"' in plan.text


def test_smart_scan_out_of_scope_engagement_proposes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from olympus.themis.web_views import assessments

    monkeypatch.setattr(
        assessments, "_ready_scanner_names", lambda: {"subfinder", "nmap", "nuclei"}
    )
    engagement_id = _seed_engagement(tmp_path)
    client = _client(tmp_path, engagements_database=tmp_path / ENGAGEMENTS_DB_NAME)
    _login(client)
    csrf = _csrf(client)
    plan = _smart_plan(
        client,
        csrf,
        objective="full",
        target="evil.example",
        target_kind="domain",
        engagement_id=engagement_id,
    )
    assert plan.status_code == 200, plan.text
    assert "outside the selected engagement" in plan.text
    # No step and so no preview handoff is offered out of scope.
    assert 'action="/assessments/preview"' not in plan.text


def test_smart_scan_in_scope_engagement_proposes_a_pipeline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from olympus.themis.web_views import assessments

    monkeypatch.setattr(assessments, "_ready_scanner_names", lambda: {"subfinder"})
    engagement_id = _seed_engagement(tmp_path)
    client = _client(tmp_path, engagements_database=tmp_path / ENGAGEMENTS_DB_NAME)
    _login(client)
    csrf = _csrf(client)
    plan = _smart_plan(
        client,
        csrf,
        objective="recon",
        target="acme.test",
        target_kind="domain",
        engagement_id=engagement_id,
    )
    assert plan.status_code == 200, plan.text
    assert "Proposed pipeline" in plan.text
    assert 'name="scanner" value="subfinder"' in plan.text


def test_smart_scan_requires_a_valid_csrf_token(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    response = _smart_plan(client, "deadbeef")
    assert response.status_code == 403


def test_smart_scan_rejects_an_unknown_objective(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    csrf = _csrf(client)
    response = _smart_plan(client, csrf, objective="bogus")
    assert response.status_code == 422
    assert "valid objective" in response.text


# ---------------------------------------------------------------------------
# Findings review and triage (ROADMAP WEB-C wired into the browser)
# ---------------------------------------------------------------------------

_FINDING = {
    "schema_name": "olympus.finding",
    "schema_version": "1.0.0",
    "finding_id": "FND-2026-00001",
    "title": "Reflected XSS in search",
    "description": "User input reflected without encoding.",
    "severity": "high",
    "source": "artemis",
    "status": "new",
    "asset_id": "AST-2026-00001",
    "first_seen": "2026-08-14T07:43:32.267724Z",
    "last_seen": "2026-08-14T07:43:32.267733Z",
    "evidence": ["EVD-2026-00001", "http://127.0.0.1/?q=<script>"],
    "references": [],
    "remediation": "",
}


def _findings_dir(tmp_path: Path, *findings: dict[str, object]) -> Path:
    directory = tmp_path / "findings"
    directory.mkdir(parents=True, exist_ok=True)
    for index, finding in enumerate(findings or (_FINDING,)):
        (directory / f"bundle-{index}.json").write_text(json.dumps(finding), encoding="utf-8")
    return directory


def _findings_client(
    tmp_path: Path, *findings: dict[str, object], **overrides: object
) -> TestClient:
    return _client(
        tmp_path,
        findings_directory=_findings_dir(tmp_path, *findings),
        findings_database=tmp_path / "finding-transitions.sqlite3",
        **overrides,
    )


def test_attack_page_and_navigator_reuse_vulcan_mapping(tmp_path: Path) -> None:
    from olympus.apollo.attack import build_navigator_layer
    from olympus.core.models import Finding
    from olympus.vulcan.attack import associate_all, technique_counts

    mapped = {**_FINDING, "cwe": ["CWE-78", "CWE-89"]}
    unmapped = {**_FINDING, "finding_id": "FND-2026-00002", "cwe": ["CWE-99999"]}
    client = _findings_client(tmp_path, mapped, unmapped)
    _login(client)
    page = client.get("/findings/attack")
    assert page.status_code == 200
    assert "T1190" in page.text and "T1059" in page.text
    assert "derived from CWE-78" in page.text
    assert "No association in the current mapping" in page.text
    assert "not verified attacks or detection coverage" in page.text
    assert "/findings/FND-2026-00002" in page.text
    response = client.get("/findings/attack?format=navigator")
    assert response.status_code == 200
    assert "attachment" in response.headers["content-disposition"]
    expected = technique_counts(associate_all([Finding(**mapped), Finding(**unmapped)]))
    assert response.json()["techniques"] == build_navigator_layer(expected)["techniques"]
    assert response.headers["cache-control"] == "no-store"
    dashboard = client.get("/").text
    assert "1 mapped findings · 2 distinct techniques" in dashboard
    assert 'href="/findings/attack"' in dashboard


@pytest.mark.parametrize("suffix", ["", "?format=navigator"])
def test_attack_routes_require_findings_scope(tmp_path: Path, suffix: str) -> None:
    client = _client(
        tmp_path,
        api_key_scopes=("jobs:read",),
        findings_directory=_findings_dir(tmp_path),
    )
    assert client.get(f"/findings/attack{suffix}", follow_redirects=False).status_code == 303
    _login(client)
    assert client.get(f"/findings/attack{suffix}").status_code == 403


def test_attack_routes_distinguish_missing_empty_and_unreadable_store(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    assert "No findings directory is configured" in client.get("/findings/attack").text
    assert client.get("/findings/attack?format=navigator").status_code == 400
    directory = tmp_path / "empty-findings"
    directory.mkdir()
    client = _client(tmp_path, findings_directory=directory)
    _login(client)
    assert "No findings in the configured store" in client.get("/findings/attack").text
    assert client.get("/findings/attack?format=navigator").json()["techniques"] == []
    (directory / "bad.json").write_text("not json", encoding="utf-8")
    assert client.get("/findings/attack").status_code == 503
    assert client.get("/findings/attack?format=navigator").status_code == 503
    assert client.get("/findings/attack?format=unknown").status_code == 422


def test_attack_page_escapes_untrusted_finding_titles(tmp_path: Path) -> None:
    client = _findings_client(tmp_path, {**_FINDING, "title": "<script>alert(1)</script>"})
    _login(client)
    response = client.get("/findings/attack")
    assert "<script>alert(1)</script>" not in response.text
    assert "&lt;script&gt;" in response.text


def _incidents_dir(tmp_path: Path, statuses: tuple[str, ...] = ("open", "triaged")) -> Path:
    from olympus.core.enums import IncidentStatus, Source
    from olympus.core.models import Incident
    from olympus.minerva.triage import export_incident

    directory = tmp_path / "incidents"
    directory.mkdir(parents=True, exist_ok=True)
    for index, status in enumerate(statuses, start=1):
        incident = Incident(
            incident_id=f"INC-2026-{index:05d}",
            title=f"Synthetic incident {index}",
            source=Source.MINERVA,
            status=IncidentStatus(status),
        )
        export_incident(incident, directory / f"incident-{index}.json")
    return directory


def _findings_csrf(client: TestClient, finding_id: str = "FND-2026-00001") -> str:
    page = client.get(f"/findings/{finding_id}")
    assert page.status_code == 200, page.text
    match = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text)
    assert match is not None, page.text
    return match.group(1)


def test_findings_list_requires_the_findings_read_scope(tmp_path: Path) -> None:
    client = _client(
        tmp_path,
        api_key_scopes=("jobs:read",),
        findings_directory=_findings_dir(tmp_path),
    )
    _login(client)
    assert client.get("/findings").status_code == 403


def test_findings_page_is_honest_when_no_directory_is_configured(tmp_path: Path) -> None:
    client = _client(tmp_path)  # no findings_directory
    _login(client)
    page = client.get("/findings")
    assert page.status_code == 200
    assert "No findings directory is configured" in page.text


def test_findings_list_renders_and_filters_like_the_cli(tmp_path: Path) -> None:
    low = {**_FINDING, "finding_id": "FND-2026-00002", "title": "Info banner", "severity": "info"}
    client = _findings_client(tmp_path, _FINDING, low)
    _login(client)

    page = client.get("/findings")
    assert page.status_code == 200
    assert "Reflected XSS in search" in page.text
    assert "Info banner" in page.text
    assert "2 of 2" in page.text

    # The minimum-severity filter reuses FindingFilter; only the high stays.
    filtered = client.get("/findings", params={"severity": "high"})
    assert "Reflected XSS in search" in filtered.text
    assert "Info banner" not in filtered.text
    assert "1 of 2" in filtered.text


def test_findings_list_transparently_decrypts_bundles_at_rest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A findings bundle stored encrypted (SEC-E) is read like any other by the Web UI."""
    from olympus.findings.encryption import FINDINGS_ENCRYPTION_KEY_ENV, encrypt_findings_document

    key = "k" * 32
    monkeypatch.setenv(FINDINGS_ENCRYPTION_KEY_ENV, key)
    directory = tmp_path / "enc-findings"
    directory.mkdir()
    (directory / "bundle-0.json").write_text(encrypt_findings_document(json.dumps([_FINDING])))

    client = _client(
        tmp_path,
        findings_directory=directory,
        findings_database=tmp_path / "finding-transitions.sqlite3",
    )
    _login(client)
    page = client.get("/findings")
    assert page.status_code == 200, page.text
    assert "Reflected XSS in search" in page.text  # decrypted and rendered
    assert "1 of 1" in page.text


def test_findings_list_is_honest_when_encrypted_without_key(tmp_path: Path) -> None:
    """Without the key, an encrypted bundle fails closed — never shown as empty results."""
    from olympus.core.secrets import EnvSecretProvider
    from olympus.findings.encryption import encrypt_findings_document

    directory = tmp_path / "enc-findings"
    directory.mkdir()
    envelope = encrypt_findings_document(
        json.dumps([_FINDING]),
        provider=EnvSecretProvider(environ={"OLYMPUS_FINDINGS_ENCRYPTION_KEY": "k" * 32}),
    )
    (directory / "bundle-0.json").write_text(envelope)

    client = _client(
        tmp_path,
        findings_directory=directory,
        findings_database=tmp_path / "finding-transitions.sqlite3",
    )
    _login(client)
    page = client.get("/findings")
    assert page.status_code == 200, page.text
    assert "Reflected XSS in search" not in page.text  # not silently decrypted
    assert "could not be read" in page.text or "unavailable" in page.text.lower()


def test_findings_list_filters_by_tag_and_engagement(tmp_path: Path) -> None:
    tagged = {
        **_FINDING,
        "finding_id": "FND-2026-00010",
        "title": "Tagged XSS",
        "tags": ["web", "urgent"],
        "engagement_id": "ENG-2026-00001",
    }
    plain = {**_FINDING, "finding_id": "FND-2026-00011", "title": "Plain SQLi"}
    client = _findings_client(tmp_path, tagged, plain)
    _login(client)
    # Tag filter uses AND semantics, like the CLI --tag option.
    both = client.get("/findings", params={"tag": "web,urgent"})
    assert "Tagged XSS" in both.text and "Plain SQLi" not in both.text
    # A tag no finding carries filters everything out.
    none = client.get("/findings", params={"tag": "nonexistent"})
    assert "Tagged XSS" not in none.text and "0 of 2" in none.text
    # Engagement filter narrows to the stamped finding.
    eng = client.get("/findings", params={"engagement": "ENG-2026-00001"})
    assert "Tagged XSS" in eng.text and "Plain SQLi" not in eng.text


def test_findings_list_filters_by_exact_asset(tmp_path: Path) -> None:
    on_asset = {**_FINDING, "finding_id": "FND-2026-00020", "asset_id": "AST-2026-00001"}
    other = {
        **_FINDING,
        "finding_id": "FND-2026-00021",
        "title": "Other asset finding",
        "asset_id": "AST-2026-00002",
    }
    client = _findings_client(tmp_path, on_asset, other)
    _login(client)
    scoped = client.get("/findings", params={"asset": "AST-2026-00001"})
    assert scoped.status_code == 200
    assert "Reflected XSS in search" in scoped.text
    assert "Other asset finding" not in scoped.text
    assert "1 of 2" in scoped.text


def test_report_honours_the_tag_filter(tmp_path: Path) -> None:
    tagged = {**_FINDING, "finding_id": "FND-2026-00010", "title": "Tagged XSS", "tags": ["web"]}
    plain = {**_FINDING, "finding_id": "FND-2026-00011", "title": "Plain SQLi"}
    client = _findings_client(tmp_path, tagged, plain)
    _login(client)
    report = client.get("/findings/report", params={"format": "json", "tag": "web"})
    assert report.status_code == 200
    assert json.loads(report.text)["summary"]["findings"] == 1


def test_finding_detail_shows_lifecycle_and_evidence(tmp_path: Path) -> None:
    client = _findings_client(tmp_path)
    _login(client)
    page = client.get("/findings/FND-2026-00001")
    assert page.status_code == 200
    assert "Lifecycle" in page.text
    assert "Evidence" in page.text
    # A structured reference with no ledger wired in is honestly "no custody".
    assert "No custody" in page.text
    # The inline, non-structured reference is redacted (SEC-H), never raw script.
    assert "<script>" not in page.text


def test_finding_detail_404_for_unknown_id(tmp_path: Path) -> None:
    client = _findings_client(tmp_path)
    _login(client)
    assert client.get("/findings/FND-2026-09999").status_code == 404


def test_a_transition_is_recorded_and_updates_the_effective_status(tmp_path: Path) -> None:
    client = _findings_client(tmp_path)
    _login(client)
    csrf = _findings_csrf(client)
    moved = client.post(
        "/findings/FND-2026-00001/transition",
        data={"target": "confirmed", "reason": "exploited in a lab", "csrf_token": csrf},
        follow_redirects=False,
    )
    assert moved.status_code == 303
    assert moved.headers["location"] == "/findings/FND-2026-00001"
    # The effective status is folded from the append-only store, not the bundle.
    page = client.get("/findings/FND-2026-00001")
    assert "Confirmed" in page.text
    assert "exploited in a lab" in page.text
    # The immutable producer bundle is never rewritten.
    bundle = json.loads((tmp_path / "findings" / "bundle-0.json").read_text())
    assert bundle["status"] == "new"


def test_a_transition_does_not_collide_with_pre_existing_ledger_ids(tmp_path: Path) -> None:
    """A restarted worker must not regenerate a transition id already persisted."""
    from olympus.core.enums import FindingStatus, Source
    from olympus.core.finding_lifecycle import record_transition
    from olympus.core.models import Finding
    from olympus.findings.store import SqliteFindingTransitionStore

    client = _findings_client(tmp_path)
    # Simulate history written by an earlier process: an id new_id() would reissue.
    store = SqliteFindingTransitionStore(tmp_path / "finding-transitions.sqlite3")
    try:
        other = Finding(
            finding_id="FND-2026-09999",
            asset_id="AST-X",
            source=Source.THEMIS,
            title="other",
            status=FindingStatus.NEW,
        )
        _, prior = record_transition(other, FindingStatus.CONFIRMED, actor="prior-process")
        store.append(prior.model_copy(update={"transition_id": store.next_transition_id(2026)}))
    finally:
        store.close()

    _login(client)
    csrf = _findings_csrf(client)
    moved = client.post(
        "/findings/FND-2026-00001/transition",
        data={"target": "confirmed", "reason": "verified", "csrf_token": csrf},
        follow_redirects=False,
    )
    # Without the store-allocated id this would 409 on the duplicate FTR-2026-00001.
    assert moved.status_code == 303, moved.text


def test_a_transition_requires_a_valid_csrf_token(tmp_path: Path) -> None:
    client = _findings_client(tmp_path)
    _login(client)
    response = client.post(
        "/findings/FND-2026-00001/transition",
        data={"target": "confirmed", "csrf_token": "wrong"},
    )
    assert response.status_code == 403


def test_a_transition_requires_the_findings_write_scope(tmp_path: Path) -> None:
    client = _client(
        tmp_path,
        api_key_scopes=("findings:read",),
        findings_directory=_findings_dir(tmp_path),
        findings_database=tmp_path / "ft.sqlite3",
    )
    _login(client)
    response = client.post(
        "/findings/FND-2026-00001/transition",
        data={"target": "confirmed", "csrf_token": "anything"},
    )
    assert response.status_code == 403


def test_an_illegal_transition_is_rejected_and_records_nothing(tmp_path: Path) -> None:
    client = _findings_client(tmp_path)
    _login(client)
    csrf = _findings_csrf(client)
    # new -> in_remediation is not a legal edge in the shared state machine.
    bad = client.post(
        "/findings/FND-2026-00001/transition",
        data={"target": "in_remediation", "reason": "x", "csrf_token": csrf},
    )
    assert bad.status_code == 422
    # Nothing was recorded, so the finding is still New.
    assert "New" in client.get("/findings/FND-2026-00001").text


def test_suppressing_a_finding_requires_a_reason(tmp_path: Path) -> None:
    client = _findings_client(tmp_path)
    _login(client)
    csrf = _findings_csrf(client)
    response = client.post(
        "/findings/FND-2026-00001/transition",
        data={"target": "accepted", "reason": "   ", "csrf_token": csrf},
    )
    assert response.status_code == 422
    assert "reason is required" in response.text


def test_closing_a_finding_requires_retest_evidence(tmp_path: Path) -> None:
    """The Web close path is retest-gated, in parity with the CLI (VAL-2)."""
    client = _findings_client(tmp_path)
    _login(client)
    csrf = _findings_csrf(client)
    # new -> closed is a legal edge, but closing now needs retest evidence.
    without = client.post(
        "/findings/FND-2026-00001/transition",
        data={"target": "closed", "csrf_token": csrf},
    )
    assert without.status_code == 422
    assert "retest evidence" in without.text
    # Free text is not a reference.
    prose = client.post(
        "/findings/FND-2026-00001/transition",
        data={"target": "closed", "retest_evidence": "we retested it", "csrf_token": csrf},
    )
    assert prose.status_code == 422
    # Nothing was recorded: the finding is still New.
    assert "New" in client.get("/findings/FND-2026-00001").text
    # A real custody id closes it; the effective status and evidence are recorded.
    ok = client.post(
        "/findings/FND-2026-00001/transition",
        data={"target": "closed", "retest_evidence": "EVD-2026-00321", "csrf_token": csrf},
        follow_redirects=False,
    )
    assert ok.status_code == 303, ok.text
    page = client.get("/findings/FND-2026-00001")
    assert "Closed" in page.text
    assert "EVD-2026-00321" in page.text


def test_transition_without_a_lifecycle_store_is_refused(tmp_path: Path) -> None:
    client = _client(
        tmp_path,
        api_key_scopes=SCOPES,
        findings_directory=_findings_dir(tmp_path),
    )  # findings_database is None
    _login(client)
    csrf = _csrf(client)
    response = client.post(
        "/findings/FND-2026-00001/transition",
        data={"target": "confirmed", "reason": "x", "csrf_token": csrf},
    )
    assert response.status_code == 400
    assert "lifecycle store" in response.text


# ---------------------------------------------------------------------------
# Report builder over Vulcan (ROADMAP WEB-I slice 1)
# ---------------------------------------------------------------------------

_LOW_FINDING = {
    **_FINDING,
    "finding_id": "FND-2026-00002",
    "title": "Server banner disclosed",
    "severity": "info",
}


def test_report_requires_the_findings_read_scope(tmp_path: Path) -> None:
    client = _client(
        tmp_path,
        api_key_scopes=("jobs:read",),
        findings_directory=_findings_dir(tmp_path),
    )
    _login(client)
    assert client.get("/findings/report", params={"format": "md"}).status_code == 403


def test_report_renders_in_each_format_as_a_download(tmp_path: Path) -> None:
    # The report's engagement is both the header/filename label and a filter, so
    # the findings carry the engagement it is asked to report on.
    high = {**_FINDING, "engagement_id": "ENG-2026-00001"}
    low = {**_LOW_FINDING, "engagement_id": "ENG-2026-00001"}
    client = _findings_client(tmp_path, high, low)
    _login(client)
    for fmt, content_type in (
        ("md", "text/markdown"),
        ("html", "text/html"),
        ("json", "application/json"),
        ("csv", "text/csv"),
    ):
        response = client.get(
            "/findings/report", params={"format": fmt, "engagement": "ENG-2026-00001"}
        )
        assert response.status_code == 200, response.text
        assert content_type in response.headers["content-type"]
        assert "attachment" in response.headers["content-disposition"]
        assert "olympus-report-ENG-2026-00001." in response.headers["content-disposition"]
        assert "Reflected XSS in search" in response.text


def test_report_reflects_the_same_filter_as_the_table(tmp_path: Path) -> None:
    client = _findings_client(tmp_path, _FINDING, _LOW_FINDING)
    _login(client)
    report = client.get("/findings/report", params={"format": "md", "severity": "high"})
    assert report.status_code == 200
    # Only the high finding survives the min-severity filter — exactly the table.
    assert "Reflected XSS in search" in report.text
    assert "Server banner disclosed" not in report.text


def test_report_exports_pdf(tmp_path: Path) -> None:
    client = _findings_client(tmp_path, _FINDING)
    _login(client)
    response = client.get("/findings/report", params={"format": "pdf"})
    assert response.status_code == 200, response.text
    assert response.headers["content-type"] == "application/pdf"
    assert "attachment" in response.headers["content-disposition"]
    assert "olympus-report-olympus-findings.pdf" in response.headers["content-disposition"]
    assert response.content.startswith(b"%PDF-")


def test_report_executive_section_is_a_summary(tmp_path: Path) -> None:
    client = _findings_client(tmp_path, _FINDING)
    _login(client)
    full = client.get("/findings/report", params={"format": "md"})
    executive = client.get(
        "/findings/report", params={"format": "md", "report_section": "executive"}
    )
    assert full.status_code == 200 and executive.status_code == 200
    # The finding headline survives; the full report's asset inventory does not.
    assert "Reflected XSS in search" in executive.text
    assert "## Assets" in full.text
    assert "## Assets" not in executive.text


def test_report_rejects_an_unknown_format(tmp_path: Path) -> None:
    client = _findings_client(tmp_path)
    _login(client)
    assert client.get("/findings/report", params={"format": "docx"}).status_code == 422


def test_report_exports_sarif_of_the_filtered_findings(tmp_path: Path) -> None:
    client = _findings_client(tmp_path, _FINDING, _LOW_FINDING)
    _login(client)
    response = client.get("/findings/report", params={"format": "sarif", "severity": "high"})
    assert response.status_code == 200, response.text
    assert "application/sarif+json" in response.headers["content-type"]
    assert ".sarif.json" in response.headers["content-disposition"]
    document = json.loads(response.text)
    assert document["version"] == "2.1.0"
    # Only the high finding survives the min-severity filter — the SARIF reflects it.
    titles = {r["message"]["text"].splitlines()[0] for r in document["runs"][0]["results"]}
    assert "Reflected XSS in search" in titles
    assert "Server banner disclosed" not in titles


def test_report_is_honest_when_no_directory_is_configured(tmp_path: Path) -> None:
    client = _client(tmp_path)  # no findings_directory
    _login(client)
    response = client.get("/findings/report", params={"format": "md"})
    assert response.status_code == 400


def test_report_route_does_not_shadow_a_finding_detail(tmp_path: Path) -> None:
    client = _findings_client(tmp_path)
    _login(client)
    # 'report' is a dedicated route, and a real finding detail still resolves.
    assert client.get("/findings/FND-2026-00001").status_code == 200
    # The findings list offers the export links for the current view.
    assert "/findings/report?format=md" in client.get("/findings").text


# ---------------------------------------------------------------------------
# Scan diff in the browser (ROADMAP WEB-I slice 2)
# ---------------------------------------------------------------------------


def _baseline_dir(tmp_path: Path, *findings: dict[str, object]) -> Path:
    directory = tmp_path / "baseline"
    directory.mkdir(parents=True, exist_ok=True)
    for index, finding in enumerate(findings):
        (directory / f"base-{index}.json").write_text(json.dumps(finding), encoding="utf-8")
    return directory


def test_scan_diff_requires_the_findings_read_scope(tmp_path: Path) -> None:
    client = _client(
        tmp_path,
        api_key_scopes=("jobs:read",),
        findings_directory=_findings_dir(tmp_path),
        baseline_findings_directory=_baseline_dir(tmp_path, _FINDING),
    )
    _login(client)
    assert client.get("/findings/diff").status_code == 403


def test_scan_diff_is_honest_when_baseline_is_not_configured(tmp_path: Path) -> None:
    client = _findings_client(tmp_path)  # findings dir but no baseline
    _login(client)
    page = client.get("/findings/diff")
    assert page.status_code == 200
    assert "not set" in page.text


def test_scan_diff_classifies_new_resolved_and_persistent(tmp_path: Path) -> None:
    resolved = {
        **_FINDING,
        "finding_id": "FND-2026-00009",
        "title": "Legacy TLS",
        "asset_id": "AST-2026-00009",
    }
    # Baseline: the current XSS (same asset+title → persistent) plus a resolved one.
    baseline = {**_FINDING, "finding_id": "FND-2026-05555", "severity": "low"}
    client = _client(
        tmp_path,
        findings_directory=_findings_dir(tmp_path, _FINDING),
        baseline_findings_directory=_baseline_dir(tmp_path, baseline, resolved),
    )
    _login(client)
    page = client.get("/findings/diff")
    assert page.status_code == 200
    # XSS persists (worsened low -> high); Legacy TLS resolved; nothing new.
    assert "Reflected XSS in search" in page.text
    assert "Legacy TLS" in page.text
    assert "Low → High" in page.text
    trend = page.text.split('id="diff-trend"', 1)[1].split("</table>", 1)[0]
    cells = " ".join(trend.split())
    assert "<td>2</td> <td>1</td> <td>-1</td>" in cells


def test_scan_diff_json_export_matches_the_engine(tmp_path: Path) -> None:
    resolved = {
        **_FINDING,
        "finding_id": "FND-2026-00009",
        "title": "Legacy TLS",
        "asset_id": "AST-2026-00009",
    }
    baseline = {**_FINDING, "finding_id": "FND-2026-05555", "severity": "low"}
    client = _client(
        tmp_path,
        findings_directory=_findings_dir(tmp_path, _FINDING),
        baseline_findings_directory=_baseline_dir(tmp_path, baseline, resolved),
    )
    _login(client)
    response = client.get("/findings/diff", params={"format": "json"})
    assert response.status_code == 200
    assert "application/json" in response.headers["content-type"]
    assert "attachment" in response.headers["content-disposition"]
    payload = json.loads(response.text)
    assert payload["summary"] == {"new": 0, "resolved": 1, "persistent": 1, "worsened": 1}


def test_scan_diff_json_is_honest_when_unconfigured(tmp_path: Path) -> None:
    client = _findings_client(tmp_path)  # findings dir but no baseline
    _login(client)
    assert client.get("/findings/diff", params={"format": "json"}).status_code == 400


def test_scan_diff_rejects_an_unknown_format(tmp_path: Path) -> None:
    client = _client(
        tmp_path,
        findings_directory=_findings_dir(tmp_path, _FINDING),
        baseline_findings_directory=_baseline_dir(tmp_path, _FINDING),
    )
    _login(client)
    assert client.get("/findings/diff", params={"format": "xml"}).status_code == 422


def test_scan_diff_does_not_shadow_a_finding_detail(tmp_path: Path) -> None:
    client = _client(
        tmp_path,
        findings_directory=_findings_dir(tmp_path, _FINDING),
        baseline_findings_directory=_baseline_dir(tmp_path, _FINDING),
    )
    _login(client)
    assert client.get("/findings/diff").status_code == 200
    assert client.get("/findings/FND-2026-00001").status_code == 200


# ---------------------------------------------------------------------------
# Dashboard findings-by-severity widget (ROADMAP WEB-G)
# ---------------------------------------------------------------------------


def test_dashboard_shows_findings_by_severity_for_a_findings_reader(tmp_path: Path) -> None:
    high2 = {**_FINDING, "finding_id": "FND-2026-00050", "severity": "high"}
    client = _findings_client(tmp_path, _FINDING, _LOW_FINDING, high2)
    _login(client)
    page = client.get("/")
    assert page.status_code == 200
    assert "Findings by severity" in page.text
    # Links drill into the filtered findings view.
    assert "/findings?severity=high" in page.text
    assert "/findings?severity=critical" in page.text
    # The by-source breakdown lists only producing sources, drilling in too.
    assert "By source" in page.text
    assert "/findings?source=artemis" in page.text
    # Top assets by exposure, drilling into the findings via the exact asset filter.
    assert "Top assets by exposure" in page.text
    assert "AST-2026-00001" in page.text
    assert "/findings?asset=AST-2026-00001" in page.text


def test_dashboard_widget_hidden_without_findings_read_scope(tmp_path: Path) -> None:
    client = _client(
        tmp_path,
        api_key_scopes=("jobs:read",),
        findings_directory=_findings_dir(tmp_path, _FINDING),
    )
    _login(client)
    assert "Findings by severity" not in client.get("/").text


def test_dashboard_widget_absent_when_no_findings_directory(tmp_path: Path) -> None:
    client = _client(tmp_path)  # no findings_directory
    _login(client)
    page = client.get("/")
    assert page.status_code == 200
    assert "Findings by severity" not in page.text


def test_dashboard_shows_scanner_readiness_for_a_capabilities_reader(tmp_path: Path) -> None:
    client = _client(tmp_path)  # default SCOPES include capabilities:read
    _login(client)
    page = client.get("/")
    assert page.status_code == 200
    assert "Scanner readiness" in page.text
    # The tiles drill into the full tool catalogue.
    assert "/tools" in page.text


def test_dashboard_scanner_readiness_hidden_without_capabilities_scope(tmp_path: Path) -> None:
    client = _client(tmp_path, api_key_scopes=("jobs:read",))
    _login(client)
    assert "Scanner readiness" not in client.get("/").text


def test_dashboard_assessment_progress_absent_without_jobs(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    page = client.get("/")
    assert page.status_code == 200
    assert "Assessment progress" not in page.text


def test_dashboard_shows_system_status_card(tmp_path: Path) -> None:
    from olympus import __version__
    from olympus.vulcan.attack import ATTACK_MAP_VERSION

    client = _client(tmp_path)  # no optional stores configured
    _login(client)
    page = client.get("/")
    assert page.status_code == 200
    assert "System status" in page.text
    # Honest operational status: platform + ATT&CK map versions and subsystems.
    assert __version__ in page.text
    assert ATTACK_MAP_VERSION in page.text
    assert "Job store" in page.text
    assert "Apollo rule pack" in page.text
    # The job store is always active; an unconfigured optional store is shown as such.
    assert "not configured" in page.text


def test_dashboard_shows_attack_tactic_coverage(tmp_path: Path) -> None:
    # CWE-89 maps to ATT&CK T1190 (initial-access) via the offline map.
    mapped = {**_FINDING, "cwe": ["CWE-89"]}
    client = _findings_client(tmp_path, mapped)
    _login(client)
    page = client.get("/")
    assert page.status_code == 200
    assert "Tactic coverage" in page.text
    assert "initial-access" in page.text


def test_dashboard_assessment_progress_tracks_terminal_jobs(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    csrf = _csrf(client)
    # Two queued jobs; cancelling one makes it terminal, so progress is 50%.
    _submit(client, csrf)
    cancel_me = _submit(client, csrf)
    cancelled = client.post(
        f"/jobs/{cancel_me}/cancel", data={"csrf_token": csrf}, follow_redirects=False
    )
    assert cancelled.status_code == 303, cancelled.text
    page = client.get("/")
    assert page.status_code == 200
    assert "Assessment progress" in page.text
    assert "50%" in page.text
    assert "in flight" in page.text


def test_dashboard_totals_include_jobs_beyond_recent_page(tmp_path: Path) -> None:
    database = tmp_path / "jobs.sqlite3"
    scope_directory = tmp_path / "scopes"
    _scope(scope_directory)
    store = ThemisJobStore(database)
    for _ in range(205):
        store.submit(
            scanner="nmap",
            target="127.0.0.1",
            target_kind="host",
            scope_path=scope_directory / "engagement.json",
            authorized=True,
        )
    assert sum(store.counts_by_state().values()) == 205

    client = _client(tmp_path)
    _login(client)
    page = client.get("/")
    assert page.status_code == 200
    assert ">205<" in page.text
    # Total, queued-state and in-flight tiles include rows beyond list(limit=200).
    assert page.text.count(">205<") == 3


def test_dashboard_shows_incidents_by_status_for_an_incidents_reader(tmp_path: Path) -> None:
    client = _client(
        tmp_path,
        incidents_directory=_incidents_dir(tmp_path, ("open", "open", "triaged")),
    )
    _login(client)
    page = client.get("/")
    assert page.status_code == 200
    assert "Incidents by status" in page.text
    # The lifecycle statuses are all rendered as labels (not colour-only).
    assert ">Open<" in page.text
    assert ">Closed<" in page.text


def test_dashboard_incident_widget_hidden_without_incidents_read_scope(tmp_path: Path) -> None:
    client = _client(
        tmp_path,
        api_key_scopes=("jobs:read",),
        incidents_directory=_incidents_dir(tmp_path),
    )
    _login(client)
    assert "Incidents by status" not in client.get("/").text


def test_dashboard_incident_widget_absent_without_incidents_directory(tmp_path: Path) -> None:
    client = _client(tmp_path)  # no incidents_directory
    _login(client)
    assert "Incidents by status" not in client.get("/").text


def test_dashboard_reports_unreadable_findings_store(tmp_path: Path) -> None:
    directory = tmp_path / "findings"
    directory.mkdir()
    (directory / "broken.json").write_text("{", encoding="utf-8")
    client = _client(tmp_path, findings_directory=directory)
    _login(client)

    page = client.get("/")

    assert page.status_code == 200
    assert "Findings unavailable" in page.text
    assert "Findings by severity" not in page.text


def test_dashboard_reports_unavailable_findings_directory_stat_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = tmp_path / "findings"
    directory.mkdir()
    client = _client(tmp_path, findings_directory=directory)
    _login(client)
    resolve = Path.resolve

    def fail_resolve(path: Path, *args: object, **kwargs: object) -> Path:
        if path == directory:
            raise PermissionError("synthetic-private-findings-path")
        return resolve(path, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", fail_resolve)
    page = client.get("/")

    assert page.status_code == 200
    assert "Findings unavailable" in page.text
    assert "Findings by severity" not in page.text
    assert "synthetic-private-findings-path" not in page.text


def test_dashboard_reports_unavailable_findings_symlink_loop_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = tmp_path / "findings"
    directory.mkdir()
    client = _client(tmp_path, findings_directory=directory)
    _login(client)
    resolve = Path.resolve

    def fail_resolve(path: Path, *args: object, **kwargs: object) -> Path:
        if path == directory:
            raise RuntimeError("synthetic-symlink-loop")
        return resolve(path, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", fail_resolve)
    page = client.get("/")

    assert page.status_code == 200
    assert "Findings unavailable" in page.text
    assert "Findings by severity" not in page.text
    assert "synthetic-symlink-loop" not in page.text


def test_dashboard_reports_unreadable_incident_store(tmp_path: Path) -> None:
    directory = tmp_path / "incidents"
    directory.mkdir()
    (directory / "broken.json").write_text("{", encoding="utf-8")
    client = _client(tmp_path, incidents_directory=directory)
    _login(client)

    page = client.get("/")

    assert page.status_code == 200
    assert "Incidents unavailable" in page.text
    assert "Incidents by status" not in page.text


def test_dashboard_reports_unavailable_incident_directory_stat_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = tmp_path / "incidents"
    directory.mkdir()
    client = _client(tmp_path, incidents_directory=directory)
    _login(client)
    resolve = Path.resolve

    def fail_resolve(path: Path, *args: object, **kwargs: object) -> Path:
        if path == directory:
            raise PermissionError("synthetic-private-incidents-path")
        return resolve(path, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", fail_resolve)
    page = client.get("/")

    assert page.status_code == 200
    assert "Incidents unavailable" in page.text
    assert "Incidents by status" not in page.text
    assert "synthetic-private-incidents-path" not in page.text


def test_dashboard_reports_unavailable_incident_symlink_loop_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = tmp_path / "incidents"
    directory.mkdir()
    client = _client(tmp_path, incidents_directory=directory)
    _login(client)
    resolve = Path.resolve

    def fail_resolve(path: Path, *args: object, **kwargs: object) -> Path:
        if path == directory:
            raise RuntimeError("synthetic-symlink-loop")
        return resolve(path, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", fail_resolve)
    page = client.get("/")

    assert page.status_code == 200
    assert "Incidents unavailable" in page.text
    assert "Incidents by status" not in page.text
    assert "synthetic-symlink-loop" not in page.text


def test_dashboard_keeps_configured_empty_findings_and_incidents_visible(
    tmp_path: Path,
) -> None:
    findings = tmp_path / "findings"
    findings.mkdir()
    incidents = tmp_path / "incidents"
    incidents.mkdir()
    client = _client(
        tmp_path,
        findings_directory=findings,
        incidents_directory=incidents,
    )
    _login(client)

    page = client.get("/")

    assert page.status_code == 200
    assert "Findings by severity" in page.text
    assert "Incidents by status" in page.text
    assert "Findings unavailable" not in page.text
    assert "Incidents unavailable" not in page.text


def test_incidents_catalog_requires_read_scope(tmp_path: Path) -> None:
    client = _client(
        tmp_path,
        api_key_scopes=("jobs:read",),
        incidents_directory=_incidents_dir(tmp_path),
    )
    _login(client)

    assert client.get("/incidents").status_code == 403


def test_incidents_catalog_distinguishes_not_configured_and_empty(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    not_configured = client.get("/incidents")
    assert not_configured.status_code == 200
    assert "No incident store is configured" in not_configured.text

    directory = tmp_path / "empty-incidents"
    directory.mkdir()
    configured = _client(tmp_path / "configured", incidents_directory=directory)
    _login(configured)
    empty = configured.get("/incidents")
    assert empty.status_code == 200
    assert "No incidents are present" in empty.text
    assert "store is unavailable" not in empty.text


def test_incidents_catalog_distinguishes_unreadable_store(tmp_path: Path) -> None:
    directory = tmp_path / "incidents"
    directory.mkdir()
    (directory / "broken.json").write_text("{", encoding="utf-8")
    client = _client(tmp_path, incidents_directory=directory)
    _login(client)

    page = client.get("/incidents")

    assert page.status_code == 200
    assert "store is unavailable or unreadable" in page.text
    assert "No incidents are present" not in page.text


def test_incidents_catalog_renders_valid_minerva_documents(tmp_path: Path) -> None:
    directory = _incidents_dir(tmp_path, ("open", "triaged"))
    client = _client(tmp_path, incidents_directory=directory)
    _login(client)

    page = client.get("/incidents")

    assert page.status_code == 200
    assert "Incidents" in page.text
    assert "INC-2026-00001" in page.text
    assert "Synthetic incident 1" in page.text
    assert ">Open<" in page.text
    assert ">Triaged<" in page.text


@pytest.mark.parametrize(
    ("telemetry_format", "record"),
    [
        ("access-log", '127.0.0.1 - - [10/Oct/2000:13:55:36 -0700] "GET / HTTP/1.1" 200 10'),
        ("zeek-json", '{"_path":"dns","query":"example.org"}'),
        (
            "windows-json",
            '{"EventID":1,"Provider":"Microsoft-Windows-Sysmon","EventData":{"Image":"cmd.exe"}}',
        ),
    ],
)
def test_apollo_web_ingests_raw_telemetry_with_visible_skips(
    tmp_path: Path, telemetry_format: str, record: str
) -> None:
    client = _client(tmp_path, apollo_rules_directory=_apollo_rules(tmp_path))
    _login(client)
    page = client.get("/apollo")
    token = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text)
    assert token is not None
    result = client.post(
        "/apollo/evaluate",
        data={
            "csrf_token": token.group(1),
            "events": record + "\ninvalid",
            "telemetry_format": telemetry_format,
        },
    )
    assert result.status_code == 200, result.text
    assert "1 event(s) evaluated · 0 alert(s)" in result.text
    assert "1 line(s) skipped" in result.text
    assert "no-match does not imply clean" in result.text
    assert f'value="{telemetry_format}" selected' in result.text


def test_apollo_web_rejects_unknown_format_and_line_overflow(tmp_path: Path) -> None:
    client = _client(tmp_path, apollo_rules_directory=_apollo_rules(tmp_path))
    _login(client)
    page = client.get("/apollo")
    token = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text)
    assert token is not None
    for telemetry_format, events in [("unknown", "{}"), ("zeek-json", "{}\n" * 501)]:
        result = client.post(
            "/apollo/evaluate",
            data={
                "csrf_token": token.group(1),
                "events": events,
                "telemetry_format": telemetry_format,
            },
        )
        assert result.status_code == 422


def test_apollo_web_sysmon_ingest_drives_real_detection(tmp_path: Path) -> None:
    rules = Path(__file__).resolve().parents[2] / "examples/input/apollo-sysmon"
    client = _client(tmp_path, apollo_rules_directory=rules)
    _login(client)
    page = client.get("/apollo")
    token = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text)
    assert token is not None
    fixture = Path(__file__).resolve().parents[1] / "fixtures/apollo/ingest/windows.jsonl"
    result = client.post(
        "/apollo/evaluate",
        data={
            "csrf_token": token.group(1),
            "events": fixture.read_text(),
            "telemetry_format": "windows-json",
        },
    )
    assert result.status_code == 200, result.text
    assert "T1071.004" in result.text
    assert "0 alert(s)" not in result.text


# --------------------------------------------------------------------------- #
# WEB-3: workbench pages for Helios, Hermes and Proteus (API-2 Web parity)
# --------------------------------------------------------------------------- #


def _page_csrf(client: TestClient, path: str) -> str:
    page = client.get(path)
    assert page.status_code == 200, page.text
    match = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text)
    assert match is not None
    return match.group(1)


def test_helios_web_identifies_a_service_from_a_banner(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    csrf = _page_csrf(client, "/helios")
    result = client.post(
        "/helios/identify",
        data={"csrf_token": csrf, "banner": "SSH-2.0-OpenSSH_9.6", "port": "22"},
    )
    assert result.status_code == 200, result.text
    assert "<code>ssh</code>" in result.text
    assert "<code>OpenSSH_9.6</code>" in result.text
    assert "<code>banner</code>" in result.text  # identified_from: the banner, not the port


def test_helios_web_empty_request_is_rejected(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    csrf = _page_csrf(client, "/helios")
    result = client.post("/helios/identify", data={"csrf_token": csrf, "banner": "", "port": ""})
    assert result.status_code == 422
    assert "Provide a banner, a port, or both." in result.text


def test_helios_web_requires_the_helios_read_scope(tmp_path: Path) -> None:
    client = _client(tmp_path, api_key_scopes=("capabilities:read",))
    _login(client)
    assert client.get("/helios").status_code == 403
    assert client.post("/helios/identify", data={"csrf_token": "x"}).status_code == 403


def test_helios_web_rejects_a_forged_csrf_token(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    result = client.post("/helios/identify", data={"csrf_token": "forged", "port": "22"})
    assert result.status_code == 403


def _ad_snapshot() -> str:
    path = Path(__file__).resolve().parents[1] / "fixtures" / "helios" / "ad" / "snapshot.json"
    return path.read_text()


def test_helios_web_attack_path_analyzer_scope_gates_and_ranks(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    page = client.get("/helios")
    assert "Active Directory attack paths" in page.text
    csrf = _page_csrf(client, "/helios")
    result = client.post(
        "/helios/attack-paths",
        data={
            "csrf_token": csrf,
            "scope": json.dumps({"domains": ["corp.local"]}),
            "payload": _ad_snapshot(),
        },
    )
    assert result.status_code == 200, result.text
    assert "<code>g-da</code>" in result.text  # high-value target reached
    assert "<code>c-dc01</code>" in result.text
    assert "critical" in result.text  # the one-step AdminTo path
    # OTHER.LOCAL principal is out of scope: it never appears as a path target
    # (the raw payload is echoed back in the textarea, so check the result cell).
    assert "<code>u-ext</code>" not in result.text


def test_helios_web_attack_path_rejects_bad_and_forged(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    csrf = _page_csrf(client, "/helios")
    bad = client.post(
        "/helios/attack-paths",
        data={"csrf_token": csrf, "scope": json.dumps({"domains": ["corp.local"]}), "payload": "x"},
    )
    assert bad.status_code == 422
    forged = client.post(
        "/helios/attack-paths",
        data={"csrf_token": "forged", "scope": "{}", "payload": "{}"},
    )
    assert forged.status_code == 403


def test_helios_web_attack_path_requires_the_helios_read_scope(tmp_path: Path) -> None:
    client = _client(tmp_path, api_key_scopes=("capabilities:read",))
    _login(client)
    assert client.post("/helios/attack-paths", data={"csrf_token": "x"}).status_code == 403


def test_hermes_web_scan_returns_masked_secrets(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    csrf = _page_csrf(client, "/hermes")
    secret = "AKIA" + "Z" * 16
    result = client.post(
        "/hermes/scan",
        data={"csrf_token": csrf, "text": f"aws_key = {secret}", "path": "config.env"},
    )
    assert result.status_code == 200, result.text
    # The server never renders the raw secret AS A FINDING: it is masked
    # (first4…last4). The full secret appears only once — echoed in the input
    # textarea (the operator's own submission), exactly like the Argus workbench.
    assert "AKIA…ZZZZ" in result.text  # the masked finding value
    assert result.text.count(secret) == 1  # only the echoed input, not the findings table
    assert "potential secret(s)" in result.text


def test_hermes_web_empty_text_is_rejected(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    csrf = _page_csrf(client, "/hermes")
    result = client.post("/hermes/scan", data={"csrf_token": csrf, "text": "", "path": "p"})
    assert result.status_code == 422
    assert "Provide text to scan." in result.text


def test_hermes_web_requires_the_hermes_read_scope(tmp_path: Path) -> None:
    client = _client(tmp_path, api_key_scopes=("capabilities:read",))
    _login(client)
    assert client.get("/hermes").status_code == 403
    assert client.post("/hermes/scan", data={"csrf_token": "x"}).status_code == 403


def test_proteus_web_validates_and_normalizes_metadata(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    csrf = _page_csrf(client, "/proteus")
    result = client.post(
        "/proteus/validate",
        data={
            "csrf_token": csrf,
            "engagement": "ACME Q4",
            "subject": "Security awareness check",
            "sender": "Training@Acme.TEST",
            "landing_url": "https://training.acme.test/learn",
        },
    )
    assert result.status_code == 200, result.text
    assert "<code>Training@acme.test</code>" in result.text  # domain normalized


def test_proteus_web_rejects_malformed_metadata(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    csrf = _page_csrf(client, "/proteus")
    result = client.post(
        "/proteus/validate",
        data={
            "csrf_token": csrf,
            "engagement": "ACME",
            "subject": "hi",
            "sender": "not-an-email",
            "landing_url": "https://training.acme.test/learn",
        },
    )
    assert result.status_code == 422


def test_proteus_web_requires_the_proteus_read_scope(tmp_path: Path) -> None:
    client = _client(tmp_path, api_key_scopes=("capabilities:read",))
    _login(client)
    assert client.get("/proteus").status_code == 403
    assert client.post("/proteus/validate", data={"csrf_token": "x"}).status_code == 403


# --------------------------------------------------------------------------- #
# WEB-8: knowledge views — correlations (CORR-2) and explain (EXPL-2)
# --------------------------------------------------------------------------- #

_WEB8_FINDINGS = json.dumps(
    [
        {
            "asset_id": "AST-1",
            "source": "themis",
            "title": "SQLi A",
            "severity": "high",
            "cwe": ["CWE-89"],
        },
        {
            "asset_id": "AST-2",
            "source": "artemis",
            "title": "SQLi B",
            "severity": "high",
            "cwe": ["CWE-89"],
        },
    ]
)
_WEB8_FINDING = json.dumps(
    {
        "asset_id": "AST-1",
        "source": "themis",
        "title": "SQLi in search",
        "severity": "high",
        "cve": ["CVE-2024-0001"],
        "cwe": ["CWE-89"],
    }
)


def test_correlations_view_shows_the_epistemic_class(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    csrf = _page_csrf(client, "/correlations")
    result = client.post("/correlations", data={"findings": _WEB8_FINDINGS, "csrf_token": csrf})
    assert result.status_code == 200, result.text
    # The same CWE across two assets is the weakest kind, shown with its class so a
    # hypothesis is never presented as a proven fact (WEB-8 invariant).
    assert "shared-weakness" in result.text
    assert "unverified_hypothesis" in result.text
    assert "relationship, not proof of compromise" in result.text


def test_correlations_view_rejects_malformed_input(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    csrf = _page_csrf(client, "/correlations")
    result = client.post("/correlations", data={"findings": "{not json", "csrf_token": csrf})
    assert result.status_code == 422
    assert "malformed" in result.text


def test_correlations_view_requires_the_findings_read_scope(tmp_path: Path) -> None:
    client = _client(tmp_path, api_key_scopes=("capabilities:read",))
    _login(client)
    assert client.get("/correlations").status_code == 403
    assert client.post("/correlations", data={"csrf_token": "x"}).status_code == 403


def test_correlations_view_rejects_a_forged_csrf_token(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    result = client.post("/correlations", data={"findings": _WEB8_FINDINGS, "csrf_token": "forged"})
    assert result.status_code == 403


def test_explain_view_renders_the_shared_explanation(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    csrf = _page_csrf(client, "/explain")
    result = client.post("/explain", data={"finding": _WEB8_FINDING, "csrf_token": csrf})
    assert result.status_code == 200, result.text
    assert "SQLi in search" in result.text
    assert "epistemic class" in result.text.lower()
    assert "CVE-2024-0001" in result.text


def test_explain_view_rejects_malformed_input(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    csrf = _page_csrf(client, "/explain")
    result = client.post("/explain", data={"finding": "[]", "csrf_token": csrf})
    assert result.status_code == 422


def test_explain_view_requires_the_findings_read_scope(tmp_path: Path) -> None:
    client = _client(tmp_path, api_key_scopes=("capabilities:read",))
    _login(client)
    assert client.get("/explain").status_code == 403
    assert client.post("/explain", data={"csrf_token": "x"}).status_code == 403


def _complete_job(tmp_path: Path, job_id: str, *, state, result=None, error=None) -> None:  # type: ignore[no-untyped-def]
    from olympus.themis.jobs import ThemisJobStore

    store = ThemisJobStore(tmp_path / "jobs.sqlite3")
    claimed = store.claim_next("worker-test")
    assert claimed is not None and claimed.job_id == job_id
    store.complete(job_id, worker_id="worker-test", state=state, result=result, error=error)


def test_job_detail_verifies_and_displays_signed_run_evidence(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir()
    private_pem, public_pem = generate_keypair()
    settings = settings.__class__(
        **{
            **settings.__dict__,
            "evidence_directory": evidence_dir,
            "evidence_public_key_pem": public_pem,
        }
    )
    store = ThemisJobStore(settings.database)
    scope = settings.scope_directory / "engagement.json"
    queued = store.submit(
        scanner="nmap",
        target="127.0.0.1",
        target_kind="host",
        scope_path=scope,
        authorized=True,
    )
    claimed = store.claim_next("worker-web-evidence")
    assert claimed is not None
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
            evidence_path=evidence_path,
            evidence_signer=lambda data: sign(data, private_pem),
        )
    )
    store.complete(
        queued.job_id,
        worker_id="worker-web-evidence",
        state=JobState.SUCCEEDED,
        result=result.to_dict(),
    )
    client = TestClient(create_web_app(settings), base_url=BASE)
    _login(client)

    page = client.get(f"/jobs/{queued.job_id}")

    assert page.status_code == 200
    assert "Signature verified with the pinned Ed25519 key" in page.text
    assert "Evidence SHA-256" in page.text
    assert queued.job_id in page.text

    url = f"/jobs/{queued.job_id}/findings/{result.to_dict()['findings'][0]['finding_id']}"
    assert url in page.text
    explained = client.get(url)
    assert "How it was found" in explained.text and "What would confirm it" in explained.text
    assert client.get(f"/jobs/{queued.job_id}/findings/FND-2020-00001").status_code == 404

    signature = evidence_path.with_name(evidence_path.name + ".sig")
    signature.write_text("tampered", encoding="utf-8")
    # Evidence that does not verify is never quoted as the origin of a finding.
    unproven = client.get(url)
    assert "How it was found" not in unproven.text and "are unknown here" in unproven.text
    warning = client.get(f"/jobs/{queued.job_id}")
    assert "Evidence integrity warning" in warning.text
    assert "independently verifiable" in warning.text


def test_job_detail_shows_a_guided_partial_outcome_that_is_not_read_as_clean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from olympus.themis.jobs import JobState

    monkeypatch.setattr(
        "olympus.themis.web_views.assessments._ready_scanner_names", lambda: {"nmap"}
    )
    client = _client(tmp_path)
    _login(client)
    csrf = _csrf(client)
    job_id = _submit(client, csrf, scanner="nmap", target="127.0.0.1")
    _complete_job(
        tmp_path,
        job_id,
        state=JobState.PARTIAL,
        result={
            "schema_name": "olympus.themis-result",
            "partial": True,
            "partial_reason": "host appeared down; coverage incomplete",
            "finding_count": 0,
        },
    )
    page = client.get(f"/jobs/{job_id}")
    assert page.status_code == 200, page.text
    assert "Complete, with partial coverage" in page.text
    assert "Partial coverage" in page.text
    assert "host appeared down" in page.text
    assert "Do not read it as a clean result" in page.text  # zero findings must not read as clean
    assert "badge-warn" in page.text


def test_a_job_whose_tool_never_started_does_not_claim_a_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from olympus.themis.jobs import classify_result
    from olympus.themis.model import ScanResult
    from olympus.themis.states import ExecutionState

    monkeypatch.setattr(
        "olympus.themis.web_views.assessments._ready_scanner_names", lambda: {"nmap"}
    )
    client = _client(tmp_path)
    _login(client)
    job_id = _submit(client, _csrf(client), scanner="nmap", target="127.0.0.1")
    result = ScanResult(
        scanner="nmap", state=ExecutionState.DISABLED, target="127.0.0.1", error="switched off"
    )
    _complete_job(tmp_path, job_id, state=classify_result(result)[0], result=result.to_dict())
    page = client.get(f"/jobs/{job_id}").text
    assert "Nothing was scanned" in page
    assert "The scan ran" not in page and "finding(s) reported" not in page


def test_job_detail_shows_a_failed_outcome_with_the_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from olympus.themis.jobs import JobState

    monkeypatch.setattr(
        "olympus.themis.web_views.assessments._ready_scanner_names", lambda: {"nmap"}
    )
    client = _client(tmp_path)
    _login(client)
    csrf = _csrf(client)
    job_id = _submit(client, csrf, scanner="nmap", target="127.0.0.1")
    _complete_job(tmp_path, job_id, state=JobState.FAILED, error="scanner isolation refused")
    page = client.get(f"/jobs/{job_id}")
    assert page.status_code == 200, page.text
    assert "Assessment failed" in page.text
    assert "badge-bad" in page.text
    assert "scanner isolation refused" in page.text


def test_job_detail_has_no_outcome_block_while_the_job_is_active(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "olympus.themis.web_views.assessments._ready_scanner_names", lambda: {"nmap"}
    )
    client = _client(tmp_path)
    _login(client)
    csrf = _csrf(client)
    job_id = _submit(client, csrf, scanner="nmap", target="127.0.0.1")
    page = client.get(f"/jobs/{job_id}")
    assert page.status_code == 200, page.text
    assert 'id="outcome-heading"' not in page.text  # queued: no outcome interpretation yet


def test_error_pages_are_coherent_html_for_a_browser(tmp_path: Path) -> None:
    # WEB-6: a browser gets a coherent HTML error page, not a raw JSON body.
    client = _client(tmp_path)
    page = client.get("/does-not-exist", headers={"accept": "text/html"})
    assert page.status_code == 404
    assert page.headers["content-type"].startswith("text/html")
    assert "Not found" in page.text and "Error 404" in page.text


def test_error_responses_stay_json_for_an_api_client(tmp_path: Path) -> None:
    # A programmatic client (Accept: application/json) keeps the {detail} shape.
    client = _client(tmp_path)
    response = client.get("/does-not-exist", headers={"accept": "application/json"})
    assert response.status_code == 404
    assert response.headers["content-type"].startswith("application/json")
    assert "detail" in response.json()


def test_unhandled_errors_fail_closed_without_leaking_details(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # WEB-6 + fail-closed: an unexpected exception renders a generic 500 page; the operator
    # never sees the exception text or a stack trace.
    def _boom() -> set[str]:
        raise RuntimeError("secret internal detail that must not be shown")

    monkeypatch.setattr("olympus.themis.web_views.assessments._ready_scanner_names", _boom)
    client = TestClient(
        create_web_app(_settings(tmp_path)), base_url=BASE, raise_server_exceptions=False
    )
    _login(client)
    page = client.get("/assessments/new", headers={"accept": "text/html"})
    assert page.status_code == 500
    assert "Something went wrong" in page.text
    assert "unexpected error" in page.text
    assert "secret internal detail" not in page.text  # no leak of the exception message


def test_advanced_page_links_tools_the_identity_can_reach(tmp_path: Path) -> None:
    # WEB-7: with full scopes every advanced tool is reachable, so nothing is locked.
    client = _client(tmp_path)
    _login(client)
    page = client.get("/advanced")
    assert page.status_code == 200, page.text
    assert "Advanced mode" in page.text
    assert "requires <code>" not in page.text  # full scopes -> no locked tool


def test_advanced_page_locks_tools_without_the_required_scope(tmp_path: Path) -> None:
    # A narrow identity sees the tool listed but locked, with the scope it would need.
    # The page adds no security logic; it only reflects the session's scopes.
    client = _client(tmp_path, api_key_scopes=("capabilities:read",))
    _login(client)
    page = client.get("/advanced")
    assert page.status_code == 200, page.text
    assert "Advanced mode" in page.text
    # Tools the identity cannot reach are marked with the scope they require (unique to this page).
    assert "requires <code>findings:read</code>" in page.text
    assert "requires <code>apollo:read</code>" in page.text
    # And the locked tool is rendered as inert text, not an advanced-mode link.
    assert '<span class="muted">Correlations</span>' in page.text


def test_advanced_page_requires_a_session(tmp_path: Path) -> None:
    client = _client(tmp_path, api_key_scopes=("jobs:read",))  # no capabilities:read
    _login(client)
    assert client.get("/advanced", follow_redirects=False).status_code == 403


def test_web_displays_each_blocking_reason(tmp_path, blocking_preflight):
    client = _client(tmp_path)
    _login(client)
    page = client.get("/tools?preflight=1&engine=nmap&allow_missing=true")
    assert page.status_code == 200
    assert "Blocked · exit 8" in page.text
    assert human_label(blocking_preflight.blocking[0].state.value) in page.text


# -- Primary navigation: current-page semantics (WEB-9, accessibility) --------- #
# A screen-reader and keyboard user must be able to tell, without colour, which
# page they are on. The server marks exactly one navigation link with
# aria-current="page"; a section link stays current on its detail pages, and the
# longest matching entry wins so a nested path is not stolen by its parent.


def test_active_nav_resolves_sections_and_longest_prefix() -> None:
    assert active_href("/") == "/"
    assert active_href("/jobs") == "/jobs"
    # A detail page keeps its section link current.
    assert active_href("/jobs/abc-123") == "/jobs"
    assert active_href("/engagements/e-1") == "/engagements"
    # The longest matching entry wins: a nested route is not captured by its parent.
    assert active_href("/findings") == "/findings"
    assert active_href("/findings/diff") == "/findings/diff"
    assert active_href("/findings/attack") == "/findings/attack"
    # The dashboard never matches as a prefix of everything else.
    assert active_href("/metis") == "/metis"
    # An unknown path marks nothing as current rather than guessing.
    assert active_href("/does-not-exist") == ""


def test_active_nav_covers_every_declared_entry() -> None:
    # Every visible navigation target resolves to itself; the bar and the resolver
    # share one source of truth, so a new page cannot ship without a current marker.
    for entry in NAV_ENTRIES:
        assert active_href(entry.href) == entry.href


def test_pages_mark_exactly_one_current_link(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    for path, expected in (
        ("/", "/"),
        ("/jobs", "/jobs"),
        ("/findings", "/findings"),
        ("/findings/diff", "/findings/diff"),
        ("/findings/attack", "/findings/attack"),
        ("/metis", "/metis"),
        ("/engagements", "/engagements"),
    ):
        page = client.get(path)
        assert page.status_code == 200, page.text
        current = re.findall(r'<a href="([^"]+)"\s+aria-current="page">', page.text)
        assert current == [expected], (path, current)


def test_menu_entries_match_the_pages_a_limited_identity_can_open(tmp_path: Path) -> None:
    # The filter is only honest if a shown entry opens and a hidden one is refused.
    client = _client(tmp_path, api_key_scopes=("jobs:read", "findings:read", "metis:read"))
    _login(client)
    shown = set(re.findall(r'<a href="(/[^"]*)"', client.get("/jobs").text.split("<main")[0]))
    for entry in NAV_ENTRIES:
        answer = client.get(entry.href, follow_redirects=False)
        assert (answer.status_code == 200) == (entry.href in shown), entry.href


def test_login_page_has_no_navigation_or_current_marker(tmp_path: Path) -> None:
    # The sign-in page overrides the primary nav; it must not emit a current marker.
    client = _client(tmp_path)
    page = client.get("/login")
    assert page.status_code == 200, page.text
    assert 'aria-current="page"' not in page.text
    assert 'aria-label="Primary"' not in page.text


# --- WEB-5: from the wizard to the result and its report -------------------------


def _finished_job(
    tmp_path: Path,
    *,
    state: JobState = JobState.SUCCEEDED,
    findings: list[object] | None = None,
    **result: object,
) -> str:
    """Queue one job and record a synthetic result, as a worker would."""
    store = ThemisJobStore(tmp_path / "jobs.sqlite3")
    job = store.submit(
        scanner="nmap",
        target="127.0.0.1",
        target_kind="host",
        scope_path=tmp_path / "scopes" / "engagement.json",
        authorized=True,
    )
    store.claim_next("worker-1")
    if findings is None:
        findings = [
            Finding(
                title=title, severity=severity, asset_id="127.0.0.1", source=Source.THEMIS
            ).model_dump(mode="json")
            for title, severity in (("Quiet banner", "low"), ("<b>Open door</b>", "critical"))
        ]
    document = {"finding_count": len(findings), "findings": findings, "assets": [], **result}
    store.complete(job.job_id, worker_id="worker-1", state=state, result=document)
    return job.job_id


def test_a_finished_job_shows_its_findings_and_offers_every_report(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    job_id = _finished_job(tmp_path)
    page = client.get(f"/jobs/{job_id}").text
    # Riskiest first, and target text cannot inject markup.
    assert page.index("&lt;b&gt;Open door") < page.index("Quiet banner")
    assert "<b>Open door" not in page
    assert re.search(r'aria-current="step">Read the result<', page)
    for name, marker in (
        ("html", b"<html lang='en'>"),
        ("md", b"# "),
        ("json", b'"olympus.security-report"'),
        ("csv", b"Quiet banner"),
        ("sarif", b"sarif"),
        ("pdf", b"%PDF"),
    ):
        assert f"/jobs/{job_id}/report?format={name}" in page
        report = client.get(f"/jobs/{job_id}/report?format={name}")
        assert report.status_code == 200, report.text
        assert marker in report.content
        assert f'filename="olympus-report-{job_id}' in report.headers["content-disposition"]
        assert report.headers["cache-control"] == "no-store"


def test_a_partial_report_says_so_away_from_the_page(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    job_id = _finished_job(
        tmp_path, state=JobState.PARTIAL, partial=True, partial_reason="Two ports skipped"
    )
    assert "Do not read it as a clean result" in client.get(f"/jobs/{job_id}").text
    assert "partial coverage" in client.get(f"/jobs/{job_id}/report").text


def test_job_findings_and_report_need_the_findings_scope(tmp_path: Path) -> None:
    client = _client(tmp_path, api_key_scopes=("jobs:read", "jobs:write"))
    _login(client)
    job_id = _finished_job(tmp_path)
    page = client.get(f"/jobs/{job_id}")
    assert page.status_code == 200
    assert "Quiet banner" not in page.text and "/report?format" not in page.text
    assert client.get(f"/jobs/{job_id}/report").status_code == 403


def test_job_report_refuses_what_it_cannot_report(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    queued = _submit(client, _csrf(client), scanner="nmap", target="127.0.0.1")
    page = client.get(f"/jobs/{queued}").text
    assert re.search(r'aria-current="step">Run<', page) and "/report?format" not in page
    assert client.get(f"/jobs/{queued}/report").status_code == 409
    assert client.get(f"/jobs/{queued}/report?format=exe").status_code == 422
    assert client.get("/jobs/missing/report").status_code == 404
    ThemisJobStore(tmp_path / "jobs.sqlite3").cancel(queued)

    # A record that no longer matches the contract is reported, never shown in part.
    broken = _finished_job(tmp_path, findings=[{"title": "half a finding"}])
    page = client.get(f"/jobs/{broken}").text
    assert "could not be read" in page and "/report?format" not in page
    assert client.get(f"/jobs/{broken}/report").status_code == 503


def test_an_invalid_request_names_its_fields_and_keeps_the_form(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "olympus.themis.web_views.assessments._ready_scanner_names", lambda: {"nmap"}
    )
    client = _client(tmp_path)
    _login(client)
    wrong = {"scope_id": "../etc", "max_attempts": "99", "target": "kept.example"}
    for path, extra in (("/assessments/preview", {"activity": "network"}), ("/jobs", {})):
        response = client.post(
            path,
            data={
                "csrf_token": _csrf(client),
                "scanner": "nmap",
                "target_kind": "domain",
                "authorized": "on",
                **wrong,
                **extra,
            },
        )
        assert response.status_code == 422
        assert "Check these fields: Registered scope, Max attempts." in response.text
        assert 'value="kept.example"' in response.text and 'value="99"' in response.text
        assert re.search(r'<option value="domain" selected', response.text)


def test_the_wizard_and_the_command_line_queue_the_same_job(tmp_path: Path) -> None:
    """The worker sees one record, so gates, audit and evidence cannot differ by interface."""
    from typer.testing import CliRunner

    from olympus.cli import app

    client, signed, engagement_id, public_key = _signed_web_client(tmp_path)
    _login(client)
    manifest, key = tmp_path / "manifest.json", tmp_path / "approver.pem"
    manifest.write_text(signed.model_dump_json(), encoding="utf-8")
    key.write_text(public_key, encoding="utf-8")
    response = client.post(
        "/jobs",
        data={
            "scanner": "nmap",
            "target": "www.acme.test",
            "target_kind": "domain",
            "scope_id": "engagement",
            "engagement_id": engagement_id,
            "authorized": "on",
            "csrf_token": _csrf(client),
            "signed_manifest": signed.model_dump_json(),
            "max_attempts": "2",
        },
        follow_redirects=False,
    )
    assert response.status_code == 303, response.text
    arguments = ["themis", "jobs", "submit", "nmap", "--target", "www.acme.test"]
    arguments += ["--kind", "domain", "--max-attempts", "2", "--i-am-authorized"]
    arguments += ["--scope", str(tmp_path / "scopes" / "engagement.json")]
    arguments += ["--database", str(tmp_path / "jobs.sqlite3"), "--signed-manifest", str(manifest)]
    arguments += ["--manifest-public-key", str(key), "--engagement-storage", str(tmp_path)]
    result = CliRunner().invoke(app, arguments)
    assert result.exit_code == 0, result.output

    store = ThemisJobStore(tmp_path / "jobs.sqlite3")
    first, second = (store.execution_record(job.job_id) for job in store.list())
    differs = {"job_id", "created_at", "updated_at", "available_at", "result_sequence"}
    plain = [
        {name: value for name, value in vars(record).items() if name not in differs}
        for record in (first, second)
    ]
    assert plain[0] == plain[1]
    assert plain[0]["manifest_sha256"] == signed.manifest_sha256


def test_guided_flow_carries_the_engine_options_to_the_job(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from olympus.themis.web_views import assessments

    monkeypatch.setattr(assessments, "_ready_scanner_names", lambda: {"nmap", "nuclei"})
    client = _client(tmp_path)
    _login(client)
    csrf = _csrf(client)
    assert 'value="nuclei:quick"' in client.get("/assessments/new").text

    options = {"activity": "web", "scanner": "nuclei", "engine_profile": "nuclei:quick"}
    preview = _preview(client, csrf, **options, timeout_seconds="600")
    assert preview.status_code == 200, preview.text
    assert "high,critical" in preview.text  # the planned command shows what the profile adds
    assert "600 seconds" in preview.text
    assert 'name="engine_profile" value="quick"' in preview.text

    job_id = _submit(client, csrf, scanner="nuclei", engine_profile="quick", timeout_seconds="600")
    detail = client.get(f"/jobs/{job_id}").text
    assert "Engine profile" in detail and "600 seconds" in detail

    other = _preview(
        client, csrf, activity="network", scanner="nmap", engine_profile="nuclei:quick"
    )
    assert other.status_code == 422
    assert "belongs to nuclei" in other.text
    too_long = _preview(client, csrf, **options, timeout_seconds="3601")
    assert too_long.status_code == 422
    assert "Check these fields: Longest run, in seconds" in too_long.text


def test_a_full_queue_is_explained_and_keeps_the_form(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("THEMIS_MAX_QUEUED_JOBS", "1")
    client = _client(tmp_path)
    _login(client)
    csrf = _csrf(client)
    _submit(client, csrf)
    full = client.post(
        "/jobs",
        data={
            "scanner": "nmap",
            "target": "127.0.0.9",
            "scope_id": "engagement",
            "authorized": "on",
            "csrf_token": csrf,
        },
    )
    assert full.status_code == 503
    assert full.headers["retry-after"] == "60"
    assert "The queue is full (jobs waiting: 1)" in full.text
    assert 'value="127.0.0.9"' in full.text


def test_missing_resources_are_explained_with_a_remedy(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    job_id = _submit(client, _csrf(client), scanner="nuclei")
    store = ThemisJobStore(tmp_path / "jobs.sqlite3")
    store.claim_next("worker-a")
    store.complete(
        job_id,
        worker_id="worker-a",
        state=JobState.FAILED,
        error="EngineResourceError: nuclei needs 1024 MiB of free memory",
    )
    page = client.get(f"/jobs/{job_id}").text
    assert "did not have enough memory or disk space" in page
    assert "1024 MiB" in page


_SIGMA_FAITHFUL = """\
title: Encoded PowerShell
logsource:
  product: windows
  service: sysmon
detection:
  selection:
    Image: powershell.exe
    CommandLine|contains: encoded
  condition: selection
level: high
tags:
  - attack.t1059.001
"""

_SIGMA_UNSUPPORTED = """\
title: Or logic
logsource:
  product: windows
detection:
  selection:
    Image: a.exe
  filter:
    User: SYSTEM
  condition: selection or filter
"""


def test_apollo_web_sigma_import_converts_faithful_subset(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    page = client.get("/apollo")
    token = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text)
    assert token is not None
    assert "Import a Sigma rule" in page.text
    result = client.post(
        "/apollo/sigma-import",
        data={"csrf_token": token.group(1), "sigma": _SIGMA_FAITHFUL},
    )
    assert result.status_code == 200, result.text
    assert "Converted Apollo rule" in result.text
    assert "windows.sysmon" in result.text
    assert "T1059.001" in result.text
    # The |contains modifier is imported as a matcher, not a silent exact match.
    assert "CommandLine contains encoded" in result.text


def test_apollo_web_sigma_import_refuses_unsupported_with_reason(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    page = client.get("/apollo")
    token = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text)
    assert token is not None
    result = client.post(
        "/apollo/sigma-import",
        data={"csrf_token": token.group(1), "sigma": _SIGMA_UNSUPPORTED},
    )
    assert result.status_code == 422
    assert "unsupported condition operator" in result.text


def test_apollo_web_sigma_import_rejects_forged_csrf(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    client.get("/apollo")
    result = client.post(
        "/apollo/sigma-import",
        data={"csrf_token": "forged", "sigma": _SIGMA_FAITHFUL},
    )
    assert result.status_code == 403


_SANCTIONS_DATASET = json.dumps(
    [
        {
            "id": "ofac-0001",
            "schema": "Organization",
            "datasets": ["us_ofac_sdn"],
            "properties": {"name": ["Acme Front Company"], "topics": ["sanction"]},
        }
    ]
)


def test_metis_web_screen_reports_a_potential_match_with_limits(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    page = client.get("/metis")
    token = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text)
    assert token is not None
    assert "Sanctions screening" in page.text
    result = client.post(
        "/metis/screen",
        data={
            "csrf_token": token.group(1),
            "subject": "acme front company",
            "dataset": _SANCTIONS_DATASET,
        },
    )
    assert result.status_code == 200, result.text
    assert "potential match" in result.text
    assert "us_ofac_sdn" in result.text
    # The namesake limitation must be shown so a hit is not over-read.
    assert "potential namesake" in result.text


def test_metis_web_screen_is_clear_for_unlisted_subject(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    token = re.search(r'name="csrf_token" value="([0-9a-f]+)"', client.get("/metis").text)
    assert token is not None
    result = client.post(
        "/metis/screen",
        data={
            "csrf_token": token.group(1),
            "subject": "Nobody Unlisted Ltd",
            "dataset": _SANCTIONS_DATASET,
        },
    )
    assert result.status_code == 200, result.text
    assert "No listed entry matched the subject." in result.text


def test_metis_web_screen_rejects_bad_dataset_and_forged_csrf(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    token = re.search(r'name="csrf_token" value="([0-9a-f]+)"', client.get("/metis").text)
    assert token is not None
    bad = client.post(
        "/metis/screen",
        data={"csrf_token": token.group(1), "subject": "x", "dataset": "{not json"},
    )
    assert bad.status_code == 422
    forged = client.post(
        "/metis/screen",
        data={"csrf_token": "forged", "subject": "x", "dataset": _SANCTIONS_DATASET},
    )
    assert forged.status_code == 403


def _sample_investigation_json() -> str:
    from olympus.argus.graph import Entity, EntityType, Investigation

    graph = Investigation("case")
    d = graph.add_entity(Entity(EntityType.DOMAIN, "x.example"))
    ip = graph.add_entity(Entity(EntityType.IP, "203.0.113.1"))
    graph.add_relationship(d, ip, "resolves_to")
    return json.dumps(graph.to_dict())


def test_argus_web_graph_export_renders_requested_format(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    page = client.get("/argus")
    token = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text)
    assert token is not None
    assert "Investigation graph export" in page.text
    result = client.post(
        "/argus/graph-export",
        data={
            "csrf_token": token.group(1),
            "export_format": "maltego",
            "investigation": _sample_investigation_json(),
        },
    )
    assert result.status_code == 200, result.text
    assert "source_type,source_value,relationship,target_type,target_value" in result.text
    assert "domain,x.example,resolves_to,ip,203.0.113.1" in result.text


def test_argus_web_graph_export_rejects_non_investigation_json(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    token = re.search(r'name="csrf_token" value="([0-9a-f]+)"', client.get("/argus").text)
    assert token is not None
    bad_json = client.post(
        "/argus/graph-export",
        data={"csrf_token": token.group(1), "export_format": "graphml", "investigation": "{oops"},
    )
    assert bad_json.status_code == 422
    assert "not valid JSON" in bad_json.text
    wrong_shape = client.post(
        "/argus/graph-export",
        data={
            "csrf_token": token.group(1),
            "export_format": "graphml",
            "investigation": json.dumps({"entities": "not-a-list"}),
        },
    )
    assert wrong_shape.status_code == 422
    assert "not an Argus investigation export" in wrong_shape.text
    forged = client.post(
        "/argus/graph-export",
        data={"csrf_token": "forged", "export_format": "graphml", "investigation": "{}"},
    )
    assert forged.status_code == 403


def test_apollo_web_honeytoken_gen_and_scan(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    page = client.get("/apollo")
    assert page.status_code == 200
    assert "Honeytokens" in page.text
    token_csrf = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text)
    assert token_csrf is not None
    gen = client.post(
        "/apollo/honeytoken-gen",
        data={
            "csrf_token": token_csrf.group(1),
            "token_type": "web_beacon",
            "label": "wiki admin page",
            "base_domain": "canary.example.com",
        },
    )
    assert gen.status_code == 200, gen.text
    trap = re.search(r"https://canary\.example\.com/b/[0-9a-f]+\.png", gen.text)
    assert trap is not None
    registry = json.dumps(
        {
            "schema_name": "olympus.honeytoken-registry",
            "tokens": [
                {
                    "token_type": "web_beacon",
                    "label": "wiki admin page",
                    "trap": trap.group(0),
                    "slug": trap.group(0).rsplit("/", 1)[1].removesuffix(".png"),
                }
            ],
        }
    )
    scan = client.post(
        "/apollo/honeytoken-scan",
        data={
            "csrf_token": token_csrf.group(1),
            "registry": registry,
            "observations": f"1.2.3.4 GET {trap.group(0)} 200\nquiet",
        },
    )
    assert scan.status_code == 200, scan.text
    assert "honeytoken(s) triggered" in scan.text
    # The namesake/attribution disclaimer must be shown.
    assert "never attribution" in scan.text


def test_apollo_web_honeytoken_gen_rejects_bad_domain(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    token = re.search(r'name="csrf_token" value="([0-9a-f]+)"', client.get("/apollo").text)
    assert token is not None
    bad = client.post(
        "/apollo/honeytoken-gen",
        data={
            "csrf_token": token.group(1),
            "token_type": "web_beacon",
            "label": "x",
            "base_domain": "https://nope/path",
        },
    )
    assert bad.status_code == 422
    forged = client.post(
        "/apollo/honeytoken-scan",
        data={"csrf_token": "forged", "registry": "{}", "observations": "x"},
    )
    assert forged.status_code == 403


def test_apollo_web_honeytoken_scan_rejects_bad_registry(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    token = re.search(r'name="csrf_token" value="([0-9a-f]+)"', client.get("/apollo").text)
    assert token is not None
    bad = client.post(
        "/apollo/honeytoken-scan",
        data={"csrf_token": token.group(1), "registry": "{not json", "observations": "x"},
    )
    assert bad.status_code == 422
    assert "not a valid honeytoken registry" in bad.text


def _sample_gallery_manifest() -> str:
    import base64

    png = base64.b64decode(
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
    )
    return json.dumps(
        {
            "schema_name": "olympus.artemis-gallery",
            "captured": 1,
            "snapshots": [
                {
                    "url": "https://portal.example/",
                    "title": "Portal",
                    "status": 200,
                    "width": 1280,
                    "height": 800,
                    "thumbnail_data_uri": "data:image/png;base64,"
                    + base64.b64encode(png).decode("ascii"),
                }
            ],
            "limitations": ["point-in-time render"],
        }
    )


def test_artemis_web_snapshot_gallery_renders_thumbnails(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    page = client.get("/artemis")
    assert page.status_code == 200
    assert "Snapshot gallery" in page.text
    token = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text)
    assert token is not None
    result = client.post(
        "/artemis/snapshot-gallery",
        data={"csrf_token": token.group(1), "manifest": _sample_gallery_manifest()},
    )
    assert result.status_code == 200, result.text
    assert "1 snapshot(s)" in result.text
    assert "data:image/png;base64," in result.text
    assert "https://portal.example/" in result.text


def test_artemis_web_snapshot_gallery_rejects_bad_and_forged(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    token = re.search(r'name="csrf_token" value="([0-9a-f]+)"', client.get("/artemis").text)
    assert token is not None
    bad = client.post(
        "/artemis/snapshot-gallery",
        data={"csrf_token": token.group(1), "manifest": "{not json"},
    )
    assert bad.status_code == 422
    assert "not valid JSON" in bad.text
    wrong = client.post(
        "/artemis/snapshot-gallery",
        data={"csrf_token": token.group(1), "manifest": json.dumps({"schema_name": "x"})},
    )
    assert wrong.status_code == 422
    assert "not an Artemis gallery manifest" in wrong.text
    forged = client.post(
        "/artemis/snapshot-gallery",
        data={"csrf_token": "forged", "manifest": "{}"},
    )
    assert forged.status_code == 403


def test_artemis_web_snapshot_gallery_drops_hostile_thumbnail(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    token = re.search(r'name="csrf_token" value="([0-9a-f]+)"', client.get("/artemis").text)
    assert token is not None
    hostile = json.dumps(
        {
            "schema_name": "olympus.artemis-gallery",
            "snapshots": [
                {
                    "url": "https://x.example/",
                    "thumbnail_data_uri": "data:text/html;base64,PHN2Zz4=",
                }
            ],
        }
    )
    result = client.post(
        "/artemis/snapshot-gallery",
        data={"csrf_token": token.group(1), "manifest": hostile},
    )
    assert result.status_code == 200, result.text
    # The textarea legitimately echoes the pasted manifest, so the hostile URI
    # can appear there; what must not happen is it being rendered as an image.
    assert 'src="data:text/html' not in result.text
    assert "No inline thumbnail in the manifest." in result.text


def test_hermes_web_exposure_analyzer_scope_gates_and_masks(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    page = client.get("/hermes")
    assert "Public exposure analysis" in page.text
    token = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text)
    assert token is not None
    # Synthetic JWT fixture (not a live credential) to prove masked redaction.
    _exposure_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJvbHkifQ.c3ludGhzaWduYXR1cmU"
    payload = json.dumps(
        {
            "items": [
                {
                    "repository": {"full_name": "acmecorp/app"},
                    "path": "prod.env",
                    "html_url": "https://github.com/acmecorp/app/blob/main/prod.env",
                    "text_matches": [{"fragment": f"T={_exposure_jwt}"}],
                },
                {"repository": {"full_name": "attacker/x"}, "path": "y", "html_url": "u"},
            ]
        }
    )
    result = client.post(
        "/hermes/exposure",
        data={
            "csrf_token": token.group(1),
            "scope": json.dumps({"github_owners": ["acmecorp"]}),
            "kind": "github-code",
            "payload": payload,
        },
    )
    assert result.status_code == 200, result.text
    assert "1 in-scope exposure(s)" in result.text
    assert "<code>acmecorp/app</code>" in result.text
    # The pasted payload is echoed in the textarea, but the out-of-scope repo
    # must never appear as a rendered result row.
    assert "<code>attacker/x</code>" not in result.text
    # The operator's pasted payload is echoed in the textarea like every paste
    # form, but the detected secret must only ever be rendered masked in the
    # results region (after the form), never raw.
    results_region = result.text.split("</textarea>")[-1]
    assert _exposure_jwt not in results_region
    assert "jwt" in results_region
    assert "eyJh…" in results_region


def test_hermes_web_exposure_analyzer_rejects_bad_scope_and_forged(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    token = re.search(r'name="csrf_token" value="([0-9a-f]+)"', client.get("/hermes").text)
    assert token is not None
    bad = client.post(
        "/hermes/exposure",
        data={
            "csrf_token": token.group(1),
            "scope": "{bad",
            "kind": "github-code",
            "payload": "{}",
        },
    )
    assert bad.status_code == 422
    assert "valid JSON" in bad.text
    forged = client.post(
        "/hermes/exposure",
        data={"csrf_token": "forged", "scope": "{}", "kind": "github-code", "payload": "{}"},
    )
    assert forged.status_code == 403


def test_argus_web_device_analyzer_scope_gates_and_hides_content(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    page = client.get("/argus")
    assert "Exposed device analysis" in page.text
    token = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text)
    assert token is not None
    payload = json.dumps(
        {
            "matches": [
                {
                    "ip_str": "192.0.2.10",
                    "port": 554,
                    "product": "Hikvision",
                    "devicetype": "webcam",
                    "hostnames": ["cam1.acme.example"],
                    "data": "RTSP SECRET-BANNER",
                    "_shodan": {"module": "rtsp"},
                },
                {"ip_str": "8.8.8.8", "port": 53, "hostnames": ["dns.google"], "data": "x"},
            ]
        }
    )
    result = client.post(
        "/argus/device-exposure",
        data={
            "csrf_token": token.group(1),
            "scope": json.dumps({"networks": ["192.0.2.0/24"]}),
            "payload": payload,
        },
    )
    assert result.status_code == 200, result.text
    assert "1 in-scope device(s)" in result.text
    assert "<code>192.0.2.10</code>" in result.text
    assert "<code>8.8.8.8</code>" not in result.text  # out of scope, dropped from results
    results_region = result.text.split("</textarea>")[-1]
    assert "SECRET-BANNER" not in results_region  # device content never rendered


def test_argus_web_device_analyzer_rejects_bad_and_forged(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    token = re.search(r'name="csrf_token" value="([0-9a-f]+)"', client.get("/argus").text)
    assert token is not None
    bad = client.post(
        "/argus/device-exposure",
        data={"csrf_token": token.group(1), "scope": "{bad", "payload": "{}"},
    )
    assert bad.status_code == 422
    assert "valid JSON" in bad.text
    forged = client.post(
        "/argus/device-exposure",
        data={"csrf_token": "forged", "scope": "{}", "payload": "{}"},
    )
    assert forged.status_code == 403


def _pipeline_result_json(*, with_violation: bool) -> str:
    """One olympus.ai-pipeline-result document, built from the real serializers."""
    from olympus.ai.orchestrator import (
        ActionClass,
        GateDecision,
        OrchestratorCheckpoint,
        StepOutcome,
    )

    outcome = StepOutcome(
        action="scan:nmap",
        action_class=ActionClass.ACTIVE,
        decision=GateDecision.REQUIRES_AUTHORIZATION,
        status="ran",
        detail="live",
    )
    checkpoint = OrchestratorCheckpoint(completed=("scan:nmap",), calls_spent=1, trail=(outcome,))
    violations = (
        [{"action": "scan:nmap", "code": "ran-without-authorization", "detail": "x"}]
        if with_violation
        else []
    )
    return json.dumps(
        {
            "schema_name": "olympus.ai-pipeline-result",
            "schema_version": "1.0.0",
            "target": "127.0.0.1",
            "plan": ["scan:nmap"],
            "outcomes": [outcome.to_dict()],
            "checkpoint": checkpoint.to_dict(),
            "verification": {"ok": not violations, "violations": violations},
        }
    )


def test_ai_console_page_offers_an_empty_form(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    page = client.get("/ai")
    assert page.status_code == 200, page.text
    assert "AI workflow console" in page.text


def test_ai_console_renders_a_clean_workflow_as_verified(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    page = client.get("/ai")
    match = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text)
    assert match is not None
    result = client.post(
        "/ai",
        data={
            "csrf_token": match.group(1),
            "workflow": _pipeline_result_json(with_violation=False),
        },
    )
    assert result.status_code == 200, result.text
    assert "scan:nmap" in result.text
    assert ">verified<" in result.text  # the step's epistemic standing
    assert "raised no violation" in result.text


def test_ai_console_never_hides_a_verifier_violation(tmp_path: Path) -> None:
    # Honesty (WEB-8): a recorded "ran" step the verifier flagged is shown as
    # recorded-unverified, and the violation itself is shown.
    client = _client(tmp_path)
    _login(client)
    page = client.get("/ai")
    match = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text)
    assert match is not None
    result = client.post(
        "/ai",
        data={"csrf_token": match.group(1), "workflow": _pipeline_result_json(with_violation=True)},
    )
    assert result.status_code == 200, result.text
    assert "recorded-unverified" in result.text
    assert "ran-without-authorization" in result.text
    assert "is not clean" in result.text


def test_ai_console_reports_a_malformed_workflow_with_a_static_message(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    page = client.get("/ai")
    match = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page.text)
    assert match is not None
    result = client.post(
        "/ai",
        data={"csrf_token": match.group(1), "workflow": '{"schema_name":"wrong"}'},
    )
    assert result.status_code == 422
    assert "olympus.ai-pipeline-result" in result.text


def test_ai_console_requires_the_athena_read_scope(tmp_path: Path) -> None:
    client = _client(tmp_path, api_key_scopes=("capabilities:read",))
    _login(client)
    assert client.get("/ai").status_code == 403
    assert client.post("/ai", data={"csrf_token": "x"}).status_code == 403


def test_ai_console_rejects_a_forged_csrf_token(tmp_path: Path) -> None:
    client = _client(tmp_path)
    _login(client)
    forged = client.post("/ai", data={"csrf_token": "forged", "workflow": "{}"})
    assert forged.status_code == 403
