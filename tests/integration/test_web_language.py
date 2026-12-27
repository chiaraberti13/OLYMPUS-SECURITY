"""The Web interface in two languages: how it is chosen, and what must not change."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient

from olympus.themis.api import ApiSettings
from olympus.themis.web import create_web_app

pytestmark = pytest.mark.integration

ITALIAN = {"Accept-Language": "it-IT,it;q=0.9,en;q=0.5"}
KEY = "integration-key-0123456789-abcdef"


@pytest.fixture
def client(tmp_path: Path) -> TestClient:
    scopes = tmp_path / "scopes"
    scopes.mkdir()
    settings = ApiSettings(
        database=tmp_path / "jobs.sqlite3",
        scope_directory=scopes,
        api_key=KEY,
        api_key_scopes=("jobs:read", "jobs:write", "findings:read"),
        audit_path=tmp_path / "audit.log",
    )
    # The choice travels in a Secure cookie, so the client must speak HTTPS.
    app = create_web_app(settings)
    return TestClient(app, base_url="https://testserver", follow_redirects=False)


def test_the_browser_language_is_the_first_choice(client: TestClient) -> None:
    page = client.get("/login", headers=ITALIAN)

    assert '<html lang="it">' in page.text and "Accedi" in page.text
    assert page.headers["content-language"] == "it"
    assert {"Accept-Language", "Cookie"} <= {v.strip() for v in page.headers["vary"].split(",")}
    assert '<html lang="en">' in client.get("/login", headers={"Accept-Language": "fr"}).text


def test_a_saved_choice_wins_over_the_browser(client: TestClient) -> None:
    saved = client.post("/language", data={"lang": "en", "next": "/login"}, headers=ITALIAN)

    assert saved.status_code == 303 and saved.headers["location"] == "/login"
    cookie = saved.headers["set-cookie"].lower()
    assert "olympus_lang=en" in cookie and "samesite=" in cookie
    assert '<html lang="en">' in client.get("/login", headers=ITALIAN).text


@pytest.mark.parametrize(
    "target", ["https://evil.example/", "//evil.example", "/\\evil.example", "javascript:alert(1)"]
)
def test_the_return_address_never_leaves_the_site(client: TestClient, target: str) -> None:
    saved = client.post("/language", data={"lang": "it", "next": target})
    assert saved.headers["location"] == "/"


def test_an_unknown_language_is_refused_and_not_saved(client: TestClient) -> None:
    refused = client.post("/language", data={"lang": "xx", "next": "/"})
    assert refused.status_code == 422
    assert "set-cookie" not in refused.headers


def test_error_pages_are_translated_and_the_api_is_not(client: TestClient) -> None:
    page = client.get("/missing-page", headers={**ITALIAN, "Accept": "text/html"})
    assert page.status_code == 404 and '<html lang="it">' in page.text

    italian = client.get("/v1/jobs", headers=ITALIAN)
    english = client.get("/v1/jobs", headers={"Accept-Language": "en"})
    assert italian.status_code == english.status_code
    assert json.loads(italian.text)["detail"] == json.loads(english.text)["detail"]
