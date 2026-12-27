"""Sign-in throttling, client origin and response headers of the web UI (SEC-7, SEC-9)."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from olympus.themis.api import ApiSettings
from olympus.themis.identity import SCOPES, IdentityRegister, add_identity, save_register
from olympus.themis.web import create_web_app
from olympus.themis.web_boundary import (
    FAILURES_PER_ORIGIN,
    LoginThrottle,
    client_origin,
    is_https,
    parse_trusted_proxies,
)

pytestmark = pytest.mark.unit

API_KEY = "a" * 32
PROXY = "10.0.0.1"


def _app(tmp_path: Path, **overrides: object):  # type: ignore[no-untyped-def]
    scopes = tmp_path / "scopes"
    scopes.mkdir(exist_ok=True)
    base: dict[str, object] = {
        "database": tmp_path / "jobs.sqlite3",
        "scope_directory": scopes,
        "api_key": API_KEY,
        "api_key_scopes": SCOPES,
    }
    base.update(overrides)
    return create_web_app(ApiSettings(**base))  # type: ignore[arg-type]


def _from(app, host: str, scheme: str = "https", name: str = "olympus.example"):  # type: ignore[no-untyped-def]
    return TestClient(app, base_url=f"{scheme}://{name}", client=(host, 5000))


def _sign_in(client: TestClient, key: str, **headers: str) -> int:
    return client.post(
        "/login",
        data={"api_key": key},
        headers={name.replace("_", "-"): value for name, value in headers.items()},
        follow_redirects=False,
    ).status_code


def test_failures_from_one_origin_do_not_lock_out_another(tmp_path: Path) -> None:
    app = _app(tmp_path)
    attacker = _from(app, "198.51.100.7")
    codes = [_sign_in(attacker, "wrong") for _ in range(60)]
    assert codes == [401] * FAILURES_PER_ORIGIN + [429] * (60 - FAILURES_PER_ORIGIN)
    assert _sign_in(attacker, API_KEY) == 429
    assert _sign_in(_from(app, "203.0.113.9"), API_KEY) == 303


def test_refused_sign_in_says_when_to_retry(tmp_path: Path) -> None:
    client = _from(_app(tmp_path), "198.51.100.7")
    for _ in range(FAILURES_PER_ORIGIN):
        _sign_in(client, "wrong")
    refused = client.post("/login", data={"api_key": "wrong"})
    assert refused.status_code == 429
    assert 1 <= int(refused.headers["retry-after"]) <= 60


def test_successful_sign_ins_are_not_counted(tmp_path: Path) -> None:
    client = _from(_app(tmp_path), "203.0.113.9")
    assert {_sign_in(client, API_KEY) for _ in range(70)} == {303}


def test_forged_forwarded_header_does_not_change_the_origin(tmp_path: Path) -> None:
    attacker = _from(_app(tmp_path), "198.51.100.7")
    codes = [
        _sign_in(attacker, "wrong", x_forwarded_for=f"192.0.2.{index}")
        for index in range(FAILURES_PER_ORIGIN + 1)
    ]
    assert codes[-1] == 429


def test_trusted_proxy_separates_the_people_behind_it(tmp_path: Path) -> None:
    proxy = _from(_app(tmp_path, trusted_proxies=(PROXY,)), PROXY)
    # The client may prepend anything; only the hop the proxy appended counts.
    for index in range(FAILURES_PER_ORIGIN):
        _sign_in(proxy, "wrong", x_forwarded_for=f"192.0.2.{index}, 198.51.100.7")
    assert _sign_in(proxy, API_KEY, x_forwarded_for="198.51.100.7") == 429
    assert _sign_in(proxy, API_KEY, x_forwarded_for="203.0.113.9") == 303


@pytest.mark.parametrize(
    ("peer", "forwarded", "expected"),
    [
        ("198.51.100.7", None, "198.51.100.7"),
        ("198.51.100.7", "192.0.2.1", "198.51.100.7"),
        (PROXY, None, PROXY),
        (PROXY, "192.0.2.1, 203.0.113.9", "203.0.113.9"),
        (PROXY, "203.0.113.9, 10.0.0.2", "203.0.113.9"),
        (PROXY, "203.0.113.9, garbage", PROXY),
        ("::ffff:10.0.0.1", "203.0.113.9", "203.0.113.9"),
        ("2001:db8:1:2::5", None, "2001:db8:1:2::/64"),
        ("unix-socket", "203.0.113.9", "unix-socket"),
        (None, None, "unknown"),
    ],
)
def test_client_origin(peer: str | None, forwarded: str | None, expected: str) -> None:
    trusted = parse_trusted_proxies(("10.0.0.0/24",))
    assert client_origin(peer, forwarded, trusted) == expected


@pytest.mark.parametrize("value", ["0.0.0.0/0", "::/0", "proxy.internal", ""])
def test_unsafe_proxy_allowlist_is_refused_at_startup(tmp_path: Path, value: str) -> None:
    with pytest.raises(ValueError, match="trusted proxy"):
        _app(tmp_path, trusted_proxies=(value,))


def test_distributed_guessing_slows_failing_origins_only() -> None:
    throttle = LoginThrottle(per_origin=5, overall=20)
    for index in range(20):
        throttle.record_failure(f"192.0.2.{index}", now=float(index) / 10)
    assert throttle.retry_after("192.0.2.3", now=3.0) is not None
    assert throttle.retry_after("203.0.113.9", now=3.0) is None
    assert throttle.retry_after("192.0.2.3", now=62.0) is None


def test_the_number_of_tracked_origins_is_bounded() -> None:
    throttle = LoginThrottle(per_origin=1, max_tracked=3)
    for index in range(10):
        throttle.record_failure(f"192.0.2.{index}", now=1.0)
    assert len(throttle._failures) == 3
    assert throttle.retry_after("192.0.2.9", now=1.0) is not None


def test_hsts_is_sent_only_over_https_and_never_for_localhost(tmp_path: Path) -> None:
    app = _app(tmp_path, trusted_proxies=(PROXY,))
    header = "strict-transport-security"
    assert _from(app, "203.0.113.9").get("/login").headers[header] == "max-age=31536000"
    assert header not in _from(app, "203.0.113.9", "http").get("/login").headers
    assert header not in _from(app, "127.0.0.1", name="localhost").get("/login").headers
    forwarded = {"x-forwarded-proto": "https"}
    behind_proxy = _from(app, PROXY, "http").get("/login", headers=forwarded)
    assert behind_proxy.headers[header] == "max-age=31536000"
    forged = _from(app, "203.0.113.9", "http").get("/login", headers=forwarded)
    assert header not in forged.headers
    assert not is_https("http", None, "https", parse_trusted_proxies((PROXY,)))


def test_every_response_carries_the_hardening_headers(tmp_path: Path) -> None:
    client = _from(_app(tmp_path), "203.0.113.9")
    oversized = client.post("/login", content=b"x" * 70_000)
    assert oversized.status_code == 413
    for response in (client.get("/login"), client.get("/static/app.css"), oversized):
        assert "camera=()" in response.headers["permissions-policy"]
        assert response.headers["x-frame-options"] == "DENY"
        assert "default-src 'none'" in response.headers["content-security-policy"]


def test_reads_are_limited_apart_from_submissions_and_cancellation(tmp_path: Path) -> None:
    register, secret = add_identity(
        IdentityRegister(),
        identity_id="reader",
        scopes=SCOPES,
        rate_limit_per_minute=2,
    )
    path = tmp_path / "identities.json"
    save_register(path, register)
    client = _from(_app(tmp_path, api_key="", identities_path=path), "203.0.113.9")
    assert _sign_in(client, secret) == 303
    codes = [client.get("/tools").status_code for _ in range(11)]
    assert codes == [200] * 10 + [429]
    limited = client.get("/tools", headers={"accept": "text/html"})
    assert int(limited.headers["retry-after"]) >= 1
    # The refusal here is the missing CSRF token, not the exhausted read budget.
    assert client.post("/jobs/unknown/cancel", data={"csrf_token": "x"}).status_code == 403
