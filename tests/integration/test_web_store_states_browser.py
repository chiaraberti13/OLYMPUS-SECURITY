"""Real-browser checks for store status and keyboard access to the control plane.

Opt-in by dependency: skipped unless the optional ``playwright`` package and a
Chromium binary are available (set ``OLYMPUS_CHROMIUM`` to override the path).
Set ``OLYMPUS_REQUIRE_BROWSER=1`` to require both dependencies and a working browser.
The server binds to loopback only, on an ephemeral port, with synthetic data.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import threading
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

if os.environ.get("OLYMPUS_REQUIRE_BROWSER") == "1":
    import playwright.sync_api as sync_api
    import uvicorn
else:
    sync_api = pytest.importorskip("playwright.sync_api")
    uvicorn = pytest.importorskip("uvicorn")

from scripts.local_env import write_certificate

from olympus.core.i18n import LANGUAGES, tr
from olympus.core.models import Engagement, EngagementScope
from olympus.engagements.store import SqliteEngagementStore
from olympus.themis.api import ApiSettings
from olympus.themis.identity import SCOPES
from olympus.themis.jobs import HistoricalJobImport, JobState, ThemisJobStore
from olympus.themis.schedules import ScheduleStore
from olympus.themis.web import create_web_app

pytestmark = pytest.mark.integration

API_KEY = "b" * 32


#: ``chromium``, ``firefox`` or ``webkit`` (the engine of Safari).
BROWSER = os.environ.get("OLYMPUS_BROWSER", "chromium")


def _chromium_path() -> str | None:
    override = os.environ.get("OLYMPUS_CHROMIUM") if BROWSER == "chromium" else None
    if override:
        return override
    return None


def _launch_args() -> list[str]:
    # Containers commonly run as root, where Chromium refuses its sandbox.
    return ["--no-sandbox"] if os.environ.get("OLYMPUS_CHROMIUM_NO_SANDBOX") else []


def _settings(tmp_path: Path, **overrides: object) -> ApiSettings:
    scopes = tmp_path / "scopes"
    scopes.mkdir()
    (scopes / "engagement.json").write_text(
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
    base: dict[str, object] = {
        "database": tmp_path / "jobs.sqlite3",
        "scope_directory": scopes,
        "api_key": API_KEY,
        "api_key_scopes": SCOPES,
        "audit_path": tmp_path / "audit.log",
    }
    base.update(overrides)
    return ApiSettings(**base)  # type: ignore[arg-type]


#: The browser contexts in use, closed before the server they talk to.
_CONTEXTS: list[sync_api.BrowserContext] = []


class _Server:
    def __init__(self, settings: ApiSettings) -> None:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            self.port = probe.getsockname()[1]
        # HTTPS as in production: Safari's engine keeps no Secure cookie without it.
        certificate, key = settings.database.with_name("tls.pem"), settings.database.with_name("k")
        write_certificate(certificate, key)
        config = uvicorn.Config(
            create_web_app(settings),
            host="127.0.0.1",
            port=self.port,
            log_level="error",
            ssl_certfile=certificate,
            ssl_keyfile=key,
        )
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def __enter__(self) -> _Server:
        self.thread.start()
        deadline = time.monotonic() + 10
        while not self.server.started:
            if time.monotonic() > deadline:
                raise RuntimeError("web server did not start")
            time.sleep(0.05)
        return self

    def __exit__(self, *exc: object) -> None:
        # WebKit leaves its connections open, and the server would wait for them.
        while _CONTEXTS:
            _CONTEXTS.pop().close()
        self.server.should_exit = True
        self.thread.join(timeout=10)

    @property
    def url(self) -> str:
        return f"https://127.0.0.1:{self.port}"


@pytest.fixture
def browser_page() -> Iterator[object]:
    with sync_api.sync_playwright() as playwright:
        try:
            browser = getattr(playwright, BROWSER).launch(
                executable_path=_chromium_path(), args=_launch_args()
            )
        except sync_api.Error as exc:
            if os.environ.get("OLYMPUS_REQUIRE_BROWSER") == "1":
                raise
            pytest.skip(f"{BROWSER} unavailable: {type(exc).__name__}")
        context = browser.new_context(ignore_https_errors=True)
        _CONTEXTS.append(context)
        yield context.new_page()
        _CONTEXTS.clear()
        browser.close()


def _login(page: object, base: str) -> None:
    page.goto(f"{base}/login")  # type: ignore[attr-defined]
    page.fill('input[name="api_key"]', API_KEY)  # type: ignore[attr-defined]
    page.click('main button[type="submit"]')  # type: ignore[attr-defined]
    page.wait_for_url(f"{base}/")  # type: ignore[attr-defined]


def test_corrupt_stores_render_unavailable_not_empty_in_a_real_browser(
    tmp_path: Path, browser_page: object
) -> None:
    engagements = tmp_path / "engagements.db"
    engagements.write_bytes(b"not a SQLite database")
    findings = tmp_path / "findings"
    findings.mkdir()
    (findings / "broken.json").write_text("{", encoding="utf-8")
    settings = _settings(tmp_path, engagements_database=engagements, findings_directory=findings)
    with _Server(settings) as server:
        _login(browser_page, server.url)
        dashboard = browser_page.inner_text("body")  # type: ignore[attr-defined]
        assert "Findings unavailable" in dashboard
        assert "Findings by severity" not in dashboard

        browser_page.goto(f"{server.url}/engagements")  # type: ignore[attr-defined]
        listing = browser_page.inner_text("body")  # type: ignore[attr-defined]
        assert "configured engagement store is unavailable" in listing
        assert "No engagements yet" not in listing


def test_healthy_empty_store_is_not_reported_unavailable_in_a_real_browser(
    tmp_path: Path, browser_page: object
) -> None:
    database = tmp_path / "engagements.db"
    SqliteEngagementStore(database).close()
    with _Server(_settings(tmp_path, engagements_database=database)) as server:
        _login(browser_page, server.url)
        browser_page.goto(f"{server.url}/engagements")  # type: ignore[attr-defined]
        listing = browser_page.inner_text("body")  # type: ignore[attr-defined]
        assert "No engagements yet" in listing
        assert "store is unavailable" not in listing


@pytest.mark.parametrize("width", [360, 1280], ids=["mobile", "desktop"])
def test_keyboard_sign_in_and_skip_navigation(
    tmp_path: Path, browser_page: sync_api.Page, width: int
) -> None:
    browser_page.set_viewport_size({"width": width, "height": 800})
    with _Server(_settings(tmp_path)) as server:
        browser_page.goto(f"{server.url}/login")
        assert browser_page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        credential = browser_page.get_by_label("API credential", exact=True)
        sync_api.expect(credential).to_be_focused()
        browser_page.keyboard.type(API_KEY)
        browser_page.keyboard.press("Tab")
        sync_api.expect(browser_page.get_by_role("button", name="Sign in")).to_be_focused()
        browser_page.keyboard.press("Enter")

        browser_page.wait_for_url(f"{server.url}/")
        main = browser_page.get_by_role("main")
        sync_api.expect(main.get_by_role("heading", level=1, name="Overview")).to_be_visible()
        browser_page.keyboard.press("Tab")
        skip_link = browser_page.get_by_role("link", name="Skip to content")
        sync_api.expect(skip_link).to_be_focused()
        sync_api.expect(skip_link).to_be_in_viewport()
        browser_page.keyboard.press("Enter")
        browser_page.wait_for_url(f"{server.url}/#main")
        browser_page.keyboard.press("Tab")
        sync_api.expect(main.locator(":focus")).to_have_count(1)


def _use_a_wide_font(page: sync_api.Page) -> None:
    """Serve a wide fallback font, whatever this machine has: Inter may be missing."""
    tokens = Path(__file__).resolve().parents[2] / "src/olympus/themis/web_static/tokens.css"
    wide = tokens.read_text(encoding="utf-8").replace("Inter, ", '"DejaVu Sans", Verdana, ')
    page.route("**/tokens.css*", lambda route: route.fulfill(body=wide, content_type="text/css"))


@pytest.mark.parametrize("width", [320, 375, 1040])
def test_phone_menu_stays_closed_until_asked(
    tmp_path: Path, browser_page: sync_api.Page, width: int
) -> None:
    _use_a_wide_font(browser_page)
    browser_page.set_viewport_size({"width": width, "height": 700})
    with _Server(_settings(tmp_path)) as server:
        _login(browser_page, server.url)
        header = browser_page.locator(".topbar")
        assert header.bounding_box()["height"] <= 64
        for language in ("it", "en"):
            browser_page.locator(".language button").click()
            sync_api.expect(browser_page.locator("html")).to_have_attribute("lang", language)
            assert header.bounding_box()["height"] <= 64
        brand = browser_page.get_by_role("link", name="Olympus", exact=width < 480)
        sync_api.expect(brand).to_be_visible()
        menu = browser_page.get_by_role("button", name="Menu")
        findings = browser_page.get_by_role("link", name="Findings Review and triage")
        sync_api.expect(browser_page.get_by_role("navigation", name="Primary")).to_be_hidden()

        menu.focus()
        browser_page.keyboard.press("Enter")
        sync_api.expect(menu).to_have_attribute("aria-expanded", "true")
        browser_page.locator("summary", has_text="Results").press("Enter")
        sync_api.expect(findings).to_be_visible()
        assert header.bounding_box()["height"] <= 64
        assert browser_page.evaluate("document.documentElement.scrollWidth <= innerWidth")

        findings.focus()
        browser_page.keyboard.press("Escape")
        sync_api.expect(browser_page.locator("summary", has_text="Results")).to_be_focused()
        browser_page.keyboard.press("Escape")
        sync_api.expect(menu).to_be_focused()
        sync_api.expect(menu).to_have_attribute("aria-expanded", "false")


@pytest.mark.parametrize("width", [1160, 1280])
def test_desktop_menu_opens_one_group_inside_the_window(
    tmp_path: Path, browser_page: sync_api.Page, width: int
) -> None:
    _use_a_wide_font(browser_page)
    browser_page.set_viewport_size({"width": width, "height": 800})
    with _Server(_settings(tmp_path)) as server:
        _login(browser_page, server.url)
        assert browser_page.locator(".topbar").bounding_box()["height"] <= 64
        sync_api.expect(browser_page.get_by_role("button", name="Menu")).to_be_hidden()
        for group in ("Assessments", "Results", "Analysis", "Administration"):
            browser_page.locator("summary", has_text=group).press("Enter")
            sync_api.expect(browser_page.locator(".nav-group[open]")).to_have_count(1)
            panel = browser_page.locator(".nav-group[open] .nav-panel").bounding_box()
            assert panel["x"] >= 0 and panel["x"] + panel["width"] <= width
        browser_page.get_by_role("main").click(position={"x": 2, "y": 2})
        sync_api.expect(browser_page.locator(".nav-group[open]")).to_have_count(0)


def test_theme_follows_the_system_until_the_reader_chooses(
    tmp_path: Path, browser_page: sync_api.Page
) -> None:
    background = "getComputedStyle(document.body).backgroundColor"
    with _Server(_settings(tmp_path)) as server:
        browser_page.emulate_media(color_scheme="dark")
        browser_page.goto(f"{server.url}/login")
        dark = browser_page.evaluate(background)
        browser_page.emulate_media(color_scheme="light")
        light = browser_page.evaluate(background)
        assert dark != light
        browser_page.get_by_role("button", name="Dark theme").click()
        assert browser_page.evaluate(background) == dark
        browser_page.reload()
        assert browser_page.evaluate(background) == dark
        sync_api.expect(browser_page.get_by_role("button", name="Light theme")).to_be_visible()


def _seed_terminal_job(settings: ApiSettings) -> str:
    timestamp = datetime(2026, 1, 1, tzinfo=UTC)
    (job,) = ThemisJobStore(settings.database).import_historical_terminal(
        [
            HistoricalJobImport(
                idempotency_key="browser-history",
                scanner="fixture",
                target="127.0.0.1",
                target_kind="host",
                scope_path=settings.scope_directory / "engagement.json",
                state=JobState.PARTIAL,
                created_at=timestamp,
                finished_at=timestamp,
                result={
                    "partial": True,
                    "partial_reason": "Incomplete synthetic record",
                    "finding_count": 1,
                    "findings": [
                        {
                            "finding_id": "FND-2026-00009",
                            "title": "Synthetic finding",
                            "asset_id": "AST-1",
                            "severity": "medium",
                            "source": "themis",
                        }
                    ],
                },
            )
        ]
    )
    return job.job_id


def _seed_schedule(settings: ApiSettings) -> str:
    """A weekly schedule with one queued run, to exercise both tables of its page."""
    store = ThemisJobStore(settings.database)
    store.initialize()
    job = store.submit(
        scanner="nmap",
        target="127.0.0.1",
        target_kind="host",
        scope_path=settings.scope_directory / "engagement.json",
        authorized=True,
    )
    now = datetime.now(UTC)
    schedule = ScheduleStore(store).create(
        [job.job_id],
        name="Weekly check",
        every_hours=168,
        starts_at=now,
        ends_at=now + timedelta(days=60),
    )
    ScheduleStore(store).submit_due()
    return schedule.schedule_id


AUDITED_VIEWS = [
    ("/login", "Sign in"),
    ("/", "Overview"),
    ("/jobs", "Jobs"),
    ("/schedules", "Schedules"),
    ("/schedules/{schedule_id}", "Weekly check"),
    ("/findings", "Findings"),
    ("/engagements", "Engagements"),
    ("/incidents", "Incidents"),
    ("/findings/diff", "Scan diff"),
    ("/findings/attack", "ATT&CK finding associations"),
    ("/correlations", "Correlation workbench"),
    ("/explain", "Finding explanation workbench"),
    ("/apollo", "Apollo detection workbench"),
    ("/minerva", "Minerva custody-ledger verification"),
    ("/tools", "Tools"),
    ("/advanced", "Advanced mode"),
    ("/athena", "Athena assessment planner"),
    ("/ai", "AI workflow console"),
    ("/argus", "Argus Certificate Transparency workbench"),
    ("/artemis", "Artemis response fingerprint workbench"),
    ("/helios", "Helios passive service identification"),
    ("/hermes", "Hermes secret scan workbench"),
    ("/proteus", "Proteus campaign validation workbench"),
    ("/assessments/new", "New assessment"),
    ("/assessments/smart", "Smart Scan"),
    ("/metis", "Metis CTI extraction workbench"),
    ("/findings/FND-2026-00001", "TCP port 443 exposed"),
    ("/engagements/ENG-2026-00001", "Accessibility review"),
    ("/jobs/{job_id}", "Job {job_id}"),
    ("/jobs/{job_id}/findings/FND-2026-00009", "Synthetic finding"),
    ("/jobs/missing", "Job not found"),
    ("/missing-page", "Not found"),
]


def test_audit_matrix_exercises_each_html_get_route(tmp_path: Path) -> None:
    from fastapi.responses import HTMLResponse
    from fastapi.routing import APIRoute

    app = create_web_app(_settings(tmp_path))
    pages = [
        route
        for route in app.routes
        if isinstance(route, APIRoute)
        and "GET" in route.methods
        and route.response_class is HTMLResponse
    ]
    audited = {path for path, _ in AUDITED_VIEWS} - {"/missing-page", "/jobs/missing"}
    # FastAPI dispatches in declaration order. A literal /findings/diff case
    # must not count as a visit to /findings/{finding_id}.
    visited = {
        next(route.path for route in pages if route.path_regex.fullmatch(path)) for path in audited
    }
    assert visited == {route.path for route in pages}


#: Text cut by its own box, and text drawn outside it: both lose content for the reader.
_LOST_TEXT = """() => [...document.querySelectorAll("body *")].filter(element => {
    if (!element.checkVisibility() || !element.innerText?.trim()) return false;
    if (element.closest(".visually-hidden, .skip-link")) return false;
    const style = getComputedStyle(element);
    const cut = style.overflowY === "hidden" || style.overflowX === "hidden"
        || style.textOverflow === "ellipsis";
    return cut && (element.scrollHeight > element.clientHeight + 1
        || element.scrollWidth > element.clientWidth + 1);
}).map(element => element.outerHTML.slice(0, 160))"""

#: The values of WCAG 1.4.12, applied by the reader on top of the page. Verdana is the widest
#: common fallback of Inter; DejaVu Sans is its equal on Linux, so every machine tests the worst.
_TEXT_SPACING = """* {
    font-family: Verdana, "DejaVu Sans", sans-serif !important;
    line-height: 1.5 !important; letter-spacing: .12em !important;
    word-spacing: .16em !important;
} p { margin-bottom: 2em !important; }"""

#: Controls without a visible edge once the system replaces the colours of the page.
_CONTROLS_WITHOUT_EDGE = """() => [
    ...document.querySelectorAll("button, .button, input:not([type=hidden]), select, textarea")
].filter(element => {
    if (!element.checkVisibility() || ["checkbox", "radio", "file"].includes(element.type)) {
        return false;
    }
    const style = getComputedStyle(element);
    return parseFloat(style.borderBottomWidth) === 0 || style.borderBottomStyle === "none";
}).map(element => element.outerHTML.slice(0, 160))"""

#: The current page and step must not rely on a shadow, which forced colours remove.
_CURRENT_WITHOUT_MARK = """() => [...document.querySelectorAll("[aria-current]")].filter(
    element => element.checkVisibility()
        && getComputedStyle(element).outlineStyle === "none"
        && getComputedStyle(element).borderBottomStyle === "none"
).map(element => element.outerHTML.slice(0, 160))"""


def _assert_adapts_to_the_reader(page: sync_api.Page, width: int, view: str) -> None:
    """Zoom, custom text spacing and high contrast lose neither content nor controls (QA-6)."""

    def fits(condition: str) -> None:
        available, needed = page.evaluate(
            "[document.documentElement.clientWidth, document.documentElement.scrollWidth]"
        )
        assert needed <= available, f"{view}: the page scrolls sideways with {condition}"
        assert not (lost := page.evaluate(_LOST_TEXT)), f"{view}: text cut with {condition}: {lost}"

    # A 1280 px window at 200% and 400% leaves the page 640 and 320 CSS pixels.
    page.set_viewport_size({"width": 640 if width == 1280 else 320, "height": 400})
    fits("zoom")
    style = page.evaluate_handle(
        """css => { const sheet = new CSSStyleSheet(); sheet.replaceSync(css);
        document.adoptedStyleSheets = [sheet]; return sheet; }""",
        _TEXT_SPACING,
    )
    fits("zoom and text spacing")
    page.set_viewport_size({"width": width, "height": 800})
    fits("text spacing")
    style.evaluate("sheet => sheet.replaceSync('')")

    if BROWSER != "chromium":
        return  # the other engines do not emulate forced colours here
    page.emulate_media(forced_colors="active")
    assert not (bare := page.evaluate(_CONTROLS_WITHOUT_EDGE)), f"{view}: no edge: {bare}"
    assert not (bare := page.evaluate(_CURRENT_WITHOUT_MARK)), f"{view}: no mark: {bare}"
    page.keyboard.press("Tab")
    ring = page.evaluate("getComputedStyle(document.activeElement).outlineStyle")
    assert ring not in {"none", "hidden"}, f"{view}: focus is not visible in high contrast"
    page.emulate_media(forced_colors="none")


@pytest.mark.parametrize("width", [320, 1280], ids=["mobile", "desktop"])
@pytest.mark.parametrize(("route", "heading"), AUDITED_VIEWS)
def test_wcag_a_aa_and_page_reflow(
    tmp_path: Path, browser_page: sync_api.Page, route: str, heading: str, width: int
) -> None:
    root = Path(__file__).resolve().parents[2]
    script = root / "tests/browser/node_modules/axe-core/axe.min.js"
    if not script.is_file() and os.environ.get("OLYMPUS_REQUIRE_BROWSER") != "1":
        pytest.skip("Install the locked audit engine with npm ci --prefix tests/browser")

    browser_page.add_init_script(path=script)
    # Every view is audited in both themes: dark on the phone, light on the desktop.
    browser_page.emulate_media(color_scheme="dark" if width == 320 else "light")
    browser_page.set_viewport_size({"width": width, "height": 800})
    findings = tmp_path / "findings"
    findings.mkdir()
    bundle = root / "examples/output/helios-findings.json"
    (findings / "bundle.json").write_bytes(bundle.read_bytes())
    engagements = tmp_path / "engagements.db"
    store = SqliteEngagementStore(engagements)
    try:
        if route == "/engagements/ENG-2026-00001":
            store.save(
                Engagement(
                    engagement_id="ENG-2026-00001",
                    name="Accessibility review",
                    scope=EngagementScope(included=("audit.test",)),
                )
            )
    finally:
        store.close()
    incidents = tmp_path / "incidents"
    incidents.mkdir()
    incident = root / "examples/output/minerva-incident.json"
    (incidents / "incident.json").write_bytes(incident.read_bytes())
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "rule.yaml").write_bytes((root / "examples/input/apollo-rule.yaml").read_bytes())
    baseline = tmp_path / "baseline"
    baseline.mkdir()
    settings = _settings(
        tmp_path,
        findings_directory=findings,
        findings_database=tmp_path / "finding-transitions.db",
        engagements_database=engagements,
        incidents_directory=incidents,
        baseline_findings_directory=baseline,
        apollo_rules_directory=rules,
    )
    expected_heading = heading
    if route.startswith("/jobs/{job_id}"):
        job_id = _seed_terminal_job(settings)
        route = route.format(job_id=job_id)
        expected_heading = heading.format(job_id=job_id)
    if route.startswith("/schedules"):
        schedule_id = _seed_schedule(settings)
        route = route.format(schedule_id=schedule_id)
    expected_status = 404 if route in {"/jobs/missing", "/missing-page"} else 200
    with _Server(settings) as server:
        if route != "/login":
            _login(browser_page, server.url)
        for language in LANGUAGES:
            browser_page.set_extra_http_headers({"Accept-Language": language})
            response = browser_page.goto(f"{server.url}{route}")
            assert response and response.status == expected_status
            sync_api.expect(
                browser_page.get_by_role("heading", name=tr(expected_heading, language), level=1)
            ).to_be_visible()
            shown = browser_page.inner_text("body")
            assert not re.search(r"\d:\d\d\.\d", shown), f"{route}: a time is not to the second"
            if route == "/incidents":
                sync_api.expect(
                    browser_page.get_by_text("INC-2026-00004", exact=True)
                ).to_be_visible()
            if route == "/apollo":
                sync_api.expect(
                    browser_page.get_by_text("APL-DEMO-PWSH", exact=True)
                ).to_be_visible()
            if route in {"/findings", "/findings/diff"}:
                sync_api.expect(
                    browser_page.get_by_role("link", name="TCP port 443 exposed")
                ).to_be_visible()
            result = browser_page.evaluate(
                """async () => {
                    const tags = [
                        "wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"
                    ];
                    const audit = await axe.run(document, {runOnly: {type: "tag", values: tags}});
                    const summarize = rule => ({
                        id: rule.id, impact: rule.impact, helpUrl: rule.helpUrl,
                        nodes: rule.nodes.map(node => ({
                            target: node.target, reason: node.failureSummary
                        }))
                    });
                    return {
                        version: audit.testEngine.version, tags,
                        passes: audit.passes.map(rule => rule.id),
                        violations: audit.violations.map(summarize),
                        incomplete: audit.incomplete.map(summarize),
                        pageWidth: document.documentElement.scrollWidth
                    };
                }"""
            )
            result.update(route=route, viewport=width, language=language)
            output = os.environ.get("OLYMPUS_A11Y_RESULTS")
            if output:
                directory = Path(output)
                directory.mkdir(parents=True, exist_ok=True)
                slug = heading.lower().replace("{job_id}", "detail").replace(" ", "-")
                suffix = "" if language == "en" else f"-{language}"
                (directory / f"{slug}-{width}{suffix}.json").write_text(
                    json.dumps(result, indent=2), encoding="utf-8"
                )
            assert result["passes"], "No accessibility rules produced a pass"
            assert not result["violations"], json.dumps(result["violations"], indent=2)
            assert result["pageWidth"] <= width, (
                f"Page content overflows at {width}px on {route} ({language})"
            )
            _assert_adapts_to_the_reader(browser_page, width, f"{route} ({language})")


ENGLISH_ONLY = re.compile(
    r"\b(the|and|with|findings?\s+(?:are|is)|sign|tools|jobs|review|status|severity|target)\b",
    re.IGNORECASE,
)


@pytest.mark.parametrize("width", [375, 1280], ids=["mobile", "desktop"])
@pytest.mark.parametrize("language", ["en", "it"])
def test_sign_in_to_report_in_both_languages(
    tmp_path: Path, browser_page: sync_api.Page, language: str, width: int
) -> None:
    """The whole path of ROADMAP wave 2: sign in, read a job, triage, export a report."""
    root = Path(__file__).resolve().parents[2]
    findings = tmp_path / "findings"
    findings.mkdir()
    shutil.copy(root / "examples/output/helios-findings.json", findings / "bundle.json")
    settings = _settings(
        tmp_path, findings_directory=findings, findings_database=tmp_path / "triage.db"
    )
    job = _seed_terminal_job(settings)
    it = language == "it"
    page = browser_page
    page.set_viewport_size({"width": width, "height": 800})

    def check(heading: str) -> None:
        sync_api.expect(page.get_by_role("heading", level=1)).to_have_text(heading)
        assert page.locator("html").get_attribute("lang") == language
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        assert page.locator(".topbar").bounding_box()["height"] <= 64
        if it:
            chrome = page.locator("header, h1, h2, label, th, dt, button, footer").all_inner_texts()
            assert [text for text in chrome if ENGLISH_ONLY.search(text)] == []

    with _Server(settings) as server:
        page.goto(f"{server.url}/login")
        if it:
            page.locator(".language button").click()
        check("Accedi" if it else "Sign in")
        page.fill('input[name="api_key"]', API_KEY)
        page.locator('main button[type="submit"]').click()
        check("Panoramica" if it else "Overview")

        page.goto(f"{server.url}/assessments/new")
        check("Nuova valutazione" if it else "New assessment")
        page.goto(f"{server.url}/jobs/{job}")
        check(f"Job {job}")
        partial = "Completata, con copertura parziale" if it else "Complete, with partial coverage"
        sync_api.expect(page.get_by_text(partial)).to_be_visible()

        page.goto(f"{server.url}/findings")
        check("Finding" if it else "Findings")
        page.locator("tbody a").first.click()
        page.wait_for_url("**/findings/FND-*")
        page.locator("select").select_option("triaged")
        page.get_by_role(
            "button", name="Registra il passaggio" if it else "Record transition"
        ).click()
        sync_api.expect(page.locator("dl")).to_contain_text("Esaminato" if it else "Triaged")

        page.goto(f"{server.url}/findings")
        with page.expect_download() as started:
            page.get_by_role("link", name="HTML").click()
        report = Path(started.value.path()).read_text(encoding="utf-8")
        assert f"<html lang='{language}'>" in report
        assert ("Report di sicurezza" if it else "Security report") in report
        assert ("Security report" in report) is not it


@pytest.mark.parametrize("width", [375, 1280], ids=["mobile", "desktop"])
@pytest.mark.parametrize("language", LANGUAGES)
def test_guided_assessment_from_form_to_report(
    tmp_path: Path,
    browser_page: sync_api.Page,
    monkeypatch: pytest.MonkeyPatch,
    language: str,
    width: int,
) -> None:
    """Every step of the wizard. The engine result is synthetic; the job record is real."""
    monkeypatch.setattr(
        "olympus.themis.web_views.assessments._ready_scanner_names", lambda: {"nmap"}
    )
    root = Path(__file__).resolve().parents[2]
    axe = root / "tests/browser/node_modules/axe-core/axe.min.js"
    settings = _settings(tmp_path)
    page = browser_page
    page.add_init_script(path=axe)
    page.set_extra_http_headers({"Accept-Language": language})
    page.set_viewport_size({"width": width, "height": 800})

    def check(step: str) -> None:
        sync_api.expect(page.locator(".steps [aria-current]")).to_have_text(tr(step, language))
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        violations = page.evaluate(
            """async () => (await axe.run(document, {runOnly: {type: "tag", values: [
                "wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]}})).violations"""
        )
        assert violations == [], json.dumps(violations, indent=2)

    with _Server(settings) as server:
        _login(page, server.url)
        page.goto(f"{server.url}/assessments/new")
        check("Choose")
        page.locator("#target").fill("127.0.0.1")
        page.locator("#scope_id").fill("engagement")
        page.locator("#activity").select_option("network")
        page.locator('main button[type="submit"]').click()
        check("Review")
        page.locator('input[name="authorized"]').check()
        page.locator('main button[type="submit"]').click()
        page.wait_for_url("**/jobs/*")
        check("Run")

        store = ThemisJobStore(settings.database)
        job = store.claim_next("browser-worker")
        assert job is not None
        bundle = json.loads((root / "examples/output/helios-findings.json").read_text())
        findings = bundle if isinstance(bundle, list) else bundle["findings"]
        document = {"finding_count": len(findings), "findings": findings, "assets": []}
        store.finish(job.job_id, worker_id="browser-worker", result=document)

        # The open page follows the job by itself, without a manual reload.
        sync_api.expect(page.locator(".steps [aria-current]")).to_have_text(
            tr("Read the result", language), timeout=15_000
        )
        check("Read the result")
        sync_api.expect(page.locator("tbody tr")).to_have_count(len(findings))
        with page.expect_download() as started:
            page.get_by_role("link", name="HTML").click()
        report = Path(started.value.path()).read_text(encoding="utf-8")
        assert f"<html lang='{language}'>" in report and job.job_id in report


def test_browser_login_recovers_after_an_invalid_credential(
    tmp_path: Path, browser_page: sync_api.Page
) -> None:
    with _Server(_settings(tmp_path)) as server:
        browser_page.goto(f"{server.url}/login")
        credential = browser_page.get_by_label("API credential")
        submit = browser_page.get_by_role("button", name="Sign in")
        credential.fill("invalid-test-credential")
        with browser_page.expect_response(f"{server.url}/login") as response:
            submit.click()
        assert response.value.status == 401
        sync_api.expect(browser_page.get_by_role("alert")).to_have_text("Invalid credential.")
        sync_api.expect(credential).to_have_value("")
        credential.fill(API_KEY)
        submit.click()
        browser_page.wait_for_url(f"{server.url}/")
        sync_api.expect(
            browser_page.get_by_role("heading", name="Overview", level=1)
        ).to_be_visible()


def test_browser_extracts_indicators_from_a_synthetic_report(
    tmp_path: Path, browser_page: sync_api.Page
) -> None:
    with _Server(_settings(tmp_path)) as server:
        _login(browser_page, server.url)
        browser_page.locator("summary", has_text="Analysis").click()
        browser_page.get_by_role("link", name="Metis Indicators from reports").click()
        browser_page.get_by_label("Input format").select_option("text")
        browser_page.get_by_label("Threat-intel input").fill(
            "The exercise associated 192.0.2.44 with inventory.example.test"
        )
        browser_page.get_by_role("button", name="Extract").click()
        result = browser_page.locator("section").filter(
            has=browser_page.get_by_role("heading", name="Result", exact=True)
        )
        sync_api.expect(result).to_contain_text("2 indicator(s)")
        sync_api.expect(result).to_contain_text("0 skipped")
        sync_api.expect(
            result.get_by_role("row", name="domain inventory.example.test")
        ).to_be_visible()
        sync_api.expect(result.get_by_role("row", name="ipv4 192.0.2.44")).to_be_visible()


_RESULT_AUDIT_JS = """async () => {
    const tags = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"];
    const audit = await axe.run(document, {runOnly: {type: "tag", values: tags}});
    const summarize = rule => ({
        id: rule.id, impact: rule.impact,
        nodes: rule.nodes.map(node => ({target: node.target, reason: node.failureSummary}))
    });
    return {
        passes: audit.passes.length,
        violations: audit.violations.map(summarize),
        pageWidth: document.documentElement.scrollWidth,
    };
}"""


def _assert_result_state_accessible(page: sync_api.Page, label: str, viewport: int) -> None:
    result = page.evaluate(_RESULT_AUDIT_JS)
    assert result["passes"], f"No accessibility rules passed on {label}"
    assert not result["violations"], json.dumps(result["violations"], indent=2)
    assert result["pageWidth"] <= viewport, f"{label} content overflows at {viewport}px"


@pytest.mark.parametrize("width", [320, 1280], ids=["mobile", "desktop"])
def test_workbench_submission_results_are_accessible(
    tmp_path: Path, browser_page: sync_api.Page, width: int
) -> None:
    # The states a form reaches *after* submission — the populated result tables
    # the GET audit never renders. Offline workbenches, loopback only, no egress.
    root = Path(__file__).resolve().parents[2]
    script = root / "tests/browser/node_modules/axe-core/axe.min.js"
    if not script.is_file() and os.environ.get("OLYMPUS_REQUIRE_BROWSER") != "1":
        pytest.skip("Install the locked audit engine with npm ci --prefix tests/browser")
    browser_page.add_init_script(path=script)
    browser_page.set_viewport_size({"width": width, "height": 800})
    with _Server(_settings(tmp_path)) as server:
        _login(browser_page, server.url)

        # Metis: extract indicators, then audit the populated result table.
        browser_page.goto(f"{server.url}/metis")
        browser_page.get_by_label("Threat-intel input").fill(
            "C2 beacon to evil.example.com and 192.0.2.44 observed during the exercise"
        )
        browser_page.get_by_role("button", name="Extract").click()
        browser_page.wait_for_url(f"{server.url}/metis/extract")
        sync_api.expect(
            browser_page.get_by_role("heading", name="Result", exact=True)
        ).to_be_visible()
        _assert_result_state_accessible(browser_page, "/metis/extract", width)

        # Hermes: scan a secret-bearing config, then audit the masked findings table.
        browser_page.goto(f"{server.url}/hermes")
        browser_page.get_by_label("Text to scan").fill(
            "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        )
        browser_page.get_by_role("button", name="Scan").click()
        browser_page.wait_for_url(f"{server.url}/hermes/scan")
        sync_api.expect(
            browser_page.get_by_role("heading", name="Result", exact=True)
        ).to_be_visible()
        _assert_result_state_accessible(browser_page, "/hermes/scan", width)


# A synthetic, format-faithful GitHub code-search response (no real data): one
# in-scope repository whose matched fragment carries a synthetic JWT, so the
# analyzer masks it. The JWT is a detection fixture, never a real credential.
_CODE_SEARCH = json.dumps(
    {
        "items": [
            {
                "repository": {"full_name": "acmecorp/app"},
                "path": "deploy/config.env",
                "html_url": "https://github.com/acmecorp/app/blob/main/deploy/config.env",
                "text_matches": [
                    {
                        "fragment": (
                            "TOKEN=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJvbHkifQ.c3ludGhzaWduYXR1cmU"
                        )
                    }
                ],
            }
        ]
    }
)

# A synthetic, format-faithful Shodan-style host-search response (no real data):
# one in-scope host exposing telnet (port 23) -> high risk. Only exposure
# metadata is present; there is deliberately no banner/content field.
_HOST_SEARCH = json.dumps(
    {
        "matches": [
            {
                "ip_str": "192.0.2.10",
                "port": 23,
                "transport": "tcp",
                "product": "BusyBox telnetd",
                "devicetype": "webcam",
                "hostnames": ["cam.acme.example"],
                "_shodan": {"module": "telnet"},
            }
        ]
    }
)


@pytest.mark.parametrize("width", [320, 1280], ids=["mobile", "desktop"])
def test_offline_exposure_analyzers_render_and_are_accessible(
    tmp_path: Path, browser_page: sync_api.Page, width: int
) -> None:
    # The offline, scope-gated exposure analyzers (EXPO-1 on /hermes, OSINT-7 on
    # /argus) are real operational forms: a real browser submits a recorded
    # response and must see a rendered, accessible result — no fake button. The
    # server is loopback only with synthetic data and performs no network I/O.
    root = Path(__file__).resolve().parents[2]
    script = root / "tests/browser/node_modules/axe-core/axe.min.js"
    if not script.is_file() and os.environ.get("OLYMPUS_REQUIRE_BROWSER") != "1":
        pytest.skip("Install the locked audit engine with npm ci --prefix tests/browser")
    browser_page.add_init_script(path=script)
    browser_page.set_viewport_size({"width": width, "height": 800})
    with _Server(_settings(tmp_path)) as server:
        _login(browser_page, server.url)

        # Hermes public-exposure analysis: a code-search hit with a masked secret.
        browser_page.goto(f"{server.url}/hermes")
        browser_page.get_by_label("Authorized scope (JSON)").fill('{"github_owners": ["acmecorp"]}')
        browser_page.get_by_label("Source", exact=True).select_option("github-code")
        browser_page.get_by_label("Recorded response").fill(_CODE_SEARCH)
        browser_page.get_by_role("button", name="Analyze exposure").click()
        browser_page.wait_for_url(f"{server.url}/hermes/exposure")
        # Scope assertions to the result table group: the submitted payload is
        # echoed back into the form textarea, so only the rendered result proves
        # the security property.
        results = browser_page.get_by_role("group", name="Code exposures")
        sync_api.expect(results.get_by_text("acmecorp/app", exact=True)).to_be_visible()
        result_text = results.inner_text()
        assert "…" in result_text, "the result must show the masked secret"
        assert "c3ludGhzaWduYXR1cmU" not in result_text, (
            "the raw secret must never reach the rendered result"
        )
        _assert_result_state_accessible(browser_page, "/hermes/exposure", width)

        # Argus exposed-device analysis: an in-scope telnet host flagged high-risk.
        browser_page.goto(f"{server.url}/argus")
        browser_page.get_by_label("Authorized scope (JSON)").fill(
            '{"networks": ["192.0.2.0/24"], "domains": ["acme.example"]}'
        )
        browser_page.get_by_label("Recorded host-search response").fill(_HOST_SEARCH)
        browser_page.get_by_role("button", name="Analyze devices").click()
        browser_page.wait_for_url(f"{server.url}/argus/device-exposure")
        devices = browser_page.get_by_role("group", name="Exposed devices")
        sync_api.expect(devices.get_by_text("192.0.2.10", exact=True)).to_be_visible()
        # The exposed telnet port is surfaced; no device content/banner is shown.
        device_text = devices.inner_text()
        assert "23/tcp" in device_text
        _assert_result_state_accessible(browser_page, "/argus/device-exposure", width)
