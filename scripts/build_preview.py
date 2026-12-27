#!/usr/bin/env python3
"""Generate the static, Vercel-publishable preview of the Olympus tools (WEB-K-a).

The live Olympus web control plane is a stateful ASGI server (SQLite, a background
worker, SSE streaming and scanner subprocesses) and cannot run on Vercel's static
+ ephemeral-serverless model. This generator removes that blocker for the
*preview* use case: it renders a handful of **self-contained static HTML pages**
from the real data model, using only **synthetic** data and performing **no
execution**, so Vercel can serve them with no server, no database and no build
dependency at deploy time.

Output goes to ``public/`` at the repository root, which ``vercel.json`` serves
verbatim. Run ``python scripts/build_preview.py`` to (re)generate it, or
``--check`` to verify the committed output is current (a drift gate, like the CLI
reference and scanner matrix).

Nothing here is a live result: every page carries one explicit notice, and the data
is fictitious. The English pages are at the root and the Italian ones under ``it/``;
each page links to the same page in the other language.
"""

from __future__ import annotations

import argparse
import html
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import cast

from olympus import __version__
from olympus.apollo.application import ApolloApplicationService
from olympus.argus.ct import parse_crtsh_response
from olympus.artemis.fingerprint import fingerprint_response
from olympus.artemis.http import HttpResponse
from olympus.athena.application.profiles import get_profile
from olympus.athena.application.profiles import profiles as scan_profiles
from olympus.athena.domain.contracts import Target
from olympus.core.enums import AssetType, FindingStatus, Severity, Source
from olympus.core.i18n import current_language, tr, use_language
from olympus.core.models import Asset, Finding
from olympus.integrations.scanners import REGISTRY
from olympus.integrations.suite_catalog import catalog_document
from olympus.metis.extraction import extract_from_source
from olympus.minerva.custody import inspect_ledger
from olympus.themis.adapters.nmap import NmapAdapter
from olympus.themis.model import ScanRequest
from olympus.themis.runner import CommandOutput
from olympus.vulcan.aggregate import severity_breakdown
from olympus.vulcan.attack import (
    ATTACK_MAP_VERSION,
    associate_all,
    tactic_counts,
    technique_counts,
)
from olympus.vulcan.report import build_report_model, render_report_html

# The tests load this file by path, so its own folder is not importable by default.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from site_brand import BASE_STYLE, BRAND, ICON_LINK

_ROOT = Path(__file__).resolve().parents[1]
_PUBLIC = _ROOT / "public"
_FIXTURES = _ROOT / "tests" / "fixtures"

#: One deterministic timestamp so regenerating without changes is a no-op (the
#: drift gate would otherwise fail on the clock alone).
_GENERATED = datetime(2026, 1, 1, tzinfo=UTC)

_SITE = "https://olympus-security-phi.vercel.app"


def _t(english: str, italian: str) -> str:
    """Return the text of the language being generated."""
    return italian if current_language() == "it" else english


_STYLE = BASE_STYLE + (
    ".skip-link:not(:focus){position:absolute;clip-path:inset(50%)}"
    "h1{font-size:1.9rem;margin:1.5rem 0 .5rem}.lead{font-size:1.1rem}"
    ".bar{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;"
    "gap:.5rem}nav a[aria-current]{font-weight:700;color:var(--ink)}"
    "nav.more{font-size:.9rem;margin-top:-.75rem}"
    ".scroll{overflow-x:auto}.scroll td:first-child{min-width:10rem}"
    "pre{white-space:pre-wrap;overflow-wrap:anywhere}.scroll:focus-visible{outline-offset:-2px}"
    ".cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(15rem,1fr));gap:1rem;"
    "padding:0;list-style:none}.cards li{background:var(--surface);padding:.9rem 1.1rem;"
    "border:1px solid var(--stroke);border-radius:var(--radius-card)}"
    ".cards strong{display:block}"
    ".cta{display:inline-block;padding:.6rem 1.2rem;border-radius:var(--radius-control);"
    "background:var(--primary);color:var(--on-primary);font-weight:600;"
    "text-decoration:none;margin-right:.75rem}"
    ".banner{background:var(--warn-soft);border:1px solid var(--warn);"
    "border-radius:var(--radius-control);padding:.6rem .9rem;margin:1rem 0;font-size:.9rem}"
    ".pill{display:inline-block;padding:.05rem .6rem;border-radius:var(--radius-pill);"
    "color:var(--on-primary);font-size:.8rem;font-weight:600}"
    ".present{background:var(--ok)}.simulated{background:var(--warn)}"
    ".missing{background:var(--muted)}"
    # Inline SVG bar charts for the demo dashboard: colour is a secondary encoding —
    # every bar carries its label and value as text, and the data table beside it is
    # the accessible table view, so identity is never colour-alone.
    ".chart{display:block;width:100%;max-width:34rem;height:auto;margin:.6rem 0}"
    ".chart text{font-size:12px;fill:var(--ink)}.chart .chart-value{font-weight:600}"
    ".sev-critical{fill:var(--bad)}.sev-high{fill:var(--high)}.sev-medium{fill:var(--warn)}"
    ".sev-low{fill:var(--primary)}.sev-info{fill:var(--muted)}.bar-mag{fill:var(--primary)}"
)

# Restrictive CSP: self-contained pages, inline style only, no scripts, no remote
# assets. Mirrors the Vulcan report CSP so the preview holds the same guarantee.
_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; "
    "form-action 'none'; frame-ancestors 'none'"
)


# Same-origin script only on the demo page; the data is inline JSON (never executed).
_DEMO_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; img-src data:; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)


#: Pages of the main navigation, then the module samples: (file, English, Italian).
_MAIN_NAV = (
    ("index.html", "Overview", "Panoramica"),
    ("demo.html", "Guided demo", "Demo guidata"),
    ("dashboard.html", "Dashboard", "Dashboard"),
    ("report.html", "Sample report", "Report di esempio"),
    ("tools.html", "Tools", "Strumenti"),
)
_MODULE_NAV = (
    ("argus.html", "Argus", "Argus"),
    ("artemis.html", "Artemis", "Artemis"),
    ("athena.html", "Athena", "Athena"),
    ("apollo.html", "Apollo", "Apollo"),
    ("metis.html", "Metis", "Metis"),
    ("minerva.html", "Minerva", "Minerva"),
    ("attack.html", "ATT&CK", "ATT&CK"),
)


def _href(name: str) -> str:
    """Return a link that also works at ``/it``, where Vercel serves ``it/index.html``."""
    return f"../it/{name}" if current_language() == "it" else name


def _url(name: str, language: str) -> str:
    """Return the public address: the host drops ``index`` and ``.html``."""
    path = "/".join(
        part
        for part in ("it" if language == "it" else "", name.removesuffix(".html"))
        if part and part != "index"
    )
    return f"{_SITE}/{path}"


def _nav_links(entries: tuple[tuple[str, str, str], ...], current: str) -> str:
    return "".join(
        f"<a href='{_href(name)}'{' aria-current=page' if name == current else ''}>"
        f"{html.escape(_t(english, italian))}</a>"
        for name, english, italian in entries
    )


def _table(table: str) -> str:
    """Let a wide table scroll inside the page, also from the keyboard."""
    label = html.escape(_t("Table, scrolls sideways", "Tabella, scorre in orizzontale"))
    return f"<div class='scroll' role='region' aria-label='{label}' tabindex='0'>{table}</div>"


def _page(name: str, title: str, description: str, body: str, *, script: str = "") -> str:
    """Wrap a body fragment in a complete, escaped, CSP-constrained HTML document."""
    language = current_language()
    full_title = html.escape(title if "Olympus" in title else f"{title} · Olympus Security")
    summary = html.escape(description)
    alternates = "".join(
        f"<link rel='alternate' hreflang='{code}' href='{_url(name, target)}'>"
        for code, target in (("en", "en"), ("it", "it"), ("x-default", "en"))
    )
    other = (
        f"<a href='../{name}' lang='en' hreflang='en'>English</a>"
        if language == "it"
        else f"<a href='it/{name}' lang='it' hreflang='it'>Italiano</a>"
    )
    docs = "../docs/index.html" if language == "it" else "docs/index.html"
    notice = _t(
        "Static demo with synthetic data. Nothing runs here and no real target is contacted: "
        "real assessments run only on your own Olympus server, against authorised targets.",
        "Demo statica con dati sintetici. Qui non viene eseguito nulla e nessun bersaglio reale "
        "viene contattato: le valutazioni reali girano solo sul tuo server Olympus, contro "
        "bersagli autorizzati.",
    )
    csp = _DEMO_CSP if script else _CSP
    return (
        f"<!doctype html><html lang='{language}'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
        f'<meta http-equiv="Content-Security-Policy" content="{csp}">'
        f"<title>{full_title}</title><meta name='description' content='{summary}'>"
        f"<link rel='canonical' href='{_url(name, language)}'>{alternates}"
        "<meta property='og:type' content='website'>"
        "<meta property='og:site_name' content='Olympus Security'>"
        f"<meta property='og:locale' content='{_t('en_GB', 'it_IT')}'>"
        f"<meta property='og:title' content='{full_title}'>"
        f"<meta property='og:description' content='{summary}'>"
        f"<meta property='og:url' content='{_url(name, language)}'>"
        f"<meta property='og:image' content='{_SITE}/social-{language}.png'>"
        "<meta property='og:image:width' content='1200'>"
        "<meta property='og:image:height' content='630'>"
        f"<meta property='og:image:alt' content='{_t(*TAGLINE)}'>"
        "<meta name='twitter:card' content='summary_large_image'>"
        f"{ICON_LINK}<style>{_STYLE}</style></head><body>"
        f"<a class='skip-link' href='#main'>{_t('Skip to content', 'Vai al contenuto')}</a>"
        f"<header><div class='bar'><p class='brand'>{BRAND}</p>{other}</div>"
        f"<nav aria-label='{_t('Main', 'Principale')}'>{_nav_links(_MAIN_NAV, name)}"
        f"<a href='{docs}'>{_t('Documentation', 'Documentazione')}</a>"
        f"<a href='https://github.com/chiaraberti13/OLYMPUS-SECURITY'>{_t('Code', 'Codice')}</a>"
        f"</nav><nav class='more' aria-label='{_t('Module samples', 'Esempi per modulo')}'>"
        f"{_nav_links(_MODULE_NAV, name)}</nav></header>"
        f"<main id='main' tabindex='-1'><h1>{html.escape(title)}</h1>"
        f"<p class='banner' role='note'>{html.escape(notice)}</p>{body}</main>"
        f"<footer>{_t('Generated by', 'Generata da')} <code>scripts/build_preview.py</code> · "
        f"{_GENERATED.strftime('%Y-%m-%d')} · {_t('GPL-3.0-only licence', 'licenza GPL-3.0-only')}"
        f"</footer>{script}</body></html>"
    )


#: Also the text of the social preview image.
TAGLINE = (
    "Authorised security assessments, from first check to report",
    "Valutazioni di sicurezza autorizzate, dal primo controllo al report",
)


def _index_html() -> str:
    coverage = cast("dict[str, int]", catalog_document()["coverage"])
    covered = coverage.get("present", 0)
    total = sum(coverage.values())
    audience = (
        (
            _t("Security testers", "Chi esegue i test"),
            _t(
                "Run scanners only inside a registered scope and collect results in one format.",
                "Avvia gli scanner solo dentro un ambito registrato e raccogli i risultati in un "
                "unico formato.",
            ),
        ),
        (
            _t("Defenders", "Chi difende"),
            _t(
                "Test detection rules, extract indicators and keep evidence with a verifiable "
                "custody record.",
                "Prova le regole di rilevamento, estrai indicatori e conserva le evidenze con un "
                "registro di custodia verificabile.",
            ),
        ),
        (
            _t("Whoever must decide", "Chi deve decidere"),
            _t(
                "Read a report ordered by risk that also says what was not checked.",
                "Leggi un report in ordine di rischio che dice anche che cosa non è stato "
                "controllato.",
            ),
        ),
    )
    cards = "".join(
        f"<li><strong>{html.escape(who)}</strong>{html.escape(what)}</li>" for who, what in audience
    )
    steps = _t(
        "<li><strong>Authorise.</strong> A registered scope states which targets may be "
        "assessed.</li><li><strong>Assess.</strong> Only what the scope allows can start; "
        "everything else is refused and recorded.</li><li><strong>Understand.</strong> Findings "
        "are merged, ranked by risk and linked to their evidence.</li>"
        "<li><strong>Report.</strong> The same data becomes a report for people or a file for "
        "other tools.</li>",
        "<li><strong>Autorizza.</strong> Un ambito registrato indica quali bersagli si possono "
        "valutare.</li><li><strong>Valuta.</strong> Parte solo ciò che l'ambito consente; il "
        "resto viene rifiutato e registrato.</li><li><strong>Capisci.</strong> I finding sono "
        "uniti, ordinati per rischio e collegati alle evidenze.</li>"
        "<li><strong>Riferisci.</strong> Gli stessi dati diventano un report per le persone o un "
        "file per altri strumenti.</li>",
    )
    body = (
        "<p class='lead'>"
        + _t(
            "Olympus Security brings scanning, detection, investigation and reporting into one "
            "open source tool. It is for people who test or defend systems they are authorised "
            "to assess.",
            "Olympus Security riunisce scansione, rilevamento, indagine e report in un solo "
            "strumento open source. È pensato per chi verifica o difende sistemi che è "
            "autorizzato a valutare.",
        )
        + f"</p><p><a class='cta' href='{_href('demo.html')}'>"
        + _t("Try the guided demo", "Prova la demo guidata")
        + f"</a> <a href='{_href('report.html')}'>"
        + _t("See a sample report", "Guarda un report di esempio")
        + f"</a></p><h2>{_t('Who it is for', 'A chi serve')}</h2><ul class='cards'>{cards}</ul>"
        f"<h2>{_t('How it works', 'Come funziona')}</h2><ol>{steps}</ol>"
        f"<h2>{_t('What is ready today', 'Che cosa è pronto oggi')}</h2><p>"
        + _t(
            f"{covered} of {total} planned capabilities are backed by tests in the repository. "
            "The list also shows what is only simulated or still missing.",
            f"{covered} capacità previste su {total} sono dimostrate da test nel repository. "
            "L'elenco mostra anche ciò che è solo simulato o ancora mancante.",
        )
        + f" <a href='{_href('tools.html')}'>"
        + _t("See all tools", "Vedi tutti gli strumenti")
        + "</a></p>"
    )
    return _page(
        "index.html",
        _t(*TAGLINE),
        _t(
            "Olympus Security is an open source tool for people who test or defend systems they "
            "are authorised to assess: scope, scanning, detection, evidence and reports.",
            "Olympus Security è uno strumento open source per chi verifica o difende sistemi che "
            "è autorizzato a valutare: ambito, scansioni, rilevamento, evidenze e report.",
        ),
        body,
    )


_COVERAGE = {
    "present": ("ready", "pronta"),
    "simulated": ("simulated", "simulata"),
    "missing": ("missing", "mancante"),
}


def _pill(state: str) -> str:
    return f"<span class='pill {html.escape(state)}'>{_t(*_COVERAGE[state])}</span>"


def _tools_html() -> str:
    capabilities = cast("list[dict[str, object]]", catalog_document()["capabilities"])
    cap_rows = []
    for cap in capabilities:
        engines = ", ".join(str(e) for e in cast("list[str]", cap["engines"])) or "—"
        modules = ", ".join(str(m).capitalize() for m in cast("list[str]", cap["modules"])) or "—"
        note = html.escape(tr(str(cap["note"]))) if cap["note"] else ""
        cap_rows.append(
            f"<tr><td><strong>{html.escape(tr(str(cap['title'])))}</strong><br>"
            f"<small>{html.escape(tr(str(cap['summary'])))}</small>"
            + (f"<br><small>{note}</small>" if note else "")
            + f"</td><td>{_pill(str(cap['coverage']))}</td>"
            f"<td>{html.escape(modules)}</td><td>{html.escape(engines)}</td></tr>"
        )
    scanner_rows = "".join(
        f"<tr><td>{html.escape(spec.name)}</td><td>{html.escape(spec.category)}</td>"
        f"<td>{html.escape(tr(spec.purpose))}</td><td>{html.escape(spec.licence)}</td></tr>"
        for spec in sorted(REGISTRY, key=lambda s: (s.category, s.name))
    )
    capability_table = _table(
        f"<table><tr><th>{_t('Capability', 'Capacità')}</th><th>{_t('Status', 'Stato')}</th>"
        f"<th>{_t('Modules', 'Moduli')}</th><th>{_t('Engines', 'Motori')}</th></tr>"
        f"{''.join(cap_rows)}</table>"
    )
    scanner_table = _table(
        f"<table><tr><th>{_t('Name', 'Nome')}</th><th>{_t('Category', 'Categoria')}</th>"
        f"<th>{_t('Purpose', 'Finalità')}</th><th>{_t('Licence', 'Licenza')}</th></tr>"
        f"{scanner_rows}</table>"
    )
    legend = _t(
        f"{_pill('present')} is delivered and proven, {_pill('simulated')} has an adapter that "
        f"is not proven yet, {_pill('missing')} is not covered.",
        f"{_pill('present')} è fornita e dimostrata, {_pill('simulated')} ha un adapter non "
        f"ancora provato, {_pill('missing')} non è coperta.",
    )
    body = (
        f"<h2>{_t('Capabilities', 'Capacità')}</h2><p>"
        + _t(
            "The status of each capability is derived from the code and its tests.",
            "Lo stato di ogni capacità è ricavato dal codice e dai suoi test.",
        )
        + f" {legend}</p>{capability_table}"
        f"<h2>{_t('Scanner catalogue', 'Catalogo degli scanner')} ({len(REGISTRY)})</h2><p>"
        + _t(
            "Engines Olympus knows about. Being listed does not mean being ready to run.",
            "I motori che Olympus conosce. Essere nell'elenco non significa essere pronti all'uso.",
        )
        + f"</p>{scanner_table}"
    )
    return _page(
        "tools.html",
        _t("Tools", "Strumenti"),
        _t(
            "What Olympus Security can do today, what is only simulated and what is missing, "
            "with the scanners it knows about.",
            "Che cosa sa fare oggi Olympus Security, che cosa è solo simulato e che cosa manca, "
            "con gli scanner che conosce.",
        ),
        body,
    )


def _sample_findings() -> tuple[list[Asset], list[Finding]]:
    """Return fictitious assets/findings for the sample report (never real data)."""
    asset = Asset(
        asset_id="AST-DEMO-1",
        asset_type=AssetType.HOST,
        hostname="demo.lab.invalid",
        source=Source.THEMIS,
    )
    findings = [
        Finding(
            finding_id="FND-DEMO-1",
            asset_id="AST-DEMO-1",
            source=Source.THEMIS,
            title=_t(
                "TLS: deprecated protocol enabled (demo)", "TLS: protocollo obsoleto attivo (demo)"
            ),
            severity=Severity.HIGH,
            description=_t(
                "The demo host accepts a deprecated TLS protocol version.",
                "L'host di demo accetta una versione obsoleta del protocollo TLS.",
            ),
            remediation=_t(
                "Disable legacy TLS versions and prefer TLS 1.3.",
                "Disattiva le versioni obsolete e preferisci TLS 1.3.",
            ),
            status=FindingStatus.NEW,
        ),
        Finding(
            finding_id="FND-DEMO-2",
            asset_id="AST-DEMO-1",
            source=Source.ARTEMIS,
            title=_t(
                "Missing security headers (demo)", "Intestazioni di sicurezza mancanti (demo)"
            ),
            severity=Severity.LOW,
            description=_t(
                "Content-Security-Policy and HSTS are not set on the demo app.",
                "L'applicazione di demo non imposta Content-Security-Policy e HSTS.",
            ),
            remediation=_t(
                "Add a restrictive CSP and enable HSTS.",
                "Aggiungi una CSP restrittiva e attiva HSTS.",
            ),
            status=FindingStatus.NEW,
        ),
    ]
    return [asset], findings


def _report_html() -> str:
    assets, findings = _sample_findings()
    report = build_report_model(
        _t("Demo engagement (synthetic)", "Ingaggio di demo (sintetico)"),
        assets,
        findings,
        [],
        generated_at=_GENERATED,
    )
    # render_report_html already produces a complete, escaped, CSP-constrained
    # document; it is the real report format, shown here on fictitious data.
    return render_report_html(report)


# --------------------------------------------------------------------------- #
# WEB-K-c: fixture-driven interactive demo. Nothing is executed: every stage shows
# output recorded in repository fixtures, parsed by the *real* parsers/renderer.
# --------------------------------------------------------------------------- #

_DEMO_DOMAIN = "olympusdemocorp.example"
_DEMO_HOST = "127.0.0.1"

_DEMO_JS = """\
"use strict";
(function () {
  var root = document.getElementById("demo");
  if (!root) { return; }
  var start = document.getElementById("demo-start");
  var stages = Array.prototype.slice.call(root.querySelectorAll(".stage"));
  var STEP_MS = 700;
  root.classList.add("js");
  function setState(stage, state) {
    stage.setAttribute("data-state", state);
    stage.querySelector(".state").textContent = root.getAttribute("data-" + state);
  }
  function reset() {
    stages.forEach(function (s) { setState(s, "queued"); });
  }
  reset();
  var running = false;
  start.addEventListener("click", function () {
    if (running) { return; }
    running = true;
    start.disabled = true;
    reset();
    var i = 0;
    function next() {
      if (i > 0) { setState(stages[i - 1], "succeeded"); }
      if (i >= stages.length) {
        running = false; start.disabled = false;
        document.getElementById("demo-done").hidden = false;
        return;
      }
      setState(stages[i], "running");
      i += 1;
      window.setTimeout(next, STEP_MS);
    }
    document.getElementById("demo-done").hidden = true;
    next();
  });
})();
"""

_DEMO_STYLE = (
    ".stage{background:var(--surface);border:1px solid var(--stroke);"
    "border-radius:var(--radius-card);padding:.6rem .9rem;margin:.8rem 0}"
    "#demo{padding:0;list-style:none}.stage h2{margin:.1rem 0;font-size:1.15rem}"
    ".state{font-weight:600}"
    "#demo.js .stage[data-state=queued] .out,#demo.js .stage[data-state=running] .out{display:none}"
    "#demo.js .stage[data-state=running]{border-color:var(--warn)}"
    "#demo.js .stage[data-state=succeeded]{border-color:var(--ok)}"
    "button{font:inherit;font-weight:600;min-height:var(--target);padding:.4rem 1.1rem;border:0;"
    "border-radius:var(--radius-control);background:var(--primary);color:var(--on-primary)}"
)


def _demo_stages() -> tuple[list[tuple[str, str, str]], list[Finding], list[Asset]]:
    """Run the real parsers over recorded fixtures; return stage rows + findings."""
    crt = (_FIXTURES / "argus" / "crtsh.json").read_text(encoding="utf-8")
    names = parse_crtsh_response(_DEMO_DOMAIN, crt)
    nmap_xml = (_FIXTURES / "themis" / "live" / "nmap_open.xml").read_text(encoding="utf-8")
    request = ScanRequest(scanner="nmap", target=_DEMO_HOST)
    parsed = NmapAdapter().parse(CommandOutput(0, nmap_xml, ""), _DEMO_HOST, request)
    asset = Asset(
        asset_id="AST-DEMO-LAB",
        asset_type=AssetType.HOST,
        hostname="mars.lab.invalid",
        source=Source.THEMIS,
    )
    findings = [f.model_copy(update={"asset_id": asset.asset_id}) for f in parsed]
    severities = severity_breakdown(findings)
    rows = [
        (
            _t("Discover names", "Trova i nomi"),
            _t(
                f"Argus reads a recorded Certificate Transparency reply for {_DEMO_DOMAIN}, a "
                "reserved domain, and keeps the names in scope.",
                f"Argus legge una risposta registrata di Certificate Transparency per "
                f"{_DEMO_DOMAIN}, un dominio riservato, e tiene i nomi in ambito.",
            ),
            "\n".join(names),
        ),
        (
            _t("Scan the host", "Analizza l'host"),
            _t(
                "Themis parses an nmap result recorded in an authorised local lab.",
                "Themis interpreta un risultato di nmap registrato in un laboratorio locale "
                "autorizzato.",
            ),
            "\n".join(f"[{tr(f.severity.value)}] {f.title}" for f in findings),
        ),
        (
            _t("Rank by risk", "Ordina per rischio"),
            _t(
                "The findings are merged and counted by severity.",
                "I finding vengono uniti e contati per gravità.",
            ),
            "\n".join(
                f"{tr(level.capitalize())}: {count}" for level, count in severities.items() if count
            )
            or _t("No findings", "Nessun finding"),
        ),
        (
            _t("Write the report", "Scrivi il report"),
            _t(
                "Vulcan turns the same data into the final report.",
                "Vulcan trasforma gli stessi dati nel report finale.",
            ),
            _t(f"Findings in the report: {len(findings)}", f"Finding nel report: {len(findings)}"),
        ),
    ]
    return rows, findings, [asset]


def _demo_html() -> str:
    rows, _, _ = _demo_stages()
    done = _t("Done", "Completato")
    stages = "".join(
        f"<li class='stage' data-state='succeeded'><h2>{i}. {html.escape(name)} — "
        f"<span class='state'>{done}</span></h2><p>{html.escape(label)}</p>"
        f"<div class='out'><pre>{html.escape(out)}</pre></div></li>"
        for i, (name, label, out) in enumerate(rows, 1)
    )
    body = (
        f"<style>{_DEMO_STYLE}</style><p class='lead'>"
        + _t(
            "Follow one assessment from the first name to the final report. The outputs were "
            "recorded in advance and are read by the real Olympus parsers.",
            "Segui una valutazione dal primo nome al report finale. Gli output sono stati "
            "registrati in precedenza e vengono letti dagli analizzatori reali di Olympus.",
        )
        + "</p><p><button id='demo-start' type='button'>"
        + _t("Play the demo", "Avvia la demo")
        + f"</button></p><ol id='demo' data-queued='{_t('Waiting', 'In attesa')}' "
        f"data-running='{_t('Running', 'In corso')}' data-succeeded='{done}'>{stages}</ol>"
        "<p id='demo-done' hidden role='status'>"
        + _t("Demo completed.", "Demo completata.")
        + f"</p><p><a class='cta' href='{_href('demo-report.html')}'>"
        + _t("Open the report", "Apri il report")
        + "</a></p>"
    )
    source = "../demo.js" if current_language() == "it" else "demo.js"
    return _page(
        "demo.html",
        _t("Guided demo", "Demo guidata"),
        _t(
            "Follow an Olympus Security assessment in four steps, from discovery to report, on "
            "recorded data.",
            "Segui una valutazione di Olympus Security in quattro passaggi, dalla ricerca al "
            "report, su dati registrati.",
        ),
        body,
        script=f"<script src='{source}'></script>",
    )


def _demo_report_html() -> str:
    _, findings, assets = _demo_stages()
    report = build_report_model(
        _t("Demo engagement (fixture)", "Ingaggio di demo (dati registrati)"),
        assets,
        findings,
        [],
        generated_at=_GENERATED,
    )
    return render_report_html(report)


def _sample_page(
    name: str, title: str, lead: str, route: str, sample: str, table: str, note: str = ""
) -> str:
    """One module page: what it does, a sample made by the real engine, where to find it."""
    live = _t(
        f"On your own server this workbench is at <code>{route}</code>, where you analyse your "
        "own data.",
        f"Sul tuo server questo strumento si trova in <code>{route}</code>, dove analizzi i tuoi "
        "dati.",
    )
    body = (
        f"<p class='lead'>{html.escape(lead)}</p>{sample}{_table(table)}"
        + (f"<p>{note}</p>" if note else "")
        + f"<p>{live}</p>"
    )
    return _page(name, title, lead, body)


def _head(*labels: str) -> str:
    return (
        "<tr>" + "".join(f"<th scope='col'>{html.escape(label)}</th>" for label in labels) + "</tr>"
    )


def _attack_html() -> str:
    finding = Finding(
        finding_id="FND-2026-00001",
        title=_t("SQL injection — synthetic example", "SQL injection — esempio sintetico"),
        asset_id="AST-2026-00001",
        severity=Severity.HIGH,
        source=Source.ARTEMIS,
        cwe=["CWE-89"],
    )
    overlays = associate_all([finding])
    rows = "".join(
        "<tr>"
        f"<td>{html.escape(item.technique)}</td><td>{html.escape(item.name)}</td>"
        f"<td>{html.escape(item.tactic)}</td>"
        f"<td>{html.escape(tr(item.confidence.value.capitalize()))}</td>"
        f"<td>{html.escape(tr(item.rationale))}</td></tr>"
        for overlay in overlays
        for item in overlay.associations
    )
    return _sample_page(
        "attack.html",
        _t("ATT&CK associations", "Associazioni ATT&CK"),
        _t(
            "Vulcan links each finding to the MITRE ATT&CK techniques its weakness could support, "
            "and shows why.",
            "Vulcan collega ogni finding alle tecniche MITRE ATT&CK che la sua debolezza potrebbe "
            "favorire, e ne mostra il motivo.",
        ),
        "/findings/attack",
        f"<p>{_t('Sample finding', 'Finding di esempio')}: {html.escape(finding.title)}</p>",
        f"<table><caption>{_t('CWE map version', 'Versione della mappa CWE')} "
        f"{ATTACK_MAP_VERSION}</caption>"
        + _head(
            _t("Technique", "Tecnica"),
            _t("Name", "Nome"),
            _t("Tactic", "Tattica"),
            _t("Confidence", "Confidenza"),
            _t("Reason", "Motivo"),
        )
        + f"{rows}</table>",
        _t(
            "An automatic association does not prove that an attack happened or that it would be "
            "detected. A finding without a match is not free of risk.",
            "Un'associazione automatica non dimostra che un attacco sia avvenuto né che verrebbe "
            "rilevato. Un finding senza corrispondenze non è privo di rischio.",
        ),
    )


def _apollo_html() -> str:
    """Render the bundled Sysmon rule pack."""
    rules = ApolloApplicationService().list_rules(_ROOT / "examples" / "input" / "apollo-sysmon")
    rows = "".join(
        "<tr>"
        f"<td><code>{html.escape(rule.rule_id)}</code></td>"
        f"<td lang='en'>{html.escape(rule.title)}</td>"
        f"<td><code>{html.escape(rule.event_type)}</code></td>"
        f"<td>{html.escape(tr(rule.severity.value.capitalize()))}</td>"
        f"<td>{html.escape(', '.join(rule.mitre_attack) or '—')}</td></tr>"
        for rule in rules
    )
    return _sample_page(
        "apollo.html",
        _t("Apollo: detection rules", "Apollo: regole di rilevamento"),
        _t(
            "Apollo applies detection rules to your logs and shows which event triggered each "
            "alert. These are the Windows rules included in the repository.",
            "Apollo applica regole di rilevamento ai tuoi registri e mostra quale evento ha "
            "generato ogni avviso. Queste sono le regole per Windows incluse nel repository.",
        ),
        "/apollo",
        "",
        "<table><caption>"
        + _t(
            f"{len(rules)} rules validated by the Apollo loader",
            f"{len(rules)} regole validate dal caricatore di Apollo",
        )
        + "</caption>"
        + _head(
            "ID",
            _t("Title", "Titolo"),
            _t("Event type", "Tipo di evento"),
            _t("Severity", "Gravità"),
            "ATT&CK",
        )
        + f"{rows}</table>",
    )


def _minerva_html() -> str:
    """Verify the bundled example custody ledger with the real engine and show it."""
    inspection = inspect_ledger(_ROOT / "examples" / "output" / "minerva-custody.json")
    rows = "".join(
        "<tr>"
        f"<td>{item.sequence}</td>"
        f"<td><code>{html.escape(item.evidence_id)}</code></td>"
        f"<td>{html.escape(tr(item.action.value.capitalize()))}</td>"
        f"<td>{html.escape(item.actor)}</td>"
        f"<td>{html.escape(item.occurred_at.strftime('%Y-%m-%d %H:%M UTC'))}</td>"
        f"<td><code>{html.escape(item.entry_hash[:16])}…</code></td></tr>"
        for item in inspection.entries
    )
    signature = (
        _t("The ledger is signed.", "Il registro è firmato.")
        if inspection.signed
        else _t(
            "The ledger is not signed: an intact chain does not say who wrote it.",
            "Il registro non è firmato: una catena integra non dice chi l'ha scritta.",
        )
    )
    return _sample_page(
        "minerva.html",
        _t("Minerva: evidence custody", "Minerva: custodia delle evidenze"),
        _t(
            "Minerva records who handled each piece of evidence and reveals any later change to "
            "the record.",
            "Minerva registra chi ha gestito ogni evidenza e rivela qualsiasi modifica successiva "
            "al registro.",
        ),
        "/minerva",
        f"<p>{html.escape(signature)}</p>",
        "<table><caption>"
        + _t(
            f"{len(inspection.entries)} entries, chain verified by the Minerva engine",
            f"{len(inspection.entries)} voci, catena verificata dal motore Minerva",
        )
        + "</caption>"
        + _head(
            "N.",
            _t("Evidence", "Evidenza"),
            _t("Action", "Azione"),
            _t("Who", "Chi"),
            _t("When", "Quando"),
            _t("Entry hash", "Hash della voce"),
        )
        + f"{rows}</table>",
    )


_METIS_SAMPLE = (
    "Phishing kit staged at hxxp://login-update[.]example/office and "
    "contact drop evil@mailbox.example. Seen beaconing to 203.0.113.42 "
    "(hash 44d88612fea8a8f36de82e1278abb02f). Tracked under CVE-2021-44228."
)


def _metis_html() -> str:
    """Render a real offline IOC extraction over a synthetic report sample."""
    result = extract_from_source("text", _METIS_SAMPLE)
    rows = "".join(
        "<tr>"
        f"<td><code>{html.escape(item.indicator_type.value)}</code></td>"
        f"<td>{html.escape(item.value)}</td></tr>"
        for item in result.indicators
    )
    return _sample_page(
        "metis.html",
        _t("Metis: threat indicators", "Metis: indicatori di minaccia"),
        _t(
            "Metis finds addresses, domains, hashes and vulnerability codes in a threat report "
            "and turns them into a clean list.",
            "Metis trova indirizzi, domini, hash e codici di vulnerabilità in un report sulle "
            "minacce e li trasforma in un elenco ordinato.",
        ),
        "/metis",
        f"<h2>{_t('Sample text', 'Testo di esempio')}</h2>"
        f"<pre lang='en'>{html.escape(_METIS_SAMPLE)}</pre>",
        "<table><caption>"
        + _t(
            f"{len(result.indicators)} indicators extracted by the Metis engine",
            f"{len(result.indicators)} indicatori estratti dal motore Metis",
        )
        + "</caption>"
        + _head(_t("Type", "Tipo"), _t("Value", "Valore"))
        + f"{rows}</table>",
    )


def _athena_html() -> str:
    """List the real scan profiles and build a sample plan with the real engine."""
    rows = "".join(
        "<tr>"
        f"<td><code>{html.escape(profile.profile_id)}</code></td>"
        f"<td>{html.escape(tr(profile.title))}</td>"
        f"<td>{html.escape(', '.join(profile.adapters))}</td>"
        f"<td>{_t('active', 'attivo') if profile.active else _t('passive', 'passivo')}</td></tr>"
        for profile in scan_profiles()
    )
    # A synthetic, explicitly-authorized engagement against a fictitious lab
    # domain. The plan is generated by the real engine; nothing is executed.
    plan = get_profile("light").build_plan(
        engagement_id="DEMO-ENG-2026",
        approval_reference="DEMO-RoE-2026",
        targets=(Target(kind="domain", value="app.acme.lab.invalid"),),
        allowed_domains=("acme.lab.invalid",),
        name="Demo light assessment",
        confirmed=True,
        report_formats=("json", "markdown"),
    )
    sample = (
        f"<h2>{_t('Sample plan', 'Piano di esempio')}</h2><ul>"
        f"<li>{_t('Engagement', 'Ingaggio')}: <code>{html.escape(plan.engagement_id)}</code></li>"
        f"<li>{_t('Target', 'Bersaglio')}: <code>app.acme.lab.invalid</code></li>"
        f"<li>{_t('Tools', 'Strumenti')}: <code>{html.escape(', '.join(plan.adapters))}</code></li>"
        f"<li>{_t('Plan digest', 'Impronta del piano')}: <code>{html.escape(plan.digest())}</code>"
        f"</li><li>{_t('Scope digest', 'Impronta di ambito')}: "
        f"<code>{html.escape(plan.scope_digest())}</code></li></ul>"
        f"<h2>{_t('Profiles', 'Profili')}</h2>"
    )
    return _sample_page(
        "athena.html",
        _t("Athena: assessment plans", "Athena: piani di valutazione"),
        _t(
            "Athena prepares a plan that states targets, tools and limits before anything starts. "
            "Its digest shows whether the plan was changed afterwards.",
            "Athena prepara un piano con bersagli, strumenti e limiti prima di avviare qualsiasi "
            "cosa. La sua impronta rivela se il piano è stato modificato dopo.",
        ),
        "/athena",
        sample,
        "<table>"
        + _head("ID", _t("Title", "Titolo"), _t("Tools", "Strumenti"), _t("Type", "Tipo"))
        + f"{rows}</table>",
    )


_ARGUS_CT_SAMPLE = json.dumps(
    [
        {"name_value": "www.acme.lab.invalid\nmail.acme.lab.invalid"},
        {"name_value": "*.api.acme.lab.invalid"},
        {"name_value": "vpn.acme.lab.invalid"},
        {"name_value": "unrelated.example"},
    ],
    indent=2,
)


def _argus_html() -> str:
    """Extract subdomains from a synthetic CT export with the real Argus core."""
    subdomains = parse_crtsh_response("acme.lab.invalid", _ARGUS_CT_SAMPLE)
    rows = "".join(f"<tr><td><code>{html.escape(name)}</code></td></tr>" for name in subdomains)
    return _sample_page(
        "argus.html",
        _t("Argus: public names", "Argus: nomi pubblici"),
        _t(
            "Argus finds the subdomains of an organisation in public certificate registers, "
            "without contacting its servers.",
            "Argus trova i sottodomini di un'organizzazione nei registri pubblici dei "
            "certificati, senza contattare i suoi server.",
        ),
        "/argus",
        f"<h2>{_t('Sample certificate register', 'Registro di esempio')}</h2>"
        f"<pre>{html.escape(_ARGUS_CT_SAMPLE)}</pre>",
        "<table><caption>"
        + _t(
            f"{len(subdomains)} names inside acme.lab.invalid; the unrelated one is discarded",
            f"{len(subdomains)} nomi dentro acme.lab.invalid; quello estraneo viene scartato",
        )
        + "</caption>"
        + _head(_t("Subdomain", "Sottodominio"))
        + f"{rows}</table>",
    )


def _artemis_html() -> str:
    """Fingerprint a synthetic HTTP response with the real Artemis core."""
    response = HttpResponse(
        url="https://app.acme.lab.invalid/",
        status=200,
        headers={
            "Server": "nginx/1.25.3",
            "X-Powered-By": "PHP/8.2.0",
        },
        body=(
            b'<html><head><meta name="generator" content="WordPress 6.4"></head>'
            b'<body><link href="/wp-content/themes/acme/style.css"></body></html>'
        ),
    )
    fingerprints = fingerprint_response(response)
    rows = "".join(
        "<tr>"
        f"<td><strong>{html.escape(fp.product)}</strong></td>"
        f"<td>{html.escape(fp.version) if fp.version else '—'}</td>"
        f"<td>{html.escape(fp.category)}</td>"
        f"<td>{html.escape(fp.evidence)}</td></tr>"
        for fp in fingerprints
    )
    return _sample_page(
        "artemis.html",
        _t("Artemis: web technologies", "Artemis: tecnologie Web"),
        _t(
            "Artemis recognises the products behind a website from a reply you already have, and "
            "shows the detail that gave each one away.",
            "Artemis riconosce i prodotti dietro un sito da una risposta che possiedi già, e "
            "mostra il dettaglio che ha rivelato ciascuno.",
        ),
        "/artemis",
        "",
        "<table><caption>"
        + _t(
            f"{len(fingerprints)} products recognised in a synthetic reply",
            f"{len(fingerprints)} prodotti riconosciuti in una risposta sintetica",
        )
        + "</caption>"
        + _head(
            _t("Product", "Prodotto"),
            _t("Version", "Versione"),
            _t("Category", "Categoria"),
            _t("Evidence", "Evidenza"),
        )
        + f"{rows}</table>",
    )


def _bar_chart(rows: list[tuple[str, int, str]], *, aria: str) -> str:
    """Render a deterministic, self-contained horizontal-bar SVG for the demo.

    ``rows`` are ``(label, value, bar_css_class)`` tuples. Colour is a secondary
    encoding: every bar carries its label and value as text, so the chart is
    legible without colour and the data table beside it is the accessible table
    view. Pure and deterministic (integer geometry) — the same rows always yield
    byte-identical SVG, so the preview drift gate stays stable. No script, no
    remote asset: it renders under the page's strict CSP.
    """
    row_h, bar_h, pad, label_w, bar_x, bar_max = 26, 16, 8, 150, 158, 320
    values = [value for _label, value, _cls in rows]
    scale = max(values) if values else 0
    height = pad * 2 + row_h * len(rows)
    parts = [
        f"<svg class='chart' viewBox='0 0 520 {height}' width='100%' height='{height}' "
        f"role='img' aria-label='{html.escape(aria)}'>"
    ]
    for index, (label, value, css_class) in enumerate(rows):
        top = pad + index * row_h
        mid = top + bar_h // 2 + 4  # text baseline roughly centred on the bar
        # Zero is drawn as no bar (an honest empty), a positive value as a bar at
        # least 3px wide so a small count is still visible; width is integer.
        width = 0 if value <= 0 else max(3, round(value / scale * bar_max)) if scale else 0
        safe_label = html.escape(label)
        parts.append(f"<text x='{label_w - 4}' y='{mid}' text-anchor='end'>{safe_label}</text>")
        if width:
            parts.append(
                f"<rect class='{css_class}' x='{bar_x}' y='{top}' width='{width}' "
                f"height='{bar_h}' rx='4'><title>{safe_label}: {value}</title></rect>"
            )
        parts.append(f"<text class='chart-value' x='{bar_x + width + 6}' y='{mid}'>{value}</text>")
    parts.append("</svg>")
    return "".join(parts)


_SEVERITY_BAR_CLASS = {
    "critical": "sev-critical",
    "high": "sev-high",
    "medium": "sev-medium",
    "low": "sev-low",
    "info": "sev-info",
}


def _dashboard_findings() -> list[Finding]:
    """Synthetic, fictitious findings with mappable CWEs for the demo dashboard."""
    return [
        Finding(
            finding_id="FND-DEMO-10",
            asset_id="AST-DEMO-1",
            source=Source.ARTEMIS,
            title=_t("SQL injection in search (demo)", "SQL injection nella ricerca (demo)"),
            severity=Severity.CRITICAL,
            description=_t(
                "Synthetic finding for the demo dashboard.",
                "Finding sintetico per la dashboard di demo.",
            ),
            cwe=["CWE-89"],
            status=FindingStatus.NEW,
        ),
        Finding(
            finding_id="FND-DEMO-11",
            asset_id="AST-DEMO-1",
            source=Source.THEMIS,
            title=_t("OS command injection (demo)", "Iniezione di comandi di sistema (demo)"),
            severity=Severity.HIGH,
            description=_t(
                "Synthetic finding for the demo dashboard.",
                "Finding sintetico per la dashboard di demo.",
            ),
            cwe=["CWE-78"],
            status=FindingStatus.NEW,
        ),
        Finding(
            finding_id="FND-DEMO-12",
            asset_id="AST-DEMO-1",
            source=Source.ARTEMIS,
            title=_t(
                "Missing security headers (demo)", "Intestazioni di sicurezza mancanti (demo)"
            ),
            severity=Severity.LOW,
            description=_t(
                "Synthetic finding for the demo dashboard.",
                "Finding sintetico per la dashboard di demo.",
            ),
            status=FindingStatus.NEW,
        ),
    ]


def _dashboard_html() -> str:
    """Render a demo of the operational dashboard with the real aggregation engines."""
    findings = _dashboard_findings()
    severities = severity_breakdown(findings)
    overlays = associate_all(findings)
    tactics = tactic_counts(overlays)
    techniques = technique_counts(overlays)
    levels = [(level, tr(level.capitalize()), severities[level]) for level in _SEVERITY_BAR_CLASS]
    tactic_order = sorted(tactics.items(), key=lambda item: (-item[1], item[0]))
    by_severity = _t("Findings by severity", "Finding per gravità")
    by_tactic = _t("ATT&CK techniques by tactic", "Tecniche ATT&CK per tattica")
    count = _t("Count", "Numero")
    severity_chart = _bar_chart(
        [(label, value, _SEVERITY_BAR_CLASS[level]) for level, label, value in levels],
        aria=f"{by_severity}: " + ", ".join(f"{label} {value}" for _, label, value in levels),
    )
    tactic_chart = _bar_chart(
        [(tactic, value, "bar-mag") for tactic, value in tactic_order],
        aria=f"{by_tactic}: " + ", ".join(f"{tactic} {value}" for tactic, value in tactic_order),
    )

    def counts(rows: list[tuple[str, int]], first: str) -> str:
        cells = "".join(f"<tr><td>{html.escape(k)}</td><td>{v}</td></tr>" for k, v in rows)
        return f"<table>{_head(first, count)}{cells}</table>"

    # Fictitious job-state summary: the static demo runs no jobs.
    jobs = [
        (tr("Completed"), 7),
        (tr("Running"), 1),
        (tr("Queued"), 2),
        (tr("Failed"), 0),
    ]
    body = (
        "<p class='lead'>"
        + _t(
            "What an analyst sees after signing in: work in progress, risk by severity and the "
            "techniques the findings relate to.",
            "Che cosa vede un analista dopo l'accesso: lavori in corso, rischio per gravità e "
            "tecniche collegate ai finding.",
        )
        + f"</p><h2>{by_severity}</h2>{severity_chart}"
        + counts([(label, value) for _, label, value in levels], _t("Severity", "Gravità"))
        + f"<h2>{html.escape(by_tactic)}</h2><p>"
        + _t(
            f"{len(techniques)} techniques across {len(tactics)} tactics, map version "
            f"{ATTACK_MAP_VERSION}. The links are automatic: they are not verified attacks.",
            f"{len(techniques)} tecniche su {len(tactics)} tattiche, mappa versione "
            f"{ATTACK_MAP_VERSION}. I collegamenti sono automatici: non sono attacchi verificati.",
        )
        + f"</p>{tactic_chart}"
        + counts(tactic_order, _t("Tactic", "Tattica"))
        + f"<h2>{_t('Jobs', 'Job')}</h2><p>"
        + _t("Illustrative numbers.", "Numeri illustrativi.")
        + "</p>"
        + counts(jobs, _t("Status", "Stato"))
        + f"<p>Olympus <code>{html.escape(__version__)}</code></p>"
    )
    return _page(
        "dashboard.html",
        "Dashboard",
        _t(
            "A sample of the Olympus Security dashboard built by the real engines on synthetic "
            "data.",
            "Un esempio della dashboard di Olympus Security, creato dai motori reali su dati "
            "sintetici.",
        ),
        body,
    )


_PAGES = {
    "index.html": _index_html,
    "dashboard.html": _dashboard_html,
    "tools.html": _tools_html,
    "report.html": _report_html,
    "demo.html": _demo_html,
    "demo-report.html": _demo_report_html,
    "attack.html": _attack_html,
    "apollo.html": _apollo_html,
    "metis.html": _metis_html,
    "minerva.html": _minerva_html,
    "athena.html": _athena_html,
    "argus.html": _argus_html,
    "artemis.html": _artemis_html,
}


def _render_all() -> dict[str, str]:
    pages = {}
    for language, folder in (("en", ""), ("it", "it/")):
        with use_language(language):
            for name, build in _PAGES.items():
                if name.endswith(".html"):
                    pages[folder + name] = build()
    pages["demo.js"] = _DEMO_JS
    return pages


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the static Vercel preview.")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify the committed public/ output is current instead of writing it.",
    )
    args = parser.parse_args(argv)
    pages = _render_all()

    if args.check:
        stale: list[str] = []
        for name, content in pages.items():
            target = _PUBLIC / name
            if not target.exists() or target.read_text(encoding="utf-8") != content:
                stale.append(name)
        if stale:
            print(
                "public/ is stale; run `python scripts/build_preview.py`: "
                + ", ".join(sorted(stale)),
                file=sys.stderr,
            )
            return 1
        print(f"public/ is current ({len(pages)} pages).")
        return 0

    (_PUBLIC / "it").mkdir(parents=True, exist_ok=True)
    for name, content in pages.items():
        (_PUBLIC / name).write_text(content, encoding="utf-8")
    print(f"Wrote {len(pages)} page(s) to {_PUBLIC}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
