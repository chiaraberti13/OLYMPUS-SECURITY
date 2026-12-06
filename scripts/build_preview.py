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

Nothing here is a live result: every page carries an explicit preview banner, and
the data is fictitious.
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

_ROOT = Path(__file__).resolve().parents[1]
_PUBLIC = _ROOT / "public"
_FIXTURES = _ROOT / "tests" / "fixtures"

#: One deterministic timestamp so regenerating without changes is a no-op (the
#: drift gate would otherwise fail on the clock alone).
_GENERATED = datetime(2026, 1, 1, tzinfo=UTC)

_BANNER = (
    "Anteprima statica · uso didattico e test autorizzati · nessuna esecuzione, "
    "nessun target reale · dati sintetici. Le scansioni reali girano solo nel "
    "backend Olympus, contro target autorizzati, mai su questo sito."
)

_STYLE = (
    "body{font-family:system-ui,sans-serif;max-width:64rem;margin:0 auto;padding:0 1rem 3rem;"
    "color:#111;line-height:1.5}"
    "header{padding:2rem 0 1rem;border-top:.35rem solid #285784}"
    "header h1{letter-spacing:.035em}h1{margin:.2rem 0}h2{margin-top:2rem}"
    "a{color:#1d4ed8}.banner{background:#fef3c7;border:1px solid #f59e0b;border-radius:.5rem;"
    "padding:.6rem .9rem;margin:1rem 0;font-size:.9rem}"
    "nav{display:flex;gap:1rem;flex-wrap:wrap;margin:.5rem 0 1rem}"
    "table{border-collapse:collapse;width:100%;margin:.5rem 0}"
    "td,th{border:1px solid #ddd;padding:.35rem .6rem;text-align:left;vertical-align:top;"
    "font-size:.9rem}th{background:#f3f4f6}"
    ".pill{display:inline-block;padding:.05rem .5rem;border-radius:.4rem;color:#fff;"
    "font-size:.8rem}"
    ".present{background:#3f6212}.simulated{background:#a16207}.missing{background:#6b7280}"
    "footer{margin-top:3rem;color:#666;font-size:.85rem;border-top:1px solid #eee;padding-top:1rem}"
    # Inline SVG bar charts for the demo dashboard: colour is a secondary encoding —
    # every bar carries its label and value as text, and the data table beside it is
    # the accessible table view, so identity is never colour-alone.
    ".chart{display:block;width:100%;max-width:34rem;height:auto;margin:.6rem 0}"
    ".chart text{font-size:12px;fill:#111}.chart .chart-value{font-weight:600}"
    ".sev-critical{fill:#b91c1c}.sev-high{fill:#c2410c}.sev-medium{fill:#a16207}"
    ".sev-low{fill:#1d4ed8}.sev-info{fill:#6b7280}.bar-mag{fill:#1d4ed8}"
    "@media (prefers-color-scheme:dark){body{background:#0b0f19;color:#e5e7eb}"
    "th{background:#1f2937}td,th{border-color:#374151}.banner{background:#422006;border-color:#a16207}"
    "a{color:#93c5fd}"
    ".chart text{fill:#e5e7eb}"
    ".sev-critical{fill:#f87171}.sev-high{fill:#fb923c}.sev-medium{fill:#fbbf24}"
    ".sev-low{fill:#60a5fa}.sev-info{fill:#9ca3af}.bar-mag{fill:#60a5fa}}"
)

# Restrictive CSP: self-contained pages, inline style only, no scripts, no remote
# assets. Mirrors the Vulcan report CSP so the preview holds the same guarantee.
_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; "
    "form-action 'none'; frame-ancestors 'none'"
)


def _page(title: str, body: str) -> str:
    """Wrap a body fragment in a complete, escaped, CSP-constrained HTML document."""
    return (
        "<!doctype html><html lang='it'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
        f'<meta http-equiv="Content-Security-Policy" content="{_CSP}">'
        f"<title>{html.escape(title)}</title><link rel='icon' type='image/svg+xml' href='data:image/svg+xml,%3Csvg%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20viewBox%3D%220%200%20512%20512%22%3E%3C!--!%20Font%20Awesome%20Free%207.3.1%20by%20%40fontawesome%20-%20https%3A%2F%2Ffontawesome.com%20License%20-%20https%3A%2F%2Ffontawesome.com%2Flicense%2Ffree%20(Icons%3A%20CC%20BY%204.0%2C%20Fonts%3A%20SIL%20OFL%201.1%2C%20Code%3A%20MIT%20License)%20Copyright%202026%20Fonticons%2C%20Inc.%20--%3E%3Cpath%20fill%3D%22%2322D3EE%22%20d%3D%22M256%200c4.6%200%209.2%201%2013.4%202.9L457.8%2082.8c22%209.3%2038.4%2031%2038.3%2057.2-.5%2099.2-41.3%20280.7-213.6%20363.2-16.7%208-36.1%208-52.8%200-172.4-82.5-213.1-264-213.6-363.2-.1-26.2%2016.3-47.9%2038.3-57.2L242.7%202.9C246.9%201%20251.4%200%20256%200zm0%2066.8l0%20378.1c138-66.8%20175.1-214.8%20176-303.4l-176-74.6%200%200z%22%2F%3E%3C%2Fsvg%3E'><style>{_STYLE}</style></head><body>"
        "<header><h1><img src='data:image/svg+xml,%3Csvg%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20viewBox%3D%220%200%20512%20512%22%3E%3C!--!%20Font%20Awesome%20Free%207.3.1%20by%20%40fontawesome%20-%20https%3A%2F%2Ffontawesome.com%20License%20-%20https%3A%2F%2Ffontawesome.com%2Flicense%2Ffree%20(Icons%3A%20CC%20BY%204.0%2C%20Fonts%3A%20SIL%20OFL%201.1%2C%20Code%3A%20MIT%20License)%20Copyright%202026%20Fonticons%2C%20Inc.%20--%3E%3Cpath%20fill%3D%22%2322D3EE%22%20d%3D%22M256%200c4.6%200%209.2%201%2013.4%202.9L457.8%2082.8c22%209.3%2038.4%2031%2038.3%2057.2-.5%2099.2-41.3%20280.7-213.6%20363.2-16.7%208-36.1%208-52.8%200-172.4-82.5-213.1-264-213.6-363.2-.1-26.2%2016.3-47.9%2038.3-57.2L242.7%202.9C246.9%201%20251.4%200%20256%200zm0%2066.8l0%20378.1c138-66.8%20175.1-214.8%20176-303.4l-176-74.6%200%200z%22%2F%3E%3C%2Fsvg%3E' width='32' height='32' alt='' style='vertical-align:middle'> OLYMPUS-SECURITY</h1>"
        "<nav><a href='index.html'>Panoramica</a>"
        "<a href='dashboard.html'>Dashboard</a><a href='tools.html'>Strumenti</a>"
        "<a href='demo.html'>Demo guidata</a><a href='report.html'>Report di esempio</a>"
        "<a href='apollo.html'>Apollo</a>"
        "<a href='metis.html'>Metis</a>"
        "<a href='minerva.html'>Minerva</a>"
        "<a href='athena.html'>Athena</a>"
        "<a href='argus.html'>Argus</a>"
        "<a href='artemis.html'>Artemis</a>"
        "<a href='attack.html'>Associazioni ATT&amp;CK</a>"
        "<a href='https://github.com/chiaraberti13/OLYMPUS-SECURITY'>Codice</a></nav>"
        f"<div class='banner'>{html.escape(_BANNER)}</div></header>"
        f"{body}"
        "<footer>Anteprima generata da <code>scripts/build_preview.py</code> · "
        f"{_GENERATED.strftime('%Y-%m-%d')} · contenuti sintetici, nessun dato reale.</footer>"
        "</body></html>"
    )


def _index_html() -> str:
    catalog = catalog_document()
    coverage = cast("dict[str, int]", catalog["coverage"])
    rows = "".join(
        f"<tr><td><span class='pill {html.escape(state)}'>{html.escape(state)}</span></td>"
        f"<td>{count}</td></tr>"
        for state, count in sorted(coverage.items())
    )
    body = (
        "<p>Olympus è una piattaforma Red/Blue/Purple Team sicura e verificabile. "
        "Questa è un'<strong>anteprima statica</strong> degli strumenti e del formato "
        "dei risultati: utile per vedere cosa fa la suite, senza eseguire nulla.</p>"
        "<h2>Copertura delle capability della suite</h2>"
        "<p>Stato dichiarato in modo onesto e derivato dal codice "
        "(<code>olympus catalog</code>), non asserito.</p>"
        f"<table><tr><th>Stato</th><th>Capability</th></tr>{rows}</table>"
        "<p><a href='tools.html'>Vedi il dettaglio degli strumenti →</a></p>"
        "<h2>Cosa gira, e dove</h2>"
        "<p>Le scansioni reali (orchestrazione job, SSE live, subprocess degli scanner) "
        "girano esclusivamente nel <strong>backend Olympus</strong> su un host con disco "
        "persistente; questo sito statico mostra solo le anteprime e il formato dei "
        "deliverable.</p>"
    )
    return _page("OLYMPUS-SECURITY — Anteprima", body)


def _tools_html() -> str:
    catalog = catalog_document()
    capabilities = cast("list[dict[str, object]]", catalog["capabilities"])
    cap_rows = []
    for cap in capabilities:
        state = str(cap["coverage"])
        engines = ", ".join(str(e) for e in cap.get("engines", [])) or "—"
        modules = ", ".join(str(m) for m in cap.get("modules", [])) or "—"
        note = html.escape(str(cap.get("note") or ""))
        cap_rows.append(
            f"<tr><td><strong>{html.escape(str(cap['title']))}</strong><br>"
            f"<small>{html.escape(str(cap['summary']))}</small>"
            + (f"<br><small>{note}</small>" if note else "")
            + f"</td><td><span class='pill {html.escape(state)}'>{html.escape(state)}</span></td>"
            f"<td>{html.escape(modules)}</td><td>{html.escape(engines)}</td></tr>"
        )
    scanner_rows = "".join(
        f"<tr><td>{html.escape(spec.name)}</td><td>{html.escape(spec.category)}</td>"
        f"<td>{html.escape(spec.purpose)}</td><td>{html.escape(spec.licence)}</td></tr>"
        for spec in sorted(REGISTRY, key=lambda s: (s.category, s.name))
    )
    body = (
        "<h2>Capability della suite</h2>"
        "<p>Ogni capacità è mappata sui moduli ed engine Olympus che la realizzano, "
        "con lo stato di copertura (<span class='pill present'>present</span> = "
        "fornita e provata, <span class='pill simulated'>simulated</span> = adapter "
        "non ancora provato, <span class='pill missing'>missing</span> = non coperta).</p>"
        "<table><tr><th>Capability</th><th>Stato</th><th>Moduli</th><th>Engine</th></tr>"
        f"{''.join(cap_rows)}</table>"
        f"<h2>Catalogo scanner ({len(REGISTRY)})</h2>"
        "<p>Gli engine integrabili e la loro finalità. Catalogato non significa "
        "pronto: la maturità reale è nel ledger del progetto.</p>"
        "<table><tr><th>Nome</th><th>Categoria</th><th>Finalità</th><th>Licenza</th></tr>"
        f"{scanner_rows}</table>"
    )
    return _page("OLYMPUS-SECURITY — Strumenti", body)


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
            title="TLS: deprecated protocol enabled (demo)",
            severity=Severity.HIGH,
            description="The demo host accepts a deprecated TLS protocol version.",
            remediation="Disable legacy TLS versions and prefer TLS 1.3.",
            status=FindingStatus.NEW,
        ),
        Finding(
            finding_id="FND-DEMO-2",
            asset_id="AST-DEMO-1",
            source=Source.ARTEMIS,
            title="Missing security headers (demo)",
            severity=Severity.LOW,
            description="Content-Security-Policy and HSTS are not set on the demo app.",
            remediation="Add a restrictive CSP and enable HSTS.",
            status=FindingStatus.NEW,
        ),
    ]
    return [asset], findings


def _report_html() -> str:
    assets, findings = _sample_findings()
    report = build_report_model(
        "Demo engagement (synthetic)", assets, findings, [], generated_at=_GENERATED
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
_DEMO_BANNER = "DEMO — nessuna esecuzione, dati sintetici"

# Same-origin script only on the demo page; the data is inline JSON (never executed).
_DEMO_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; img-src data:; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)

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
    stage.querySelector(".state").textContent = state;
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
    ".stage{border:1px solid #ddd;border-radius:.5rem;padding:.6rem .9rem;margin:.8rem 0}"
    ".stage h3{margin:.1rem 0}pre{overflow:auto;background:#f3f4f6;padding:.6rem;"
    "border-radius:.4rem;font-size:.8rem}"
    ".state{font-weight:600}"
    "#demo.js .stage[data-state=queued] .out,#demo.js .stage[data-state=running] .out{display:none}"
    "#demo.js .stage[data-state=running]{border-color:#f59e0b}"
    "#demo.js .stage[data-state=succeeded]{border-color:#3f6212}"
    "button{font:inherit;padding:.4rem .9rem}"
    "@media (prefers-color-scheme:dark){pre{background:#1f2937}.stage{border-color:#374151}}"
)


def _demo_stages() -> tuple[list[tuple[str, str, str, str]], list[Finding], list[Asset]]:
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
    by_severity: dict[str, int] = {}
    for finding in findings:
        by_severity[finding.severity.value] = by_severity.get(finding.severity.value, 0) + 1
    enrich = "\\n".join(f"{k}: {v}" for k, v in sorted(by_severity.items())) or "nessun finding"
    nmap_spec = next(spec for spec in REGISTRY if spec.name == "nmap")
    rows = [
        (
            "recon",
            f"Argus · CT passiva · {_DEMO_DOMAIN}",
            f"fixture tests/fixtures/argus/crtsh.json → {len(names)} nomi in scope\\n"
            + "\\n".join(names),
            "Fixture registrata; nessuna query a crt.sh.",
        ),
        (
            "scan",
            f"Themis · nmap · lab Mars locale ({_DEMO_HOST}:9090)",
            "fixture tests/fixtures/themis/live/nmap_open.xml → "
            + "\\n".join(f"[{f.severity.value}] {f.title}" for f in findings),
            "Output registrato da un lab autorizzato; nessun processo avviato.",
        ),
        (
            "enrich",
            f"Core · classificazione ({nmap_spec.name}: {nmap_spec.purpose})",
            "Finding per severità:\\n" + enrich,
            "Maturità reale delle capability: vedi pagina Strumenti.",
        ),
        (
            "report",
            "Vulcan · report HTML reale",
            f"{len(findings)} finding renderizzati dal renderer reale.",
            "Apri il report generato: demo-report.html",
        ),
    ]
    return rows, findings, [asset]


def _demo_html() -> str:
    rows, _, _ = _demo_stages()
    stages = "".join(
        f"<section class='stage' data-state='succeeded'><h3>{i}. {html.escape(name)} — "
        f"<span class='state'>succeeded</span></h3><p>{html.escape(label)}</p>"
        f"<div class='out'><pre>{html.escape(out)}</pre><small>{html.escape(note)}</small>"
        + ("<p><a href='demo-report.html'>Apri il report →</a></p>" if name == "report" else "")
        + "</div></section>"
        for i, (name, label, out, note) in enumerate(rows, 1)
    )
    body = (
        f"<style>{_DEMO_STYLE}</style>"
        f"<div class='banner' role='status'><strong>{html.escape(_DEMO_BANNER)}</strong></div>"
        "<h2>Demo guidata: recon → scan → enrich → report</h2>"
        "<p>Premi il pulsante per vedere un job <em>simulato</em> avanzare "
        "(<code>queued → running → succeeded</code>). Gli output sono "
        "<strong>pre-registrati</strong> dalle fixture del repository e analizzati dai "
        "parser reali; non viene eseguito nulla e non esistono target reali. Senza "
        "JavaScript la pagina mostra direttamente tutti gli esiti.</p>"
        f"<p>Target d'esempio: <code>{_DEMO_DOMAIN}</code> (dominio riservato) e il lab "
        "locale Mars (<code>labs/mars/</code>).</p>"
        "<button id='demo-start' type='button'>Avvia scan demo</button>"
        "<p id='demo-done' hidden role='status'>Job demo completato (simulato).</p>"
        f"<div id='demo'>{stages}</div>"
    )
    return (
        _page("OLYMPUS-SECURITY — Demo guidata", body)
        .replace(f'content="{_CSP}"', f'content="{_DEMO_CSP}"')
        .replace("</body>", "<script src='demo.js'></script></body>")
    )


def _demo_report_html() -> str:
    _, findings, assets = _demo_stages()
    report = build_report_model(
        "Demo engagement (fixture)", assets, findings, [], generated_at=_GENERATED
    )
    return render_report_html(report)


def _attack_html() -> str:
    finding = Finding(
        finding_id="FND-2026-00001",
        title="SQL injection — esempio sintetico",
        asset_id="AST-2026-00001",
        severity=Severity.HIGH,
        source=Source.ARTEMIS,
        cwe=["CWE-89"],
    )
    overlays = associate_all([finding])
    counts = technique_counts(overlays)
    rows = "".join(
        "<tr>"
        f"<td>{html.escape(item.technique)}</td><td>{html.escape(item.name)}</td>"
        f"<td>{html.escape(item.tactic)}</td><td>{html.escape(item.confidence.value)}</td>"
        f"<td>{html.escape(item.rationale)}</td></tr>"
        for overlay in overlays
        for item in overlay.associations
    )
    return _page(
        "OLYMPUS-SECURITY — Associazioni ATT&CK",
        "<h2>Associazioni ATT&amp;CK dei finding</h2>"
        f"<p>DEMO · dati sintetici · mappa CWE versione {ATTACK_MAP_VERSION}. "
        "La Web UI operativa espone questa analisi in <code>/findings/attack</code>, "
        "con accesso autenticato, evidenze e download ATT&amp;CK Navigator.</p>"
        "<p>Le associazioni automatiche non dimostrano attacchi avvenuti né copertura "
        "difensiva. L'assenza di una mappatura non implica assenza di rischio.</p>"
        f"<p>Esempio: {html.escape(finding.title)} · {len(counts)} tecnica distinta.</p>"
        "<table><caption>Esempio derivato dal motore Vulcan, senza esecuzioni di rete</caption>"
        "<tr><th>Tecnica</th><th>Nome</th><th>Tattica</th><th>Confidenza</th>"
        f"<th>Provenienza automatica</th></tr>{rows}</table>",
    )


def _apollo_html() -> str:
    """Render the bundled Sysmon rule pack as an honest static preview."""
    rules = ApolloApplicationService().list_rules(_ROOT / "examples" / "input" / "apollo-sysmon")
    rows = "".join(
        "<tr>"
        f"<td><code>{html.escape(rule.rule_id)}</code></td>"
        f"<td>{html.escape(rule.title)}</td>"
        f"<td><code>{html.escape(rule.event_type)}</code></td>"
        f"<td>{html.escape(rule.severity.value)}</td>"
        f"<td>{html.escape(', '.join(rule.mitre_attack) or '—')}</td></tr>"
        for rule in rules
    )
    return _page(
        "OLYMPUS-SECURITY — Apollo",
        "<h2>Apollo detection workbench</h2>"
        "<p>Questa pagina statica mostra il rule pack Sysmon incluso nel repository. "
        "La Web UI operativa espone <code>/apollo</code>: accetta eventi "
        "<code>olympus.event</code> normalizzati oppure access log HTTP, Zeek JSON e "
        "Windows/Sysmon JSON; segnala righe scartate e input incompleti. "
        "Applica le regole sul backend "
        "e restituisce alert deterministici. Qui non è possibile inviare dati e non "
        "viene eseguita alcuna raccolta o chiamata di rete.</p>"
        f"<table><caption>{len(rules)} regole validate dal loader Apollo reale</caption>"
        "<tr><th>ID</th><th>Titolo</th><th>Tipo evento</th><th>Severità</th>"
        f"<th>ATT&amp;CK</th></tr>{rows}</table>",
    )


def _minerva_html() -> str:
    """Verify the bundled example custody ledger with the real engine and show it."""
    ledger = _ROOT / "examples" / "output" / "minerva-custody.json"
    inspection = inspect_ledger(ledger)
    rows = "".join(
        "<tr>"
        f"<td>{item.sequence}</td>"
        f"<td><code>{html.escape(item.evidence_id)}</code></td>"
        f"<td>{html.escape(item.action.value)}</td>"
        f"<td>{html.escape(item.actor)}</td>"
        f"<td>{html.escape(item.occurred_at.isoformat())}</td>"
        f"<td><code>{html.escape(item.entry_hash[:16])}…</code></td></tr>"
        for item in inspection.entries
    )
    signed = "sì" if inspection.signed else "no"
    return _page(
        "OLYMPUS-SECURITY — Minerva",
        "<h2>Verifica catena di custodia Minerva</h2>"
        "<p>Questa pagina statica verifica il ledger di custodia d'esempio incluso nel "
        "repository con il motore reale <code>inspect_ledger</code>: la catena di hash "
        "è stata validata offline. La Web UI operativa espone <code>/minerva</code>, dove "
        "si incolla un documento <code>olympus.custody</code> e se ne verifica l'integrità "
        "(e la firma Ed25519, quando il server è configurato con la chiave pubblica). "
        "Qui non è possibile inviare dati e non viene eseguita alcuna chiamata di rete.</p>"
        f"<p>Schema <code>olympus.custody {html.escape(inspection.schema_version)}</code> · "
        f"{len(inspection.entries)} voci · firmato: {signed} · "
        "catena verificata dal motore Minerva.</p>"
        "<table><caption>Catena di custodia d'esempio, verificata offline</caption>"
        "<tr><th>#</th><th>Reperto</th><th>Azione</th><th>Attore</th><th>Quando (UTC)</th>"
        f"<th>Hash voce</th></tr>{rows}</table>",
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
    return _page(
        "OLYMPUS-SECURITY — Metis",
        "<h2>Metis CTI extraction workbench</h2>"
        "<p>Questa pagina statica mostra l'estrazione reale e offline di "
        "indicatori di compromissione dal testo di esempio qui sotto, prodotta dallo "
        "stesso motore <code>olympus.metis.extraction</code>. La Web UI operativa espone "
        "<code>/metis</code>: accetta testo libero, bundle <code>STIX 2.1</code> o eventi "
        "<code>MISP</code>, normalizza gli IOC ed elenca gli elementi scartati con la "
        "motivazione. Qui non è possibile inviare dati e non viene eseguita alcuna "
        "raccolta o chiamata di rete.</p>"
        f"<pre>{html.escape(_METIS_SAMPLE)}</pre>"
        "<table><caption>"
        f"{len(result.indicators)} indicatori estratti dal motore Metis reale</caption>"
        "<tr><th>Tipo</th><th>Valore</th></tr>"
        f"{rows}</table>",
    )


def _athena_html() -> str:
    """List the real scan profiles and build a sample plan with the real engine."""
    profile_rows = "".join(
        "<tr>"
        f"<td><code>{html.escape(profile.profile_id)}</code></td>"
        f"<td>{html.escape(profile.title)}</td>"
        f"<td>{html.escape(', '.join(profile.adapters))}</td>"
        f"<td>{'probing attivo' if profile.active else 'passivo'}</td></tr>"
        for profile in scan_profiles()
    )
    # A synthetic, explicitly-authorized engagement against a fictitious lab
    # domain. The plan is generated by the real engine; nothing is executed.
    light = get_profile("light")
    plan = light.build_plan(
        engagement_id="DEMO-ENG-2026",
        approval_reference="DEMO-RoE-2026",
        targets=(Target(kind="domain", value="app.acme.lab.invalid"),),
        allowed_domains=("acme.lab.invalid",),
        name="Demo light assessment",
        confirmed=True,
        report_formats=("json", "markdown"),
    )
    return _page(
        "OLYMPUS-SECURITY — Athena",
        "<h2>Athena assessment planner</h2>"
        "<p>Questa pagina statica elenca i profili di scansione reali ed esibisce un "
        "piano d'esempio generato offline dallo stesso motore "
        "<code>olympus.athena</code>. Un profilo sceglie quali adapter registrati "
        "eseguire e con quali limiti sicuri; non porta con sé alcun target. La Web UI "
        "operativa espone <code>/athena</code>: si scelgono profilo, target autorizzati, "
        "scope e riferimento di autorizzazione e si ottiene un piano firmabile "
        "(<code>olympus.athena.plan</code>) da eseguire con <code>olympus athena run</code>. "
        "La costruzione del piano è deterministica e offline: qui non si esegue alcuna "
        "scansione e non è possibile inviare dati.</p>"
        "<table><caption>Profili di scansione reali</caption>"
        "<tr><th>ID</th><th>Titolo</th><th>Adapter</th><th>Tipo</th></tr>"
        f"{profile_rows}</table>"
        "<h3>Piano d'esempio (profilo light, target di laboratorio fittizio)</h3>"
        f"<p>Engagement <code>{html.escape(plan.engagement_id)}</code> · "
        f"adapter <code>{html.escape(', '.join(plan.adapters))}</code> · "
        f"autorizzato: {'sì' if plan.authorization.confirmed else 'no'}</p>"
        f"<p>Digest piano <code>{html.escape(plan.digest())}</code><br>"
        f"Digest scope <code>{html.escape(plan.scope_digest())}</code></p>"
        "<p class='banner'>Target <code>app.acme.lab.invalid</code> fittizio di "
        "laboratorio: dominio non risolvibile, nessun bersaglio reale.</p>",
    )


_ARGUS_CT_SAMPLE = json.dumps(
    [
        {"name_value": "www.acme.lab.invalid\nmail.acme.lab.invalid"},
        {"name_value": "*.api.acme.lab.invalid"},
        {"name_value": "vpn.acme.lab.invalid"},
        {"name_value": "unrelated.example"},
    ]
)


def _argus_html() -> str:
    """Extract subdomains from a synthetic CT export with the real Argus core."""
    subdomains = parse_crtsh_response("acme.lab.invalid", _ARGUS_CT_SAMPLE)
    rows = "".join(f"<tr><td><code>{html.escape(name)}</code></td></tr>" for name in subdomains)
    return _page(
        "OLYMPUS-SECURITY — Argus",
        "<h2>Argus — sottodomini da Certificate Transparency</h2>"
        "<p>Questa pagina statica mostra l'estrazione reale e offline dei sottodomini "
        "da un export Certificate Transparency sintetico (formato crt.sh "
        "<code>?output=json</code>), prodotta dallo stesso motore "
        "<code>olympus.argus.ct.parse_crtsh_response</code>. La Web UI operativa espone "
        "<code>/argus</code>: si incolla la risposta crt.sh di un dominio e si ottengono "
        "i soli nomi in-dominio, normalizzati, deduplicati e ordinati. Nessuna query CT "
        "viene inviata: qui non è possibile inviare dati e non c'è accesso di rete.</p>"
        f"<pre>{html.escape(_ARGUS_CT_SAMPLE)}</pre>"
        f"<table><caption>{len(subdomains)} sottodomini in-dominio estratti dal motore Argus "
        "reale (dominio di laboratorio fittizio <code>acme.lab.invalid</code>)</caption>"
        f"<tr><th>Sottodominio</th></tr>{rows}</table>",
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
    return _page(
        "OLYMPUS-SECURITY — Artemis",
        "<h2>Artemis — fingerprint passivo della risposta</h2>"
        "<p>Questa pagina statica mostra il fingerprinting reale e offline di una "
        "risposta HTTP sintetica, prodotto dallo stesso motore "
        "<code>olympus.artemis.fingerprint.fingerprint_response</code>. La Web UI "
        "operativa espone <code>/artemis</code>: si incolla una risposta già acquisita "
        "(status, header e body opzionale) e si ottengono le tecnologie rilevate. "
        "Nessuna richiesta viene inviata: è una corrispondenza passiva, mai una sonda "
        "attiva; qui non è possibile inviare dati e non c'è accesso di rete.</p>"
        f"<table><caption>{len(fingerprints)} tecnologie rilevate dal motore Artemis reale "
        "(risposta sintetica <code>app.acme.lab.invalid</code>)</caption>"
        "<tr><th>Prodotto</th><th>Versione</th><th>Categoria</th><th>Evidenza</th></tr>"
        f"{rows}</table>",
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
            title="SQL injection in search (demo)",
            severity=Severity.CRITICAL,
            description="Synthetic finding for the demo dashboard.",
            cwe=["CWE-89"],
            status=FindingStatus.NEW,
        ),
        Finding(
            finding_id="FND-DEMO-11",
            asset_id="AST-DEMO-1",
            source=Source.THEMIS,
            title="OS command injection (demo)",
            severity=Severity.HIGH,
            description="Synthetic finding for the demo dashboard.",
            cwe=["CWE-78"],
            status=FindingStatus.NEW,
        ),
        Finding(
            finding_id="FND-DEMO-12",
            asset_id="AST-DEMO-1",
            source=Source.ARTEMIS,
            title="Missing security headers (demo)",
            severity=Severity.LOW,
            description="Synthetic finding for the demo dashboard.",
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
    sev_rows = "".join(
        f"<tr><td>{level}</td><td>{severities[level]}</td></tr>"
        for level in ("critical", "high", "medium", "low", "info")
    )
    tactic_order = sorted(tactics.items(), key=lambda item: (-item[1], item[0]))
    tactic_rows = "".join(
        f"<tr><td>{html.escape(tactic)}</td><td>{count}</td></tr>" for tactic, count in tactic_order
    )
    severity_levels = ("critical", "high", "medium", "low", "info")
    severity_chart = _bar_chart(
        [(level, severities[level], _SEVERITY_BAR_CLASS[level]) for level in severity_levels],
        aria="Findings per severità: "
        + ", ".join(f"{level} {severities[level]}" for level in severity_levels),
    )
    tactic_chart = _bar_chart(
        [(tactic, count, "bar-mag") for tactic, count in tactic_order],
        aria="Copertura ATT&CK per tattica: "
        + (", ".join(f"{tactic} {count}" for tactic, count in tactic_order) or "nessuna"),
    )
    # Fictitious job-state summary, clearly labelled: the static demo runs no jobs.
    job_rows = "".join(
        f"<tr><td>{state}</td><td>{count}</td></tr>"
        for state, count in (("succeeded", 7), ("running", 1), ("queued", 2), ("failed", 0))
    )
    return _page(
        "OLYMPUS-SECURITY — Dashboard (demo)",
        "<h2>Dashboard operativa (anteprima)</h2>"
        "<p>Questa pagina riproduce la dashboard operativa di OLYMPUS "
        "(<code>/</code> nella Web UI) con dati sintetici etichettati. I riepiloghi "
        "per severità e la copertura ATT&amp;CK per tattica sono prodotti dai motori "
        "reali (<code>olympus.vulcan.aggregate.severity_breakdown</code> e "
        "<code>olympus.vulcan.attack.tactic_counts</code>); i conteggi dei job sono "
        "illustrativi, perché la demo statica non esegue alcun job.</p>"
        "<h3>Percorsi di verifica su dati sintetici</h3>"
        "<ul><li><a href='attack.html'>Esamina le associazioni ATT&amp;CK</a>, poi "
        "<a href='apollo.html'>confronta regole ed eventi di esempio in Apollo</a>.</li>"
        "<li><a href='demo-report.html'>Leggi il report di esempio</a>, poi "
        "<a href='minerva.html'>verifica un registro di custodia di esempio in Minerva</a>. "
        "Le due fixture sono indipendenti.</li></ul>"
        "<h3>Stato sistema</h3>"
        f"<p>Olympus <code>{html.escape(__version__)}</code> · "
        f"mappa ATT&amp;CK <code>{html.escape(ATTACK_MAP_VERSION)}</code> · "
        f"{len(techniques)} tecniche distinte su {len(tactics)} tattiche.</p>"
        "<h3>Job (illustrativo)</h3>"
        "<table><caption>Conteggi job sintetici — nessuna esecuzione reale</caption>"
        f"<tr><th>Stato</th><th>Conteggio</th></tr>{job_rows}</table>"
        "<h3>Findings per severità</h3>"
        f"{severity_chart}"
        f"<table><caption>{len(findings)} findings sintetici aggregati dal motore reale"
        f"</caption><tr><th>Severità</th><th>Conteggio</th></tr>{sev_rows}</table>"
        "<h3>Copertura ATT&amp;CK per tattica</h3>"
        f"{tactic_chart}"
        "<table><caption>Tecniche distinte per tattica dal motore ATT&amp;CK reale</caption>"
        f"<tr><th>Tattica</th><th>Tecniche</th></tr>{tactic_rows}</table>"
        "<p class='banner'>Associazioni automatiche CWE→ATT&amp;CK, non attacchi "
        "verificati né copertura di detection; dati sintetici a scopo dimostrativo.</p>",
    )


def _demo_js() -> str:
    return _DEMO_JS


_PAGES = {
    "index.html": _index_html,
    "dashboard.html": _dashboard_html,
    "tools.html": _tools_html,
    "report.html": _report_html,
    "demo.html": _demo_html,
    "demo-report.html": _demo_report_html,
    "demo.js": _demo_js,
    "attack.html": _attack_html,
    "apollo.html": _apollo_html,
    "metis.html": _metis_html,
    "minerva.html": _minerva_html,
    "athena.html": _athena_html,
    "argus.html": _argus_html,
    "artemis.html": _artemis_html,
}


def _render_all() -> dict[str, str]:
    return {name: build() for name, build in _PAGES.items()}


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

    _PUBLIC.mkdir(parents=True, exist_ok=True)
    for name, content in pages.items():
        (_PUBLIC / name).write_text(content, encoding="utf-8")
    print(f"Wrote {len(pages)} page(s) to {_PUBLIC}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
