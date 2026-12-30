"""How far each scanner integration has actually been validated.

:mod:`olympus.integrations.capabilities` answers "can this engine run *here,
right now?*" — a question about the current machine. This module answers a
different and, for an honest catalogue, more important one: **how far has the
project itself taken this integration?** A binary installed on the operator's
laptop says nothing about whether Olympus owns a parser for it, whether that
parser was ever exercised against recorded output, or whether the pair was ever
run against a real engine.

The two axes are deliberately independent. An engine can be `live-tested` by
the project and still `dependency-missing` on this host; another can be
`available` here and remain `catalog-only`, because a `ScannerSpec` is a
product-catalogue entry, not an implementation.

The ladder, from least to most validated:

``catalog-only``
    A :class:`~olympus.integrations.scanners.ScannerSpec` exists. Nothing
    executes. This is the honest state of most of the catalogue.
``adapter-ready``
    A native adapter is registered in :mod:`olympus.themis.registry`: Olympus can
    build the command line and has parser code. Neither has been proven.
``offline-tested``
    The parser is exercised against recorded real output, so a regression in it
    fails the build.
``live-tested``
    The adapter was run end to end against a real engine in an authorized lab
    and the captured evidence is committed.
``production-ready``
    Live-tested **and** the whole Definition of Done is met — evidence manifest
    with digests, SBOM, vulnerability scan, documented version compatibility.

Declarations are not taken on trust. :func:`verify_declarations` re-derives what
the repository can prove and reports every claim that outruns it; a unit test
asserts the result is empty, so this ledger cannot quietly drift into marketing.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from olympus.core.i18n import msg
from olympus.integrations.scanners import REGISTRY
from olympus.themis.registry import implemented


class Maturity(StrEnum):
    """How far the project has validated one integration."""

    CATALOG_ONLY = "catalog-only"
    ADAPTER_READY = "adapter-ready"
    OFFLINE_TESTED = "offline-tested"
    LIVE_TESTED = "live-tested"
    PRODUCTION_READY = "production-ready"


#: The ladder in order. Index doubles as the comparison key.
LADDER: tuple[Maturity, ...] = (
    Maturity.CATALOG_ONLY,
    Maturity.ADAPTER_READY,
    Maturity.OFFLINE_TESTED,
    Maturity.LIVE_TESTED,
    Maturity.PRODUCTION_READY,
)


def rank(stage: Maturity) -> int:
    """Return the ladder position of ``stage``, so stages can be compared."""
    return LADDER.index(stage)


def at_least(stage: Maturity, minimum: Maturity) -> bool:
    """Return whether ``stage`` reaches ``minimum`` on the ladder."""
    return rank(stage) >= rank(minimum)


@dataclass(frozen=True)
class MaturityRecord:
    """One declared stage and the evidence backing it."""

    name: str
    stage: Maturity
    #: Repository-relative path proving the claim. Empty only for catalog-only.
    evidence: str = ""
    #: Why the integration sits here and not one rung higher.
    blocker: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "maturity": self.stage.value,
            "maturity_rank": rank(self.stage),
            "evidence": self.evidence or None,
            "blocker": self.blocker or None,
        }


_OFFLINE_EVIDENCE = "tests/unit/test_themis_execution.py"
_OFFLINE_EVIDENCE_PD = "tests/unit/test_themis_adapters_projectdiscovery.py"
_OFFLINE_EVIDENCE_DC = "tests/unit/test_themis_adapters_dirsearch_commix.py"
_LIVE_EVIDENCE = "docs/themis-execution-evidence.md"

#: Where parser tests live. Adapters are grouped by family rather than piled
#: into one module, so the check scans the whole unit suite instead of pinning
#: a single file and forcing every future adapter into it.
_TEST_ROOT = "tests/unit"

#: The declared ledger. Every entry above ``catalog-only`` is cross-checked by
#: :func:`verify_declarations` against what the repository actually contains.
#:
#: Nothing is ``production-ready`` yet, and saying so is the point of this
#: module: the Definition of Done (evidence manifest with digests, SBOM,
#: vulnerability scan, documented version compatibility) is not met for any
#: adapter, so claiming otherwise would be exactly the overpromise the ladder
#: exists to prevent.
DECLARED: dict[str, MaturityRecord] = {
    "nmap": MaturityRecord(
        "nmap",
        Maturity.LIVE_TESTED,
        _LIVE_EVIDENCE,
        msg("Definition of Done incomplete: no per-adapter evidence manifest or SBOM."),
    ),
    "nikto": MaturityRecord(
        "nikto",
        Maturity.LIVE_TESTED,
        _LIVE_EVIDENCE,
        msg("Definition of Done incomplete: no per-adapter evidence manifest or SBOM."),
    ),
    "wafw00f": MaturityRecord(
        "wafw00f",
        Maturity.LIVE_TESTED,
        _LIVE_EVIDENCE,
        msg("Definition of Done incomplete: no per-adapter evidence manifest or SBOM."),
    ),
    "sqlmap": MaturityRecord(
        "sqlmap",
        Maturity.LIVE_TESTED,
        _LIVE_EVIDENCE,
        msg("Definition of Done incomplete: no per-adapter evidence manifest or SBOM."),
    ),
    "testssl": MaturityRecord(
        "testssl",
        Maturity.LIVE_TESTED,
        _LIVE_EVIDENCE,
        msg("Definition of Done incomplete: no per-adapter evidence manifest or SBOM."),
    ),
    "whatweb": MaturityRecord(
        "whatweb",
        Maturity.LIVE_TESTED,
        _LIVE_EVIDENCE,
        msg("Definition of Done incomplete: no per-adapter evidence manifest or SBOM."),
    ),
    "httpx": MaturityRecord(
        "httpx",
        Maturity.LIVE_TESTED,
        _LIVE_EVIDENCE,
        msg("Definition of Done incomplete: no per-adapter evidence manifest or SBOM."),
    ),
    "nuclei": MaturityRecord(
        "nuclei",
        Maturity.LIVE_TESTED,
        _LIVE_EVIDENCE,
        msg("Definition of Done incomplete: no per-adapter evidence manifest or SBOM."),
    ),
    "katana": MaturityRecord(
        "katana",
        Maturity.LIVE_TESTED,
        _LIVE_EVIDENCE,
        msg("Definition of Done incomplete: no per-adapter evidence manifest or SBOM."),
    ),
    "dalfox": MaturityRecord(
        "dalfox",
        Maturity.LIVE_TESTED,
        _LIVE_EVIDENCE,
        msg("Definition of Done incomplete: no per-adapter evidence manifest or SBOM."),
    ),
    "dirsearch": MaturityRecord(
        "dirsearch",
        Maturity.LIVE_TESTED,
        _LIVE_EVIDENCE,
        msg("Definition of Done incomplete: no per-adapter evidence manifest or SBOM."),
    ),
    "commix": MaturityRecord(
        "commix",
        Maturity.LIVE_TESTED,
        _LIVE_EVIDENCE,
        msg("Definition of Done incomplete: no per-adapter evidence manifest or SBOM."),
    ),
    "arjun": MaturityRecord(
        "arjun",
        Maturity.LIVE_TESTED,
        _LIVE_EVIDENCE,
        msg("Definition of Done incomplete: no per-adapter evidence manifest or SBOM."),
    ),
    "xsstrike": MaturityRecord(
        "xsstrike",
        Maturity.LIVE_TESTED,
        _LIVE_EVIDENCE,
        msg("Definition of Done incomplete: no per-adapter evidence manifest or SBOM."),
    ),
    "wapiti": MaturityRecord(
        "wapiti",
        Maturity.LIVE_TESTED,
        _LIVE_EVIDENCE,
        msg("Definition of Done incomplete: no per-adapter evidence manifest or SBOM."),
    ),
    "wpscan": MaturityRecord(
        "wpscan",
        Maturity.ADAPTER_READY,
        "tests/unit/test_wpscan_adapter.py",
        msg(
            "Parser exercised only on a synthetic, format-faithful WPScan JSON report; "
            "promotion to offline-tested needs recorded real WPScan output, and "
            "live-tested needs an authorized WordPress lab (and a WPScan API token via "
            "the environment secret)."
        ),
    ),
    "ssrfmap": MaturityRecord(
        "ssrfmap",
        Maturity.ADAPTER_READY,
        "tests/unit/test_ssrfmap_adapter.py",
        msg(
            "Parser exercised only on synthetic, format-faithful SSRFmap output (the ANSI-green "
            "success markers from SSRFmap source); promotion to offline-tested needs recorded "
            "real SSRFmap output, and live-tested needs an authorized SSRF lab target."
        ),
    ),
    "kiterunner": MaturityRecord(
        "kiterunner",
        Maturity.ADAPTER_READY,
        "tests/unit/test_kiterunner_adapter.py",
        msg(
            "Parser exercised only on synthetic, format-faithful kiterunner output (the "
            "AppendBytes result grammar from kiterunner source); a governed default route "
            "wordlist is shipped in-repo, so offline-tested needs recorded real output and "
            "live-tested needs an authorized web lab target."
        ),
    ),
    "crlfuzz": MaturityRecord(
        "crlfuzz",
        Maturity.ADAPTER_READY,
        "tests/unit/test_crlfuzz_adapter.py",
        msg(
            "Parser exercised only on synthetic, format-faithful crlfuzz output "
            "(the '[VLN] <url>' marker from crlfuzz v1.4.1 source); promotion to "
            "offline-tested needs recorded real crlfuzz output, and live-tested needs "
            "an authorized CRLF-injection lab target."
        ),
    ),
    "ghauri": MaturityRecord(
        "ghauri",
        Maturity.ADAPTER_READY,
        "tests/unit/test_ghauri_adapter.py",
        msg(
            "Parser exercised only on synthetic, format-faithful ghauri console output "
            "(grammar taken from ghauri 1.4.3 source); promotion to offline-tested needs "
            "recorded real ghauri output, and live-tested needs an authorized SQL-injection "
            "lab target."
        ),
    ),
    "subfinder": MaturityRecord(
        "subfinder",
        Maturity.ADAPTER_READY,
        "tests/unit/test_subfinder_adapter.py",
        msg(
            "Parser exercised only on synthetic, format-faithful subfinder JSON-line and "
            "bare-host output; promotion to offline-tested needs recorded real subfinder "
            "output, and live-tested needs an authorized domain and passive-source egress."
        ),
    ),
    "theharvester": MaturityRecord(
        "theharvester",
        Maturity.ADAPTER_READY,
        "tests/unit/test_theharvester_adapter.py",
        msg(
            "Parser exercised only on synthetic, format-faithful theHarvester report "
            "output; promotion to offline-tested needs recorded real theHarvester output, "
            "and live-tested needs an authorized domain and passive-source egress."
        ),
    ),
    "dnsx": MaturityRecord(
        "dnsx",
        Maturity.ADAPTER_READY,
        "tests/unit/test_dnsx_adapter.py",
        msg(
            "Parser exercised only on synthetic, format-faithful dnsx JSON-line and plain "
            "output; promotion to offline-tested needs recorded real dnsx output, and "
            "live-tested needs an authorized host and resolver egress in a lab."
        ),
    ),
    "naabu": MaturityRecord(
        "naabu",
        Maturity.ADAPTER_READY,
        "tests/unit/test_naabu_adapter.py",
        msg(
            "Parser exercised only on synthetic, format-faithful naabu JSON-line and "
            "host:port output; promotion to offline-tested needs recorded real naabu "
            "output, and live-tested needs an authorized host in an isolated lab."
        ),
    ),
    "amass": MaturityRecord(
        "amass",
        Maturity.ADAPTER_READY,
        "tests/unit/test_amass_adapter.py",
        msg(
            "Parser exercised only on synthetic, format-faithful amass JSON-line and "
            "bare-host output; promotion to offline-tested needs recorded real amass "
            "output, and live-tested needs an authorized domain and passive-source egress."
        ),
    ),
    "openvas": MaturityRecord(
        "openvas",
        Maturity.OFFLINE_TESTED,
        "tests/unit/test_openvas_api_engine.py",
        msg(
            "Real openvasd REST engine (create/start/poll/results lifecycle, X-API-KEY "
            "auth), parser exercised on the upstream OpenAPI spec's own recorded result "
            "payloads (greenbone/openvas-scanner rust/api); live-tested needs a real "
            "Greenbone GVM stack and NVT feed in an authorized lab (TOOLS-3/QA-3)."
        ),
    ),
    "zap": MaturityRecord(
        "zap",
        Maturity.LIVE_TESTED,
        "docs/verify/2026-12-28-api-zap-olympus/olympus-zap-result.json",
        msg(
            "Real OWASP ZAP daemon engine run end to end (spider + bounded active scan, "
            "alert->Finding mapping); a signed live result is committed under docs/verify "
            "and pinned by tests. Definition of Done incomplete: no per-adapter SBOM."
        ),
    ),
}


def record_for(name: str) -> MaturityRecord:
    """Return the declared record for ``name``, defaulting to catalog-only."""
    declared = DECLARED.get(name)
    if declared is not None:
        return declared
    return MaturityRecord(
        name,
        Maturity.CATALOG_ONLY,
        "",
        msg("No native execution adapter in olympus.themis.registry."),
    )


def _repository_root() -> Path:
    """Return the checkout root, or ``None``-ish when running from a wheel.

    The evidence files are repository artifacts, not packaged data. When Olympus
    runs from an installed wheel they are simply absent, and evidence existence
    is then unverifiable rather than false — see :func:`verify_declarations`.
    """
    return Path(__file__).resolve().parents[3]


def evidence_is_present(record: MaturityRecord) -> bool | None:
    """Return whether the evidence file exists, or ``None`` outside a checkout."""
    if not record.evidence:
        return None
    root = _repository_root()
    if not (root / "pyproject.toml").exists():
        return None  # installed wheel: nothing to check against
    return (root / record.evidence).exists()


def parser_test_is_present(name: str) -> bool | None:
    """Return whether a parser test exists for ``name``, or ``None`` off-checkout.

    ``offline-tested`` means "a regression in this parser fails the build", so
    the claim is only worth making if such a test is really there. The project
    convention is one ``test_<scanner>_parser*`` function per adapter, which is
    cheap to verify and hard to satisfy by accident. The whole unit suite is
    scanned, so adapters can be grouped by family without the check pinning
    them all to one module.
    """
    root = _repository_root()
    tests = root / _TEST_ROOT
    if not (root / "pyproject.toml").exists() or not tests.is_dir():
        return None
    needle = f"def test_{name}_parser"
    return any(needle in module.read_text(encoding="utf-8") for module in tests.glob("test_*.py"))


def verify_declarations() -> list[str]:
    """Return every declared claim the repository cannot back up.

    This is the guard that keeps the ladder honest. It checks that:

    * a declaration exists only for a catalogued scanner;
    * anything above ``catalog-only`` really has a registered adapter;
    * anything above ``catalog-only`` cites evidence, and that the cited file
      exists when we are running from a checkout;
    * nothing claims ``production-ready`` while the Definition of Done is open.

    An empty list means the catalogue promises exactly what it can execute.
    """
    from olympus.themis.api_engines.registry import api_engine_names

    problems: list[str] = []
    catalogued = {spec.name for spec in REGISTRY}
    # A real execution path is either a subprocess adapter or an implemented API
    # engine; both count as a "native adapter" for the honesty ladder.
    adapters = set(implemented()) | set(api_engine_names())

    for name, record in sorted(DECLARED.items()):
        if name not in catalogued:
            problems.append(f"{name}: declared but absent from the scanner catalogue")
            continue
        if record.stage is Maturity.CATALOG_ONLY:
            problems.append(f"{name}: declared catalog-only; leave it out of DECLARED instead")
            continue
        if name not in adapters:
            problems.append(f"{name}: declared {record.stage.value} but has no native adapter")
        if not record.evidence:
            problems.append(f"{name}: declared {record.stage.value} without evidence")
        elif evidence_is_present(record) is False:
            problems.append(f"{name}: evidence {record.evidence} does not exist in the repository")
        if (
            at_least(record.stage, Maturity.OFFLINE_TESTED)
            and parser_test_is_present(name) is False
        ):
            problems.append(
                f"{name}: declared {record.stage.value} but "
                f"{_OFFLINE_EVIDENCE} has no test_{name}_parser* function"
            )
        if record.stage is Maturity.PRODUCTION_READY and record.blocker:
            problems.append(f"{name}: declared production-ready while still recording a blocker")

    # An adapter that exists but is not declared would silently read as
    # catalog-only, understating the project rather than overstating it — still
    # a drift, and still worth failing on.
    for name in sorted(adapters - set(DECLARED)):
        problems.append(f"{name}: has a native adapter but no maturity declaration")

    return problems


def summary() -> dict[str, int]:
    """Return how many catalogued integrations sit at each stage."""
    counts = dict.fromkeys((stage.value for stage in LADDER), 0)
    for spec in REGISTRY:
        counts[record_for(spec.name).stage.value] += 1
    return counts


def names_by_stage() -> dict[Maturity, list[str]]:
    """Return the catalogued scanner names at each stage, sorted deterministically.

    Derived from the registry and the declared ledger so the mapping cannot
    drift from the code; names are sorted so the output is reproducible.
    """
    grouped: dict[Maturity, list[str]] = {stage: [] for stage in LADDER}
    for spec in REGISTRY:
        grouped[record_for(spec.name).stage].append(spec.name)
    for stage in grouped:
        grouped[stage].sort()
    return grouped


#: Markers delimiting the generated maturity-status block in
#: ``docs/scanner-maturity.md``. The prose around them is hand-written; only the
#: block between them is rendered from the ledger, exactly as the scanner matrix
#: is generated wholesale by :mod:`olympus.integrations.matrix`.
STATUS_BLOCK_BEGIN = "<!-- GENERATED:maturity-status START -->"
STATUS_BLOCK_END = "<!-- GENERATED:maturity-status END -->"

#: Width the stage name is padded to before its count, chosen so the longest
#: stage (`production-ready`) still leaves one separating space.
_STAGE_WIDTH = 17


def render_status_block() -> str:
    """Return the fenced ``text`` block of per-stage counts and names.

    This is the single source of truth for the "Lo stato oggi" table in
    ``docs/scanner-maturity.md``: counts come from :func:`summary` and the names
    from :func:`names_by_stage`, so a stale table cannot survive the drift gate
    (``olympus themis maturity --check``). The block is deterministic.
    """
    counts = summary()
    grouped = names_by_stage()
    lines = ["```text"]
    for stage in LADDER:
        row = f"{stage.value:<{_STAGE_WIDTH}}{counts[stage.value]:>2}"
        names = grouped[stage]
        if names:
            row += "   " + ", ".join(names)
        lines.append(row)
    lines.append("```")
    return "\n".join(lines)


def render_status_section() -> str:
    """Return the full marker-delimited block written into the doc."""
    return f"{STATUS_BLOCK_BEGIN}\n{render_status_block()}\n{STATUS_BLOCK_END}"
