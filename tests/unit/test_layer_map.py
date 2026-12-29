"""Every module of Olympus has one ring, and imports only point inwards (ADR-013, ``ARCH-2``).

``test_architecture_boundaries`` keeps the ``domain`` packages pure. This gate covers the whole
source tree: a new file is placed by its path, and an import that points outwards, a scanner
framework in the wrong place or a new module that talks to the outside fails the build.
"""

from __future__ import annotations

import pytest

from tests.unit.test_architecture_boundaries import (
    FORBIDDEN_FRAMEWORKS,
    FORBIDDEN_IO,
    SRC,
    _imported_modules,
    _matches,
)

CAPABILITIES = frozenset(
    [
        "apollo",
        "argus",
        "artemis",
        "engagements",
        "findings",
        "helios",
        "hermes",
        "metis",
        "minerva",
        "nemesis",
        "proteus",
        "vulcan",
    ]
)
ORCHESTRATION = frozenset({"ai", "athena", "engines", "integrations", "themis"})

#: Modules that present Olympus to a person or a client, or put the parts together.
_SURFACE_ROOTS = (
    "api_reference",
    "cli",
    "cli_forms",
    "cli_language",
    "cli_reference",
    "cli_tools",
    "restore_drill",
    "schema_catalog",
    "scopes",
    "tui",
    "themis.api",
    "themis.surface_contract",
    "themis.web",
    "themis.web_boundary",
    "themis.web_context",
    "themis.web_language",
    "themis.web_nav",
    "themis.web_text",
    "themis.web_views",
    "integrations.themis_cli",
)

RINGS = ("core", "capability", "orchestration", "surface")

#: The adapters: the only modules, besides the surfaces, that open sockets, processes or
#: databases. Adding one here is a decision a reviewer sees.
ADAPTERS = frozenset(
    {
        "ai.local_runtime",
        "apollo.siem_https",
        "argus.ct",
        "artemis.http",
        "athena.adapters.sqlite",
        "athena.adapters.tools.web_headers",
        "athena.scope",
        "core.addresses",
        "core.diagnostics",
        "core.http",
        "core.lockfile",
        "core.migrations",
        "core.notifications",
        "core.pinning",
        "engagements.store",
        "engines.updates",
        "findings.store",
        "helios.scanner",
        "hermes.scanner",
        "metis.cases",
        "metis.misp_pull",
        "metis.opencti",
        "metis.taxii",
        "themis.api_engines.transport",
        "themis.concurrency",
        "themis.jobs",
        "themis.legacy_vap",
        "themis.runner",
        "themis.runtime",
        "themis.schedules",
        "themis.scope",
        "vulcan.enrichment",
    }
)

#: Libraries that draw output, used on purpose by one module below the surfaces.
_RENDERERS = {"core.output": "rich", "vulcan.pdf": "reportlab"}

#: Imports that point outwards, each with its reason. The list may only shrink.
EXCEPTIONS = {
    ("vulcan.provenance", "themis.model"): (
        "reads saved Themis results through their published contract; nothing is executed"
    ),
}


def _modules() -> dict[str, set[str]]:
    found: dict[str, set[str]] = {}
    for path in SRC.rglob("*.py"):
        parts = path.relative_to(SRC).with_suffix("").parts
        name = ".".join(parts[:-1] if parts[-1] == "__init__" else parts)
        found[name] = {
            item.removeprefix("olympus.") if item.startswith("olympus.") else f"!{item}"
            for item in _imported_modules(path)
        }
    return found


def ring(module: str) -> str:
    """The ring of one module, from its place in the tree."""
    if module.split(".")[-1] == "cli" or any(
        module == root or module.startswith(f"{root}.") for root in _SURFACE_ROOTS
    ):
        return "surface"
    package = module.split(".")[0]
    if package in CAPABILITIES:
        return "capability"
    if package in ORCHESTRATION:
        return "orchestration"
    if package in {"", "core", "locales"}:
        return "core"
    raise AssertionError(f"{module}: a new package needs a ring (see ADR-013)")


MODULES = _modules()


def _external(module: str) -> set[str]:
    return {item[1:] for item in MODULES[module] if item.startswith("!")}


def test_imports_only_point_inwards() -> None:
    outward = {
        (module, target)
        for module, targets in MODULES.items()
        for target in targets
        if not target.startswith("!") and RINGS.index(ring(target)) > RINGS.index(ring(module))
    }
    assert outward == set(EXCEPTIONS), sorted(outward ^ set(EXCEPTIONS))


def test_only_declared_adapters_and_surfaces_do_io() -> None:
    doing_io = {
        module
        for module in MODULES
        if ring(module) != "surface"
        and any(_matches(item, FORBIDDEN_IO) for item in _external(module))
    }
    assert doing_io == ADAPTERS, sorted(doing_io ^ ADAPTERS)


def test_interface_frameworks_stay_in_the_surfaces() -> None:
    wrong = [
        f"{module}: {item}"
        for module in MODULES
        if ring(module) != "surface"
        for item in _external(module)
        if _matches(item, FORBIDDEN_FRAMEWORKS) and item.split(".")[0] != _RENDERERS.get(module)
    ]
    assert not wrong, "\n".join(sorted(wrong))


def test_a_new_package_cannot_be_added_without_a_ring() -> None:
    with pytest.raises(AssertionError, match="needs a ring"):
        ring("newpackage.module")
