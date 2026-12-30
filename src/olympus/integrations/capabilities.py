"""Runtime capability inventory for the Themis professional control plane.

The catalogue deliberately separates four facts that older Olympus releases
collapsed into a single "scanner present" claim:

* catalogued: Olympus knows the engine and its deployment contract;
* adapted: Olympus owns an execution/parser adapter for the engine;
* available: the executable or API configuration is present;
* ready: adapted and available, therefore eligible for a live job.

A fifth fact travels alongside these and answers a different question:
``maturity`` (see :mod:`olympus.integrations.maturity`) says how far *the
project* has validated the integration — catalogue entry, registered adapter,
parser proven against recorded output, run against a real engine, or fully
production-ready. Readiness is about this host; maturity is about the code, and
an engine can be ready here while the project has never run it live.

No network request is made while building the inventory.  API-backed engines
are considered configured only when their endpoint and secret environment
variables are both present; connectivity is a separate, explicit health check.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from enum import StrEnum

from olympus.core.i18n import msg
from olympus.integrations.maturity import LADDER, Maturity, at_least, record_for
from olympus.integrations.scanners import REGISTRY, ScannerSpec
from olympus.themis.api_engines.registry import api_engine_names
from olympus.themis.plugins import EntryPointLoader, discover_adapters, load_plugin_allowlist
from olympus.themis.registry import implemented
from olympus.themis.runner import which


class CapabilityState(StrEnum):
    """Operational readiness of one scanner integration."""

    READY = "ready"
    ADAPTER_MISSING = "adapter-missing"
    DEPENDENCY_MISSING = "dependency-missing"
    CONFIGURATION_MISSING = "configuration-missing"


API_CONFIGURATION: dict[str, tuple[str, str]] = {
    "zap": ("THEMIS_ZAP_URL", "THEMIS_ZAP_API_KEY"),
    "openvas": ("THEMIS_OPENVAS_URL", "THEMIS_OPENVAS_API_KEY"),
    "nessus": ("THEMIS_NESSUS_URL", "THEMIS_NESSUS_TOKEN"),
    "burp": ("THEMIS_BURP_URL", "THEMIS_BURP_API_KEY"),
    "acunetix": ("THEMIS_ACUNETIX_URL", "THEMIS_ACUNETIX_API_KEY"),
}


def is_configured(env: dict[str, str], name: str) -> bool:
    """True when a canonical ``THEMIS_*`` var, or its legacy ``AEGIS_*`` name, is set."""
    if env.get(name, "").strip():
        return True
    if name.startswith("THEMIS_"):
        legacy = "AEGIS_" + name[len("THEMIS_") :]
        return bool(env.get(legacy, "").strip())
    return False


@dataclass(frozen=True)
class Capability:
    """One honest, machine-readable Themis capability record."""

    name: str
    category: str
    purpose: str
    kind: str
    licence: str
    adapted: bool
    available: bool
    state: CapabilityState
    missing: tuple[str, ...] = ()
    maturity: Maturity = Maturity.CATALOG_ONLY
    #: Repository path backing the maturity claim; ``None`` for catalog-only.
    evidence: str | None = None
    #: What stands between this integration and the next rung of the ladder.
    blocker: str | None = None
    #: Installed distribution provenance for optional plugins.
    distribution: str | None = None
    version: str | None = None

    @property
    def ready(self) -> bool:
        return self.state is CapabilityState.READY

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "category": self.category,
            "purpose": self.purpose,
            "kind": self.kind,
            "licence": self.licence,
            "adapted": self.adapted,
            "available": self.available,
            "ready": self.ready,
            "state": self.state.value,
            "missing": list(self.missing),
            "maturity": self.maturity.value,
            "evidence": self.evidence,
            "blocker": self.blocker,
            "distribution": self.distribution,
            "version": self.version,
        }


def inspect(spec: ScannerSpec, environment: dict[str, str] | None = None) -> Capability:
    """Inspect one engine without importing or contacting it."""
    env = environment if environment is not None else dict(os.environ)
    # An engine is "adapted" when Olympus owns a real execution path for it: a
    # subprocess adapter in the Themis registry, or an implemented API/daemon
    # engine. Configuration alone never counts as an adapter.
    adapted = spec.name in set(implemented()) or spec.name in set(api_engine_names())
    missing: tuple[str, ...] = ()

    if spec.binary is not None:
        available = spec.available()
        if not adapted:
            state = CapabilityState.ADAPTER_MISSING
            missing = ("olympus-adapter",)
        elif not available:
            state = CapabilityState.DEPENDENCY_MISSING
            missing = (spec.binary,)
        else:
            state = CapabilityState.READY
    else:
        required = API_CONFIGURATION.get(spec.name, ())
        missing = tuple(name for name in required if not is_configured(env, name))
        available = bool(required) and not missing
        # An API engine is executable only when it is both implemented (adapted)
        # and configured; configuration alone must never make it appear ready.
        if not adapted:
            state = CapabilityState.ADAPTER_MISSING
            missing = ("olympus-adapter", *missing)
        elif missing:
            state = CapabilityState.CONFIGURATION_MISSING
        else:
            state = CapabilityState.READY

    declared = record_for(spec.name)
    return Capability(
        name=spec.name,
        category=spec.category,
        purpose=spec.purpose,
        kind=spec.kind,
        licence=spec.licence,
        adapted=adapted,
        available=available,
        state=state,
        missing=missing,
        maturity=declared.stage,
        evidence=declared.evidence or None,
        blocker=declared.blocker or None,
    )


def inventory(
    environment: dict[str, str] | None = None,
    *,
    plugin_loader: EntryPointLoader | None = None,
) -> list[Capability]:
    """Return catalogued capabilities and explicitly allowlisted local plugins."""
    env = environment if environment is not None else dict(os.environ)
    capabilities = [inspect(spec, env) for spec in sorted(REGISTRY, key=lambda item: item.name)]
    discovery = discover_adapters(
        load_plugin_allowlist(env),
        loader=plugin_loader,
        reserved_names=frozenset(implemented()),
    )
    for name, adapter in discovery.adapters.items():
        available = which(adapter.binary) is not None
        metadata = discovery.metadata[name]
        capabilities.append(
            Capability(
                name=name,
                category="third-party plugin",
                purpose=msg("Allowlisted third-party scanner adapter."),
                kind="external-plugin",
                licence="unspecified",
                adapted=True,
                available=available,
                state=CapabilityState.READY if available else CapabilityState.DEPENDENCY_MISSING,
                missing=() if available else (adapter.binary,),
                maturity=Maturity.CATALOG_ONLY,
                evidence=None,
                blocker=msg(
                    "Allowlisted plugin has no Olympus validation evidence; host readiness "
                    "does not imply production readiness."
                ),
                distribution=metadata.distribution,
                version=metadata.version,
            )
        )
    return sorted(capabilities, key=lambda item: item.name)


def count_at_least(minimum: Maturity, environment: dict[str, str] | None = None) -> int:
    """Return how many integrations reach ``minimum`` on the maturity ladder."""
    return sum(at_least(item.maturity, minimum) for item in inventory(environment))


def inventory_document(
    environment: dict[str, str] | None = None,
    *,
    plugin_loader: EntryPointLoader | None = None,
) -> dict[str, object]:
    """Return a versioned document suitable for CLI, API and CI readiness gates.

    Schema ``1.2.0`` includes distribution/version provenance for allowlisted
    plugins. Those plugins remain catalog-only until separately validated.
    """
    capabilities = inventory(environment, plugin_loader=plugin_loader)
    histogram = dict.fromkeys((stage.value for stage in LADDER), 0)
    for item in capabilities:
        histogram[item.maturity.value] += 1
    return {
        "schema_name": "olympus.themis-capability-inventory",
        "schema_version": "1.2.0",
        "catalogued": len(capabilities),
        "adapted": sum(item.adapted for item in capabilities),
        "available": sum(item.available for item in capabilities),
        "ready": sum(item.ready for item in capabilities),
        "maturity": histogram,
        "capabilities": [item.to_dict() for item in capabilities],
    }
