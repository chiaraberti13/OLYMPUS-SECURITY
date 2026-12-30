"""Registry of implemented API/daemon engines, gated by the engine manifest.

Separate from the subprocess adapter registry on purpose: API engines are the
``distribution = "api"`` manifests (their ``adapter`` is always ``None``). Only an
engine that both ships an implementation here *and* is declared ``api`` in its
manifest can be constructed, so this path can never be used to run a subprocess
engine, and a declared-but-unimplemented product (OpenVAS, Nessus, Burp,
Acunetix) fails with a clear, honest error instead of a fabricated result.
"""

from __future__ import annotations

from olympus.themis.api_engines.engine import ApiScanEngine
from olympus.themis.api_engines.openvas import OpenvasScanEngine
from olympus.themis.api_engines.ports import HttpTransport
from olympus.themis.api_engines.transport import UrllibTransport
from olympus.themis.api_engines.zap import ZapScanEngine

#: Engine name -> concrete implementation. Grows as API engines are implemented.
_API_ENGINES: dict[str, type[ApiScanEngine]] = {
    "zap": ZapScanEngine,
    "openvas": OpenvasScanEngine,
}


class ApiEngineNotAvailableError(RuntimeError):
    """The engine is a known API product but Olympus ships no implementation yet."""


def api_engine_names() -> list[str]:
    """Return the sorted names of API engines Olympus can actually drive."""
    return sorted(_API_ENGINES)


def _assert_api_distribution(name: str) -> None:
    """Refuse to build an API engine for a manifest that is not ``distribution = api``."""
    from olympus.engines.loader import load_all

    manifests = load_all()
    manifest = manifests.get(name)
    if manifest is None:
        raise ApiEngineNotAvailableError(f"no engine manifest declares {name!r}")
    if manifest.engine.distribution != "api":
        raise ApiEngineNotAvailableError(
            f"engine {name!r} is not an API engine (distribution={manifest.engine.distribution!r})"
        )


def get_api_engine(
    name: str,
    *,
    transport: HttpTransport | None = None,
) -> ApiScanEngine:
    """Instantiate the implemented API engine ``name``, or raise.

    The manifest is consulted so a subprocess engine can never be driven through
    the API path. ``transport`` defaults to the bounded ``urllib`` client.
    """
    engine_class = _API_ENGINES.get(name)
    if engine_class is None:
        from olympus.engines.loader import load_all

        api_declared = sorted(n for n, m in load_all().items() if m.engine.distribution == "api")
        if name in api_declared:
            raise ApiEngineNotAvailableError(
                f"API engine {name!r} is declared but not implemented yet; "
                f"implemented: {api_engine_names()}"
            )
        raise ApiEngineNotAvailableError(
            f"unknown API engine {name!r}; implemented: {api_engine_names()}"
        )
    _assert_api_distribution(name)
    return engine_class(transport if transport is not None else UrllibTransport())


__all__ = ["ApiEngineNotAvailableError", "api_engine_names", "get_api_engine"]
