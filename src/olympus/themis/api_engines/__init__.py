"""API/daemon scanner engines (``distribution = "api"``).

Olympus reaches these engines over HTTP — a running daemon or a hosted product —
instead of spawning a binary, so they do not fit the subprocess
:class:`~olympus.themis.base.ScannerAdapter` contract (``build_argv`` / ``parse``)
and are deliberately *not* registered in the adapter registry: every API engine's
manifest keeps ``adapter = None``.

This package is the parallel execution path for them. It reuses the same
security spine as the subprocess adapters — explicit authorization, defensive
scope/SSRF validation, bounded output, and the shared :class:`ScanResult` /
:class:`~olympus.core.models.Finding` contract — but talks to the engine through
an injected :class:`~olympus.themis.api_engines.ports.HttpTransport` so it is driven in
tests with no network and against a real daemon in a lab.
"""

from __future__ import annotations

from olympus.themis.api_engines.engine import (
    ApiScanEngine,
    confidence_from_label,
    severity_from_label,
)
from olympus.themis.api_engines.ports import (
    ApiEngineError,
    ApiEngineRequest,
    ApiEngineUnavailable,
    HttpResponse,
    HttpTransport,
)
from olympus.themis.api_engines.registry import (
    ApiEngineNotAvailableError,
    api_engine_names,
    get_api_engine,
)
from olympus.themis.api_engines.zap import ZapScanEngine

__all__ = [
    "ApiEngineError",
    "ApiEngineNotAvailableError",
    "ApiEngineRequest",
    "ApiEngineUnavailable",
    "ApiScanEngine",
    "HttpResponse",
    "HttpTransport",
    "ZapScanEngine",
    "api_engine_names",
    "confidence_from_label",
    "get_api_engine",
    "severity_from_label",
]
