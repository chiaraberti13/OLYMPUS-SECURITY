"""Scope-safe execution spine shared by every API/daemon engine.

:meth:`ApiScanEngine.run` is the HTTP analogue of
:meth:`olympus.themis.base.ScannerAdapter.run`: it enforces the same explicit
authorization, defensive scope/SSRF validation, live-enable gate and bounded,
explicitly-stated :class:`ExecutionState` outcome — then delegates the
engine-specific HTTP conversation to :meth:`_scan`. Concrete engines never see an
unvalidated target or an unauthorized request.
"""

from __future__ import annotations

import hashlib
import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import replace

from olympus.core.enums import AssetType, Confidence, Severity, Source
from olympus.core.execution import ExecutionPolicy, redact_text, redact_url
from olympus.core.i18n import msg
from olympus.core.models import Asset, Finding
from olympus.themis.api_engines.ports import (
    ApiEngineError,
    ApiEngineRequest,
    ApiEngineUnavailable,
    HttpTransport,
)
from olympus.themis.base import NotAuthorizedError, ParseError
from olympus.themis.model import MAX_RAW_EVIDENCE, Dependency, ScanResult
from olympus.themis.scope import ensure_allowed, resolve_and_validate, socket_resolver
from olympus.themis.states import ExecutionState

#: ZAP / web-scanner risk labels, lowercased, mapped to the shared severity scale.
_SEVERITY_BY_LABEL = {
    "informational": Severity.INFO,
    "info": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}

#: Scanner confidence labels, lowercased, mapped to the shared confidence scale.
_CONFIDENCE_BY_LABEL = {
    "low": Confidence.LOW,
    "medium": Confidence.MEDIUM,
    "high": Confidence.HIGH,
    "confirmed": Confidence.HIGH,
    "user confirmed": Confidence.HIGH,
}


def severity_from_label(label: str, *, default: Severity = Severity.MEDIUM) -> Severity:
    """Map an engine risk label to :class:`Severity` (unknown → ``default``)."""
    return _SEVERITY_BY_LABEL.get(label.strip().casefold(), default)


def confidence_from_label(label: str) -> Confidence | None:
    """Map an engine confidence label to :class:`Confidence` (unknown → ``None``)."""
    return _CONFIDENCE_BY_LABEL.get(label.strip().casefold())


class ApiScanEngine(ABC):
    """Abstract API/daemon scanner engine with a scope-safe ``run``."""

    #: Lowercase engine name; must equal the manifest engine name.
    name: str = ""

    def __init__(
        self,
        transport: HttpTransport,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._transport = transport
        self._clock = clock
        self._sleep = sleep

    # --- engine-specific hooks -------------------------------------------------

    @abstractmethod
    def detect_version(self, request: ApiEngineRequest, *, timeout: float) -> str:
        """Return the daemon version, or raise :class:`ApiEngineUnavailable`."""

    @abstractmethod
    def _scan(
        self, request: ApiEngineRequest, host: str, *, deadline: Callable[[], float]
    ) -> tuple[list[Finding], str]:
        """Drive the engine and return ``(findings, raw_evidence)`` for a live run."""

    def simulate(self, host: str, request: ApiEngineRequest) -> list[Finding]:
        """Return one clearly-labelled illustrative finding (SIMULATION only)."""
        return [
            Finding(
                asset_id=self.asset_id(host),
                source=Source.THEMIS,
                title=f"[SIMULATION] Example {self.name} finding (not a real scan)",
                description=(
                    "Illustrative output produced only because --simulate was explicitly "
                    "requested. No API engine was contacted."
                ),
                severity=Severity.INFO,
                evidence=[f"engine={self.name}", f"target={redact_url(host)}", "mode=simulation"],
            )
        ]

    # --- shared helpers --------------------------------------------------------

    def asset_id(self, host: str) -> str:
        digest = hashlib.sha256(host.encode()).hexdigest()[:24].upper()
        return f"AST-THEMIS-{digest}"

    def build_asset(self, host: str, request: ApiEngineRequest) -> Asset:
        kind = AssetType.URL if request.target_kind == "url" else AssetType.HOST
        return Asset(
            asset_id=self.asset_id(host),
            asset_type=kind,
            hostname=host,
            ip_addresses=list(request.resolved_addresses),
            source=Source.THEMIS,
            tags=["themis", "api", self.name],
        )

    def add_finding(
        self, findings: list[Finding], finding: Finding, request: ApiEngineRequest
    ) -> None:
        if len(findings) >= request.max_findings:
            raise ParseError(f"engine output exceeds the {request.max_findings} finding limit")
        findings.append(finding)

    def resolve(self, host: str) -> tuple[str, ...]:
        return socket_resolver(host)

    def _dependency(self) -> Dependency:
        return Dependency(
            executable=None,
            install=(
                f"start the {self.name} daemon and set THEMIS_{self.name.upper()}_URL and "
                f"THEMIS_{self.name.upper()}_API_KEY"
            ),
            version_expected="any",
            diagnostic=f"olympus themis api-scan {self.name} --target <url> (reaches the daemon)",
        )

    # --- the scope-safe execution boundary ------------------------------------

    def run(self, request: ApiEngineRequest) -> ScanResult:
        """Execute one API engine with authorization, scope, bounds and explicit states."""
        if request.scanner != self.name:
            raise ValueError(
                f"request scanner {request.scanner!r} does not match engine {self.name!r}"
            )
        if request.simulate:
            host = self._validate_scope(request)
            return ScanResult(
                scanner=self.name,
                state=ExecutionState.SIMULATION,
                target=request.target,
                findings=self.simulate(host, request),
                assets=[self.build_asset(host, request)],
                raw_evidence="simulation mode: no API engine was contacted",
            )

        policy = ExecutionPolicy(
            authorized=request.authorized,
            timeout_seconds=request.timeout_seconds,
            deadline_seconds=request.deadline_seconds,
        )
        try:
            policy.require_authorization(f"Themis {self.name} live scan")
        except PermissionError as exc:
            raise NotAuthorizedError(
                f"a real {self.name} scan requires explicit authorization (--i-am-authorized)"
            ) from exc

        host = self._validate_scope(request)
        policy.check_cancellation(request.cancellation)
        if not request.live_enabled:
            return ScanResult(
                scanner=self.name,
                state=ExecutionState.DISABLED,
                target=request.target,
                error=msg(
                    "live scanning is disabled; set THEMIS_ENABLE_LIVE_SCANS=true for a real "
                    "scan, or pass --simulate explicitly"
                ),
            )

        started = self._clock()

        def remaining() -> float:
            value = request.deadline_seconds - (self._clock() - started)
            if value <= 0:
                raise TimeoutError("Themis overall execution deadline exceeded")
            return value

        try:
            version = self.detect_version(
                request, timeout=min(request.timeout_seconds, remaining())
            )
        except ApiEngineUnavailable as exc:
            return ScanResult(
                scanner=self.name,
                state=ExecutionState.UNAVAILABLE,
                target=request.target,
                dependency=self._dependency(),
                error=f"{self.name} daemon is not reachable: {redact_text(str(exc))}",
                duration_seconds=self._clock() - started,
            )

        policy.check_cancellation(request.cancellation)
        addresses = resolve_and_validate(
            host,
            allowed=request.allowed,
            allowed_cidrs=request.allowed_cidrs,
            required_cidrs=request.required_cidrs,
            resolver=self.resolve,
            progress_check=lambda: policy.check_cancellation(request.cancellation),
        )
        request_with_addresses = replace(request, resolved_addresses=addresses)
        try:
            findings, evidence = self._scan(request_with_addresses, host, deadline=remaining)
        except (ApiEngineError, ParseError, ValueError, TimeoutError) as exc:
            return ScanResult(
                scanner=self.name,
                state=ExecutionState.FAILED,
                target=request.target,
                resolved_addresses=addresses,
                version=version,
                error=redact_text(str(exc))[:2_000],
                duration_seconds=self._clock() - started,
            )
        if len(findings) > request.max_findings:
            return ScanResult(
                scanner=self.name,
                state=ExecutionState.FAILED,
                target=request.target,
                resolved_addresses=addresses,
                version=version,
                error=f"parsed findings exceed the {request.max_findings} finding limit",
                duration_seconds=self._clock() - started,
            )
        return ScanResult(
            scanner=self.name,
            state=ExecutionState.LIVE,
            target=request.target,
            resolved_addresses=addresses,
            version=version,
            findings=findings,
            assets=[self.build_asset(host, request_with_addresses)],
            raw_evidence=redact_text(evidence)[:MAX_RAW_EVIDENCE],
            duration_seconds=self._clock() - started,
        )

    def _validate_scope(self, request: ApiEngineRequest) -> str:
        return ensure_allowed(
            request.target_kind,
            request.target,
            request.allowed,
            request.allowed_domains,
            request.allowed_cidrs,
            legacy_suffixes=False,
        )


__all__ = ["ApiScanEngine", "confidence_from_label", "severity_from_label"]
