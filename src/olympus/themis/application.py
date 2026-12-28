"""Application boundary for scoped, auditable Themis native scanner execution."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from olympus.core.contracts import validate_contract_header
from olympus.core.execution import (
    AuthorizationRequiredError,
    Cancellation,
    ExecutionPolicy,
    NeverCancelled,
    StructuredAuditRecord,
    append_structured_audit,
)
from olympus.core.fileio import atomic_write_text, read_regular_text
from olympus.core.migrations import migrate_document
from olympus.engines.evidence import (
    EvidenceError,
    Signer,
    build_evidence,
    signature_path,
    write_signed,
)
from olympus.themis.base import ScannerAdapter
from olympus.themis.model import (
    DEFAULT_MAX_FINDINGS,
    DEFAULT_MAX_PROCESS_OUTPUT_BYTES,
    ScanRequest,
    ScanResult,
)
from olympus.themis.plugins import resolve_adapter
from olympus.themis.sandbox import require_scanner_isolation
from olympus.themis.scope import OutOfScopeError, SsrfBlockedError, ensure_allowed

DEFAULT_MAX_SCOPE_BYTES = 1_000_000
_JOB_ID_RE = re.compile(r"^THEMIS-[A-F0-9]{32}$")
_MANIFEST_SHA256_RE = re.compile(r"^[a-f0-9]{64}$")


class ThemisScopeError(ValueError):
    """Raised when the scope file is missing, unreadable or breaks its contract."""


class ThemisScope(BaseModel):
    """Exact host/domain/CIDR engagement scope for native Themis scans."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_name: Literal["olympus.themis-scope"] = "olympus.themis-scope"
    schema_version: Literal["1.0.0"] = "1.0.0"
    allowed_hosts: tuple[str, ...] = Field(default=(), max_length=1_024)
    allowed_domains: tuple[str, ...] = Field(default=(), max_length=1_024)
    allowed_cidrs: tuple[str, ...] = Field(default=(), max_length=1_024)

    @field_validator("allowed_hosts", "allowed_domains", "allowed_cidrs")
    @classmethod
    def _strict_entries(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if any(
            not value
            or value != value.strip()
            or len(value) > 253
            or any(character in value for character in "\r\n\x00")
            for value in values
        ):
            raise ValueError("scope entries must be trimmed, bounded, and contain no CR/LF/NUL")
        if len(values) != len({value.casefold() for value in values}):
            raise ValueError("scope entries must be unique")
        return values

    @field_validator("allowed_cidrs")
    @classmethod
    def _longer_cidrs(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if any(len(value) > 64 for value in values):
            raise ValueError("CIDR scope entries must contain at most 64 characters")
        return values

    def nonempty(self) -> ThemisScope:
        if not (self.allowed_hosts or self.allowed_domains or self.allowed_cidrs):
            raise ValueError("Themis scope must authorize at least one host, domain, or CIDR")
        return self


@dataclass(frozen=True)
class ThemisRunRequest:
    scanner: str
    target: str
    target_kind: str
    scope_path: Path
    authorized: bool
    live_enabled: bool
    job_id: str | None = None
    manifest_sha256: str | None = None
    lab_policy_sha256: str | None = None
    lab_activation_signature: str | None = None
    lab_allowed_cidrs: tuple[str, ...] = ()
    simulate: bool = False
    output_path: Path | None = None
    audit_path: Path | None = None
    # ``None`` means "resolve the shared engine default".  Keeping omission
    # distinct from an explicit value lets API/Web/worker use reviewed engine
    # budgets without overriding a deliberate CLI timeout.
    timeout_seconds: float | None = None
    deadline_seconds: float | None = None
    #: One of the profiles the engine manifest declares; ``None`` is the default run.
    engine_profile: str | None = None
    max_scope_bytes: int = DEFAULT_MAX_SCOPE_BYTES
    max_output_bytes: int = DEFAULT_MAX_PROCESS_OUTPUT_BYTES
    max_findings: int = DEFAULT_MAX_FINDINGS
    cancellation: Cancellation = field(default_factory=NeverCancelled, repr=False, compare=False)
    #: Where to write the signed evidence manifest of this run (and ``<path>.sig``).
    evidence_path: Path | None = None
    #: Produces the signature; injected so the private key never lives in this request.
    evidence_signer: Signer | None = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        if self.evidence_path is not None and self.evidence_signer is None:
            raise ValueError(
                "evidence was requested but no signer is configured: unsigned evidence is "
                "never produced, so the run is refused before it starts"
            )
        if self.job_id is not None and _JOB_ID_RE.fullmatch(self.job_id) is None:
            raise ValueError("job_id must be a canonical Themis job id")
        if self.manifest_sha256 is not None:
            if self.job_id is None:
                raise ValueError("manifest_sha256 requires a job_id")
            if _MANIFEST_SHA256_RE.fullmatch(self.manifest_sha256) is None:
                raise ValueError("manifest_sha256 must be a lowercase SHA-256 digest")
        if self.lab_policy_sha256 is not None:
            if _MANIFEST_SHA256_RE.fullmatch(self.lab_policy_sha256) is None:
                raise ValueError("lab_policy_sha256 must be a lowercase SHA-256 digest")
            if not self.lab_allowed_cidrs:
                raise ValueError("lab_policy_sha256 requires declared lab CIDRs")
            if (
                self.lab_activation_signature is None
                or _MANIFEST_SHA256_RE.fullmatch(self.lab_activation_signature) is None
            ):
                raise ValueError("lab_policy_sha256 requires an HMAC-SHA256 activation signature")
            if self.manifest_sha256 is not None or self.job_id is not None:
                raise ValueError("lab and signed-manifest authorization are mutually exclusive")
        elif self.lab_allowed_cidrs or self.lab_activation_signature is not None:
            raise ValueError("lab activation provenance requires lab_policy_sha256")


@dataclass(frozen=True)
class ThemisApplicationService:
    """Apply authorization before scope and dispatch through a real adapter port."""

    adapter_factory: Callable[[str], ScannerAdapter] = field(default=resolve_adapter, repr=False)
    isolation_verifier: Callable[[], None] = field(
        default=require_scanner_isolation, repr=False, compare=False
    )

    def run(self, request: ThemisRunRequest) -> ScanResult:
        from olympus.themis.resources import resolve_engine_runtime_budget

        _validate_path_conflicts(request)
        execution_id = f"themis-{uuid4().hex}"
        try:
            if not request.simulate:
                # Authorization precedes resource inspection just as it precedes
                # scope loading. An unauthorized caller learns nothing about the
                # execution host's sandbox configuration.
                ExecutionPolicy(authorized=request.authorized).require_authorization(
                    f"Themis {request.scanner} live scan"
                )
            if request.live_enabled and not request.simulate:
                self.isolation_verifier()
            scope = load_scope(request.scope_path, max_bytes=request.max_scope_bytes)
            # Static scope validation precedes host-resource disclosure and uses
            # the same canonical gate as every adapter. It performs no DNS I/O.
            ensure_allowed(
                request.target_kind,
                request.target,
                scope.allowed_hosts,
                scope.allowed_domains,
                scope.allowed_cidrs,
                legacy_suffixes=False,
            )
            budget = resolve_engine_runtime_budget(
                request.scanner,
                timeout_seconds=request.timeout_seconds,
                deadline_seconds=request.deadline_seconds,
                enforce_memory=request.live_enabled and not request.simulate,
                engine_profile=request.engine_profile,
            )
            adapter = self.adapter_factory(request.scanner)
            scan_request = ScanRequest(
                scanner=request.scanner,
                target=request.target,
                target_kind=request.target_kind,
                allowed=scope.allowed_hosts,
                allowed_domains=scope.allowed_domains,
                allowed_cidrs=scope.allowed_cidrs,
                required_cidrs=request.lab_allowed_cidrs,
                timeout_seconds=budget.timeout_seconds,
                deadline_seconds=budget.deadline_seconds,
                max_output_bytes=request.max_output_bytes,
                max_findings=request.max_findings,
                authorized=request.authorized,
                live_enabled=request.live_enabled,
                simulate=request.simulate,
                engine_profile=request.engine_profile,
                cancellation=request.cancellation,
            )
            result = adapter.run(scan_request)
            result = replace(
                result,
                job_id=request.job_id,
                manifest_sha256=request.manifest_sha256,
            )
        except AuthorizationRequiredError:
            self._audit(request, execution_id, "refused", {})
            raise
        except (OutOfScopeError, SsrfBlockedError):
            self._audit(request, execution_id, "blocked", {})
            raise
        except BaseException as exc:
            self._audit(request, execution_id, "failed", {"error_type": type(exc).__name__})
            raise
        audit_metadata: dict[str, object] = {
            "scanner": result.scanner,
            "finding_count": len(result.findings),
            "asset_count": len(result.assets),
            "resolved_addresses": list(result.resolved_addresses),
        }
        if request.engine_profile is not None:
            audit_metadata["engine_profile"] = request.engine_profile
        if result.partial:
            audit_metadata["partial_reason"] = result.partial_reason
        if request.evidence_path is not None and request.evidence_signer is not None:
            evidence = build_evidence(
                run_id=execution_id,
                result=result,
                request=scan_request,
                lab_policy_sha256=request.lab_policy_sha256,
            )
            audit_metadata["evidence_sha256"] = write_signed(
                evidence, request.evidence_signer, request.evidence_path
            )
        self._audit(request, execution_id, result.state.value, audit_metadata)
        if request.output_path is not None:
            export_result(result, request.output_path)
        return result

    @staticmethod
    def _audit(
        request: ThemisRunRequest,
        execution_id: str,
        outcome: str,
        metadata: dict[str, object],
    ) -> None:
        if request.audit_path is None:
            return
        provenance: dict[str, object] = dict(metadata)
        if request.job_id is not None:
            provenance["job_id"] = request.job_id
        if request.manifest_sha256 is not None:
            provenance["manifest_sha256"] = request.manifest_sha256
        if request.lab_policy_sha256 is not None:
            provenance["lab_policy_sha256"] = request.lab_policy_sha256
            provenance["lab_activation_signature"] = request.lab_activation_signature
        append_structured_audit(
            request.audit_path,
            StructuredAuditRecord(
                timestamp=datetime.now(UTC).isoformat(),
                execution_id=execution_id,
                action="themis.native-scan",
                outcome=outcome,
                target=request.target,
                metadata=provenance,
            ),
        )


def load_scope(path: Path, *, max_bytes: int = DEFAULT_MAX_SCOPE_BYTES) -> ThemisScope:
    """Load the strict current scope or one unambiguous legacy scope shape."""
    try:
        raw = json.loads(read_regular_text(path, max_bytes=max_bytes, label="Themis scope"))
    except json.JSONDecodeError as exc:
        raise ThemisScopeError(
            f"invalid Themis scope JSON: {exc.msg} (line {exc.lineno}, column {exc.colno})"
        ) from exc
    except FileNotFoundError as exc:
        raise ThemisScopeError(f"Themis scope file not found: {path}") from exc
    except (OSError, ValueError) as exc:
        raise ThemisScopeError(f"Themis scope file could not be read: {exc}") from exc
    if not isinstance(raw, dict):
        raise ThemisScopeError("Themis scope must be a JSON object")
    try:
        candidate = migrate_document(
            raw, schema_name="olympus.themis-scope", current_version="1.0.0"
        )
        validate_contract_header(candidate, schema_name="olympus.themis-scope")
    except ValueError as exc:
        raise ThemisScopeError(f"invalid Themis scope: {exc}") from exc
    try:
        return ThemisScope.model_validate(candidate).nonempty()
    except ValidationError as exc:
        raise ThemisScopeError(f"invalid Themis scope: {_scope_problems(exc)}") from exc
    except ValueError as exc:
        raise ThemisScopeError(str(exc)) from exc


def _scope_problems(exc: ValidationError) -> str:
    """Name each wrong field in plain words, in place of Pydantic's error records."""
    problems = []
    for item in exc.errors(include_input=False, include_url=False):
        field_name = str(item["loc"][0]) if item["loc"] else "document"
        if item["type"] == "extra_forbidden":
            problems.append(f"field '{field_name}' is not part of a Themis scope")
        else:
            message = str(item["msg"]).removeprefix("Value error, ")
            problems.append(f"field '{field_name}': {message}")
    return "; ".join(problems)


def export_result(result: ScanResult, output: Path) -> None:
    """Write one validated versioned result with a unique durable replacement."""
    content = result.to_document().model_dump_json(indent=2) + "\n"
    atomic_write_text(output, content, mode=0o600)


def _validate_path_conflicts(request: ThemisRunRequest) -> None:
    scope = request.scope_path.resolve()
    outputs = [
        path.resolve()
        for path in (
            request.output_path,
            request.audit_path,
            request.evidence_path,
            signature_path(request.evidence_path) if request.evidence_path else None,
        )
        if path is not None
    ]
    if len(outputs) != len(set(outputs)):
        raise ValueError("Themis result and audit paths must differ")
    if scope in outputs:
        raise ValueError("Themis output paths must not overwrite the scope input")
    # Evidence is never replaced. Saying so here, and not after the scan, spares the target a
    # run whose record could not be kept.
    if request.evidence_path is not None and any(
        os.path.lexists(path)
        for path in (request.evidence_path, signature_path(request.evidence_path))
    ):
        raise EvidenceError(f"refusing to overwrite existing evidence: {request.evidence_path}")
