"""Strict request and versioned result contracts for Themis native execution."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SerializerFunctionWrapHandler,
    model_serializer,
    model_validator,
)

from olympus.core.execution import Cancellation, NeverCancelled, redact_url
from olympus.core.models import Asset, Finding
from olympus.themis.runner import TerminationReport
from olympus.themis.states import ExecutionState

MAX_RAW_EVIDENCE = 200_000
DEFAULT_MAX_PROCESS_OUTPUT_BYTES = 5_000_000
DEFAULT_MAX_FINDINGS = 10_000


@dataclass(frozen=True)
class ScanRequest:
    """A single validated request to run one scanner against one target."""

    scanner: str
    target: str
    target_kind: str = "host"
    allowed: tuple[str, ...] = ()
    allowed_domains: tuple[str, ...] = ()
    allowed_cidrs: tuple[str, ...] = ()
    required_cidrs: tuple[str, ...] = ()
    resolved_addresses: tuple[str, ...] = ()
    timeout_seconds: float = 300.0
    deadline_seconds: float = 600.0
    max_output_bytes: int = DEFAULT_MAX_PROCESS_OUTPUT_BYTES
    max_findings: int = DEFAULT_MAX_FINDINGS
    authorized: bool = False
    live_enabled: bool = False
    simulate: bool = False
    #: A profile declared by the engine manifest; ``None`` is the default run.
    engine_profile: str | None = None
    #: Absolute path to a materialized input file for a request-file engine (one
    #: whose adapter sets ``uses_request_file``, e.g. a raw HTTP request for an
    #: SSRF tool). It is filled in by the runner just before ``build_argv`` from
    #: the adapter's ``build_request_file`` output; callers leave it ``None``.
    request_file: str | None = None
    cancellation: Cancellation = field(default_factory=NeverCancelled, repr=False, compare=False)

    def __post_init__(self) -> None:
        if re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", self.scanner) is None:
            raise ValueError("scanner must contain 1-64 lowercase letters, digits, or hyphens")
        if (
            self.engine_profile is not None
            and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", self.engine_profile) is None
        ):
            raise ValueError("engine_profile must be 1-32 lowercase letters, digits, or hyphens")
        if self.target_kind not in {"host", "domain", "url"}:
            raise ValueError("target_kind must be host, domain, or url")
        if not 1 <= len(self.target) <= 2_048 or any(
            character in self.target for character in "\r\n\x00"
        ):
            raise ValueError("target must contain 1-2048 characters without CR/LF/NUL")
        if (
            len(self.allowed) > 1_024
            or len(self.allowed_domains) > 1_024
            or len(self.allowed_cidrs) > 1_024
            or len(self.required_cidrs) > 1_024
        ):
            raise ValueError("scope lists must each contain at most 1024 entries")
        if not 0.05 <= self.timeout_seconds <= 3_600:
            raise ValueError("timeout_seconds must be between 0.05 and 3600")
        if not 0.05 <= self.deadline_seconds <= 86_400:
            raise ValueError("deadline_seconds must be between 0.05 and 86400")
        if not 1 <= self.max_output_bytes <= 100_000_000:
            raise ValueError("max_output_bytes must be between 1 and 100000000")
        if not 1 <= self.max_findings <= 100_000:
            raise ValueError("max_findings must be between 1 and 100000")
        if self.request_file is not None and (
            not self.request_file.startswith("/")
            or not 1 <= len(self.request_file) <= 4_096
            or any(character in self.request_file for character in "\r\n\x00")
        ):
            raise ValueError("request_file must be an absolute path of 1-4096 chars, no CR/LF/NUL")


@dataclass(frozen=True)
class Dependency:
    """What a scanner needs to run for real (shown on UNAVAILABLE)."""

    executable: str | None
    install: str
    version_expected: str
    diagnostic: str

    def to_dict(self) -> dict[str, object]:
        return {
            "executable": self.executable,
            "install": self.install,
            "version_expected": self.version_expected,
            "diagnostic": self.diagnostic,
        }


class ThemisResultDocument(BaseModel):
    """Persistable output consumed by CLI, API, workers, databases and reports."""

    model_config = ConfigDict(extra="forbid")

    schema_name: Literal["olympus.themis-result"] = "olympus.themis-result"
    # 1.2.0 adds optional authorization provenance. Results produced outside a
    # durable job remain valid with both fields unset; a manifest digest can
    # never appear without the canonical job that consumed it.
    # 1.3.0 adds ``partial``/``partial_reason`` and is emitted ONLY for a partial
    # result: every other document stays 1.2.0 with no new keys, so readers that
    # predate 1.3.0 (``extra="forbid"``) keep working. This model reads both.
    schema_version: Literal["1.2.0", "1.3.0"] = "1.2.0"
    job_id: str | None = Field(default=None, pattern=r"^THEMIS-[A-F0-9]{32}$")
    manifest_sha256: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    scanner: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,63}$")
    state: ExecutionState
    real_execution: bool
    target: str = Field(min_length=1, max_length=2_048)
    resolved_addresses: list[str] = Field(default_factory=list, max_length=256)
    version: str | None = Field(default=None, max_length=500)
    finding_count: int = Field(ge=0, le=100_000)
    asset_count: int = Field(ge=0, le=100_000)
    findings: list[Finding] = Field(default_factory=list, max_length=100_000)
    assets: list[Asset] = Field(default_factory=list, max_length=100_000)
    raw_evidence: str = Field(default="", max_length=MAX_RAW_EVIDENCE)
    raw_evidence_sha256: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    error: str | None = Field(default=None, max_length=2_000)
    dependency: dict[str, object] | None = None
    exit_code: int | None = None
    #: Structured reason the scanner process ended: timeout, cancellation,
    #: output budget, a kernel-enforced resource limit, or a clean exit.
    termination: dict[str, object] | None = None
    duration_seconds: float = Field(ge=0, le=86_400)
    #: The engine ran but covered less than requested (schema 1.3.0 only).
    partial: bool = False
    partial_reason: str | None = Field(default=None, max_length=1_000)

    @model_serializer(mode="wrap")
    def _omit_partial_before_1_3(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        data: dict[str, Any] = handler(self)
        if self.schema_version == "1.2.0":
            data.pop("partial", None)
            data.pop("partial_reason", None)
        return data

    @model_validator(mode="after")
    def _consistent_partial(self) -> ThemisResultDocument:
        if self.schema_version == "1.2.0" and (self.partial or self.partial_reason is not None):
            raise ValueError("schema 1.2.0 cannot carry partial coverage; it is a 1.3.0 field")
        if self.partial and self.state is not ExecutionState.LIVE:
            raise ValueError("only a live result can be partial")
        if self.partial and not self.partial_reason:
            raise ValueError("a partial result must say why (partial_reason)")
        if not self.partial and self.partial_reason is not None:
            raise ValueError("partial_reason requires partial=true")
        return self

    @model_validator(mode="after")
    def _consistent_state(self) -> ThemisResultDocument:
        if self.finding_count != len(self.findings) or self.asset_count != len(self.assets):
            raise ValueError("result counters must match nested contracts")
        if self.real_execution != (self.state is ExecutionState.LIVE):
            raise ValueError("real_execution must be true only for live results")
        if self.state not in {ExecutionState.LIVE, ExecutionState.SIMULATION} and (
            self.findings or self.assets
        ):
            raise ValueError("non-live/non-simulation states must not carry assets or findings")
        if self.manifest_sha256 is not None and self.job_id is None:
            raise ValueError("manifest_sha256 requires a job_id")
        return self


@dataclass(frozen=True)
class OutputDigests:
    """SHA-256 and size of the engine's RAW stdout/stderr (before any redaction).

    Hashing the raw bytes lets a later reader prove which output a result came from
    without the output (which may hold secrets) travelling with the evidence.
    """

    stdout_sha256: str
    stderr_sha256: str
    stdout_bytes: int
    stderr_bytes: int

    @classmethod
    def of(cls, stdout: str, stderr: str) -> OutputDigests:
        out, err = stdout.encode("utf-8", "replace"), stderr.encode("utf-8", "replace")
        return cls(
            hashlib.sha256(out).hexdigest(), hashlib.sha256(err).hexdigest(), len(out), len(err)
        )


@dataclass(frozen=True)
class ScanResult:
    """The domain outcome of one scanner invocation."""

    scanner: str
    state: ExecutionState
    target: str
    job_id: str | None = None
    manifest_sha256: str | None = None
    resolved_addresses: tuple[str, ...] = ()
    version: str | None = None
    findings: list[Finding] = field(default_factory=list)
    assets: list[Asset] = field(default_factory=list)
    raw_evidence: str = ""
    error: str | None = None
    dependency: Dependency | None = None
    exit_code: int | None = None
    termination: TerminationReport | None = None
    duration_seconds: float = 0.0
    #: True when the engine ran but covered less than requested. A partial live
    #: result exits 5, never 0 or 1. Serialised as ``ThemisResultDocument`` 1.3.0.
    partial: bool = False
    partial_reason: str | None = None
    #: The command line that was run, already redacted. Empty when nothing was started.
    argv: tuple[str, ...] = ()
    #: Digests of the raw engine output; ``None`` when no process produced any.
    output_digests: OutputDigests | None = None

    def __post_init__(self) -> None:
        if self.partial and self.state is not ExecutionState.LIVE:
            raise ValueError("only a live result can be partial")
        if self.partial and not self.partial_reason:
            raise ValueError("a partial result must say why coverage was lost")
        if not self.partial and self.partial_reason is not None:
            raise ValueError("partial_reason requires partial=True")
        if self.job_id is not None and re.fullmatch(r"THEMIS-[A-F0-9]{32}", self.job_id) is None:
            raise ValueError("job_id must be a canonical Themis job id")
        if self.manifest_sha256 is not None:
            if self.job_id is None:
                raise ValueError("manifest_sha256 requires a job_id")
            if re.fullmatch(r"[a-f0-9]{64}", self.manifest_sha256) is None:
                raise ValueError("manifest_sha256 must be a lowercase SHA-256 digest")

    def to_document(self) -> ThemisResultDocument:
        """Validate and return the canonical versioned result document."""
        evidence = self.raw_evidence[:MAX_RAW_EVIDENCE]
        evidence_digest = hashlib.sha256(evidence.encode()).hexdigest() if evidence else None
        return ThemisResultDocument(
            schema_version="1.3.0" if self.partial else "1.2.0",
            partial=self.partial,
            partial_reason=self.partial_reason,
            job_id=self.job_id,
            manifest_sha256=self.manifest_sha256,
            scanner=self.scanner,
            state=self.state,
            real_execution=self.state is ExecutionState.LIVE,
            target=redact_url(self.target),
            resolved_addresses=list(self.resolved_addresses),
            version=self.version[:500] if self.version else None,
            finding_count=len(self.findings),
            asset_count=len(self.assets),
            findings=self.findings,
            assets=self.assets,
            raw_evidence=evidence,
            raw_evidence_sha256=evidence_digest,
            error=self.error[:2_000] if self.error else None,
            dependency=self.dependency.to_dict() if self.dependency else None,
            exit_code=self.exit_code,
            termination=self.termination.to_dict() if self.termination else None,
            duration_seconds=round(self.duration_seconds, 3),
        )

    def to_dict(self) -> dict[str, object]:
        """Return the strict JSON-compatible representation."""
        return self.to_document().model_dump(mode="json")
