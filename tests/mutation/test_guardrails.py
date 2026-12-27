"""Focused mutation tests for security and correctness boundaries."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from olympus.athena.application.coordinator import RunOutcome
from olympus.athena.cli import _exit_code_for
from olympus.athena.domain.assessment import (
    AssessmentState,
    Job,
    JobState,
    TransitionError,
    advance_job,
    derive_terminal_state,
)
from olympus.athena.scope import (
    TargetOutOfScopeError,
    _reject_out_of_scope,
    ensure_target_allowed,
)
from olympus.core.coverage import Coverage, RunStatus, exit_code_for
from olympus.core.enums import Confidence, EpistemicClass, FindingStatus, Severity, Source
from olympus.core.evidence import evidence_from_bytes
from olympus.core.execution import redact_mapping, redact_text, safe_terminal_text
from olympus.core.exit_codes import ExitCode
from olympus.core.finding_lifecycle import (
    FindingTransitionError,
    close_after_retest,
    record_transition,
    transition,
)
from olympus.core.models import EngagementScope, Evidence, Finding, FindingTransition
from olympus.core.risk import RiskClass
from olympus.core.secrets import EnvSecretProvider
from olympus.core.signing import generate_keypair
from olympus.engagements.manifest import (
    EngagementManifest,
    ManifestAuthorizationError,
    ManifestRevocationError,
    ManifestVerificationError,
    SignedEngagementManifest,
)
from olympus.findings.store import (
    FINDINGS_ENCRYPTION_KEY_ENV,
    FindingTransitionStoreError,
    SqliteFindingTransitionStore,
)
from olympus.minerva.custody import (
    AcquisitionProvenance,
    CustodyAction,
    CustodyIntegrityError,
    append_entry,
    verify_entries,
)
from olympus.minerva.provenance import _validate_command_template, _validate_reason_status
from olympus.minerva.vault import (
    _MAGIC,
    _MAX_HEADER_BYTES,
    EVIDENCE_ENCRYPTION_KEY_ENV,
    ProtectedEvidenceError,
    _pack,
    _ProtectedMetadata,
    _unpack,
    load_evidence_encryption_key,
    load_protected_evidence,
    protect_evidence,
)
from olympus.themis.adapters.nmap import NmapAdapter
from olympus.themis.adapters.nuclei import NucleiAdapter
from olympus.themis.api import ApiSettings
from olympus.themis.base import ParseError
from olympus.themis.concurrency import RequestConcurrencyGate
from olympus.themis.identity import (
    MAX_IDENTITY_LIFETIME_DAYS,
    MAX_OVERLAP_SECONDS,
    IdentityError,
    IdentityRegister,
    add_identity,
    rotate_identity,
)
from olympus.themis.jobs import JobState as ThemisJobState
from olympus.themis.jobs import ThemisJobStore
from olympus.themis.legacy_vap import (
    LegacyVapSnapshotError,
    _decision,
    approve_legacy_vap_import,
    create_legacy_vap_conversion_plan,
    create_legacy_vap_snapshot,
    import_legacy_vap_history,
    verify_legacy_vap_snapshot,
)
from olympus.themis.model import ScanRequest
from olympus.themis.oidc import OidcError, OidcVerifier
from olympus.themis.runner import CommandOutput
from olympus.themis.sandbox import (
    SCANNER_RUNTIME_ATTESTATION_SHA256,
    ScannerIsolationStatus,
    _trusted_root_file,
    inspect_scanner_isolation,
)
from olympus.themis.scope import SsrfBlockedError, resolve_and_validate
from olympus.vulcan.correlate import correlate_findings


def test_encrypted_finding_store_mutation_boundaries(tmp_path: Path) -> None:
    key = EnvSecretProvider(environ={FINDINGS_ENCRYPTION_KEY_ENV: "f" * 32})
    store = SqliteFindingTransitionStore(tmp_path / "findings.db", secrets=key)
    transition = FindingTransition(
        finding_id="FND-2026-00001",
        from_status="new",
        to_status="confirmed",
        actor="analyst",
    )
    store.append(transition)
    assert store.history(transition.finding_id) == [transition]
    store.close()

    for environ in ({}, {FINDINGS_ENCRYPTION_KEY_ENV: "x" * 32}):
        reopened = SqliteFindingTransitionStore(
            tmp_path / "findings.db", secrets=EnvSecretProvider(environ=environ)
        )
        with pytest.raises(FindingTransitionStoreError):
            reopened.history(transition.finding_id)
        reopened.close()


def test_protected_evidence_mutation_boundaries(tmp_path: Path) -> None:
    provider = EnvSecretProvider(environ={EVIDENCE_ENCRYPTION_KEY_ENV: "k" * 32})
    assert load_evidence_encryption_key(provider=provider) == "k" * 32
    for invalid in ("", "k" * 31):
        with pytest.raises(ProtectedEvidenceError):
            load_evidence_encryption_key(
                provider=EnvSecretProvider(environ={EVIDENCE_ENCRYPTION_KEY_ENV: invalid})
            )
    # Each tampering must fail closed on *its own* invariant: the message is
    # matched so a mutant that routes an input to the wrong branch (or blanks the
    # diagnostic) is caught, not just one that still raises some error.
    for payload in (b"", b"OLYMPUS-EVIDENCE\x00\x01"):
        with pytest.raises(ProtectedEvidenceError, match="framing"):
            _unpack(payload)

    # Well-framed but tampered payloads exercise the deep validation branches
    # (header-length bounds, metadata parse, content-length, integrity digest).
    content = b"bounded evidence"
    evidence = evidence_from_bytes(content, evidence_type="pcap", uri="file:///x")
    metadata = _ProtectedMetadata(evidence=evidence, content_length=len(content))
    header = metadata.model_dump_json().encode("utf-8")
    valid = _pack(metadata, content)
    assert _unpack(valid) == (metadata, content)  # the untampered frame round-trips
    # a declared header length of 0 is below the allowed minimum
    with pytest.raises(ProtectedEvidenceError, match="metadata length"):
        _unpack(_MAGIC + (0).to_bytes(4, "big") + header + content)
    # a header that fits the bounds (1 byte) but is not the full metadata frame:
    # the length check passes and the metadata parse is what rejects it
    with pytest.raises(ProtectedEvidenceError, match=r"metadata$"):
        _unpack(_MAGIC + (1).to_bytes(4, "big") + header[:1] + header[1:] + content)
    # a header length above the maximum, with a payload long enough to reach the bound
    oversize = _MAX_HEADER_BYTES + 1
    with pytest.raises(ProtectedEvidenceError, match="metadata length"):
        _unpack(_MAGIC + oversize.to_bytes(4, "big") + b"{}" * oversize)
    # correct framing around non-JSON metadata
    garbage = b"not json at all"
    with pytest.raises(ProtectedEvidenceError, match=r"metadata$"):
        _unpack(_MAGIC + len(garbage).to_bytes(4, "big") + garbage + content)
    # declared content_length no longer matches the trailing bytes
    with pytest.raises(ProtectedEvidenceError, match="content length mismatch"):
        _unpack(valid + b"X")
    # same length but different bytes: content_length matches, the digest does not
    tampered_content = b"BOUNDED EVIDENCE"
    assert len(tampered_content) == len(content)
    with pytest.raises(ProtectedEvidenceError, match="digest mismatch"):
        _unpack(_pack(metadata, tampered_content))

    source = tmp_path / "source"
    package = tmp_path / "package"
    source.write_bytes(b"bounded evidence")
    expected = protect_evidence(source, package, evidence_type="pcap", provider=provider)
    actual, content = load_protected_evidence(package, provider=provider)
    assert actual == expected
    assert content == b"bounded evidence"
    wrong = EnvSecretProvider(environ={EVIDENCE_ENCRYPTION_KEY_ENV: "x" * 32})
    with pytest.raises(ProtectedEvidenceError):
        load_protected_evidence(package, provider=wrong)


def test_identity_rotation_requires_bounded_lifetime_and_brief_overlap() -> None:
    register, _ = add_identity(IdentityRegister(), identity_id="operator", scopes=["jobs:read"])
    for overlap, lifetime in (
        (-1, 90),
        (MAX_OVERLAP_SECONDS + 1, 90),
        (0, 0),
        (0, MAX_IDENTITY_LIFETIME_DAYS + 1),
    ):
        with pytest.raises(IdentityError):
            rotate_identity(
                register,
                "operator",
                overlap_seconds=overlap,
                expires_in_days=lifetime,
            )

    rotated, _ = rotate_identity(
        register,
        "operator",
        overlap_seconds=MAX_OVERLAP_SECONDS,
        expires_in_days=1,
    )
    identity = rotated.find("operator")
    assert identity is not None
    assert identity.not_after is not None
    assert identity.previous_valid_until is not None


@pytest.mark.parametrize(
    "template",
    [
        ("",),
        ("x" * 501,),
        ("scanner\rarg",),
        ("scanner\narg",),
        ("scanner\x00arg",),
    ],
)
def test_custody_provenance_rejects_malformed_command_arguments(
    template: tuple[str, ...],
) -> None:
    with pytest.raises(
        ValueError,
        match=r"^command template arguments must be non-empty bounded single-line text$",
    ):
        _validate_command_template(template)


def test_custody_provenance_preserves_command_argument_boundaries() -> None:
    assert _validate_command_template(("X", "x" * 500)) == ("X", "x" * 500)


@pytest.mark.parametrize(
    "template",
    [
        ("https://scanner.test/?token=synthetic-value",),
        ("scanner", "positional", "--token=synthetic-value"),
        ("scanner", "--token", "synthetic-value", "tail"),
        ("scanner", "--token", "synthetic-value"),
        ("scanner", "--token=synthetic=value", "safe"),
        ("scanner", "--token={value"),
        ("scanner", "--token=value}"),
    ],
)
def test_custody_provenance_rejects_secret_bearing_templates(
    template: tuple[str, ...],
) -> None:
    with pytest.raises(
        ValueError,
        match=r"^command template must contain placeholders, not secret values$",
    ):
        _validate_command_template(template)


def test_custody_provenance_accepts_placeholders_and_non_secret_flags() -> None:
    assert _validate_command_template(
        ("scanner", "--token={token}", "--output=result.json", "{target}")
    ) == ("scanner", "--token={token}", "--output=result.json", "{target}")
    assert _validate_command_template(("scanner", "--token", "{token}")) == (
        "scanner",
        "--token",
        "{token}",
    )
    assert _validate_command_template(("scanner", "--token")) == ("scanner", "--token")


@pytest.mark.parametrize(
    "status",
    [RunStatus.PARTIAL, RunStatus.FAILED, RunStatus.CANCELLED],
)
def test_custody_provenance_requires_reason_for_incomplete_status(status: RunStatus) -> None:
    with pytest.raises(
        ValueError,
        match=r"^partial_reason is required for incomplete coverage$",
    ):
        _validate_reason_status(status, None)
    _validate_reason_status(status, "synthetic timeout")


@pytest.mark.parametrize("status", [RunStatus.CLEAN, RunStatus.FINDINGS])
def test_custody_provenance_rejects_reason_for_complete_status(status: RunStatus) -> None:
    _validate_reason_status(status, None)
    with pytest.raises(
        ValueError,
        match=r"^partial_reason is only valid for incomplete coverage$",
    ):
        _validate_reason_status(status, "unexpected reason")


def test_custody_provenance_is_complete_redacted_and_hash_anchored(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        AcquisitionProvenance(
            tool="scanner",
            tool_version="1",
            policy_sha256="a" * 64,
            scope_sha256="b" * 64,
            command_template=("scanner", "--token=raw-secret"),
            coverage_status=RunStatus.PARTIAL,
        )
    provenance = AcquisitionProvenance(
        tool="scanner",
        tool_version="1",
        policy_sha256="a" * 64,
        scope_sha256="b" * 64,
        command_template=("scanner", "--token={token}", "{target}"),
        coverage_status=RunStatus.PARTIAL,
        partial_reason="one authorized target timed out",
    )
    entry = append_entry(
        tmp_path / "custody.json",
        Evidence(evidence_type="scan", uri="file://result.json", sha256="c" * 64),
        CustodyAction.COLLECTED,
        "operator",
        acquisition=provenance,
    )
    altered = entry.model_copy(
        update={"acquisition": provenance.model_copy(update={"tool_version": "2"})}
    )
    with pytest.raises(CustodyIntegrityError, match="hash mismatch"):
        verify_entries([altered], require_acquisition=True)


def test_oidc_verifier_binds_signature_issuer_audience_subject_and_lifetime(
    tmp_path: Path,
) -> None:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    jwk.update({"kid": "guardrail", "alg": "RS256", "use": "sig"})
    jwks = tmp_path / "jwks.json"
    jwks.write_text(json.dumps({"keys": [jwk]}), encoding="utf-8")
    verifier = OidcVerifier(
        issuer="https://issuer.example.test", audience="olympus", jwks_path=jwks
    )
    now = datetime.now(UTC)

    def token(**overrides: object) -> str:
        claims: dict[str, object] = {
            "iss": "https://issuer.example.test",
            "aud": "olympus",
            "sub": "analyst",
            "iat": int(now.timestamp()) - 1,
            "exp": int((now + timedelta(minutes=5)).timestamp()),
        }
        claims.update(overrides)
        return jwt.encode(claims, private_key, algorithm="RS256", headers={"kid": "guardrail"})

    assert verifier.verify(token()) == "analyst"
    for invalid in (
        token(iss="https://other.example.test"),
        token(aud="other"),
        token(sub=""),
        token(exp=int((now + timedelta(hours=2)).timestamp())),
    ):
        with pytest.raises(OidcError):
            verifier.verify(invalid)


def test_scanner_runtime_gate_requires_every_kernel_and_image_property(tmp_path: Path) -> None:
    complete = ScannerIsolationStatus(
        runtime_marker="/.dockerenv",
        attestation_sha256=SCANNER_RUNTIME_ATTESTATION_SHA256,
        root_read_only=True,
        capabilities_empty=True,
        no_new_privileges=True,
        seccomp_filtering=True,
    )
    assert complete.ready and complete.missing() == ()

    missing_by_field = {
        "runtime_marker": "OCI runtime marker",
        "attestation_sha256": "pinned scanner image attestation",
        "root_read_only": "read-only root filesystem",
        "capabilities_empty": "empty effective capability set",
        "no_new_privileges": "no-new-privileges",
        "seccomp_filtering": "seccomp filter",
    }
    for field, expected_missing in missing_by_field.items():
        values = complete.__dict__.copy()
        values[field] = None if field in {"runtime_marker", "attestation_sha256"} else False
        incomplete = ScannerIsolationStatus(**values)
        assert not incomplete.ready
        assert incomplete.missing() == (expected_missing,)

    status = tmp_path / "status"
    status.write_text(
        "CapEff:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t1\n"
    )
    mountinfo = tmp_path / "mountinfo"
    mountinfo.write_text("31 23 0:28 / / ro,relatime - overlay overlay rw\n")
    marker = tmp_path / ".dockerenv"
    marker.write_text("")
    attestation = tmp_path / "attestation.json"
    attestation.write_bytes(
        b'{\n  "runtime": "olympus-themis-scanner",\n  "schema_version": "1.0.0"\n}\n'
    )

    observed = inspect_scanner_isolation(
        status_path=status,
        mountinfo_path=mountinfo,
        attestation_path=attestation,
        runtime_markers=(marker,),
        trusted_uid=marker.stat().st_uid,
        platform_name="linux",
    )
    assert observed == complete.__class__(
        runtime_marker=str(marker),
        attestation_sha256=SCANNER_RUNTIME_ATTESTATION_SHA256,
        root_read_only=True,
        capabilities_empty=True,
        no_new_privileges=True,
        seccomp_filtering=True,
    )


def test_scanner_runtime_attestation_file_must_be_regular_owned_and_immutable(
    tmp_path: Path,
) -> None:
    trusted = tmp_path / "trusted"
    trusted.write_text("attested", encoding="utf-8")
    trusted.chmod(0o644)
    trusted_uid = trusted.stat().st_uid

    assert _trusted_root_file(trusted, trusted_uid=trusted_uid)
    assert not _trusted_root_file(trusted, trusted_uid=trusted_uid + 1)

    trusted.chmod(0o664)
    assert not _trusted_root_file(trusted, trusted_uid=trusted_uid)
    trusted.chmod(0o644)

    directory = tmp_path / "directory"
    directory.mkdir()
    assert not _trusted_root_file(directory, trusted_uid=directory.stat().st_uid)
    assert not _trusted_root_file(tmp_path / "missing", trusted_uid=trusted_uid)

    symlink = tmp_path / "symlink"
    symlink.symlink_to(trusted)
    assert not _trusted_root_file(symlink, trusted_uid=trusted_uid)


def test_api_concurrency_gate_rejects_overflow_and_recovers_after_release(
    tmp_path: Path,
) -> None:
    gate = RequestConcurrencyGate(tmp_path / "jobs.sqlite3", 1)

    lease = gate.try_acquire()
    assert lease is not None
    assert gate.try_acquire() is None
    gate.release(lease)
    assert gate.try_acquire() is not None


def test_worker_claim_gate_enforces_shared_limit_and_releases_capacity(tmp_path: Path) -> None:
    store = ThemisJobStore(tmp_path / "jobs.sqlite3")
    scope = tmp_path / "scope.json"
    first = store.submit(
        scanner="nmap",
        target="127.0.0.1",
        target_kind="host",
        scope_path=scope,
        authorized=True,
    )
    store.submit(
        scanner="nmap",
        target="127.0.0.2",
        target_kind="host",
        scope_path=scope,
        authorized=True,
    )

    assert store.claim_next("worker-a", max_concurrent_jobs=1) is not None
    assert store.claim_next("worker-b", max_concurrent_jobs=1) is None
    store.complete(first.job_id, worker_id="worker-a", state=ThemisJobState.SUCCEEDED)
    assert store.claim_next("worker-b", max_concurrent_jobs=1) is not None


def test_api_settings_default_shared_key_scope_is_minimum_and_validated(tmp_path: Path) -> None:
    settings = ApiSettings(
        database=tmp_path / "jobs.sqlite3",
        scope_directory=tmp_path,
        api_key="a" * 32,
    )
    settings.validate()
    assert settings.api_key_scopes == ("capabilities:read",)

    with pytest.raises(ValueError, match="unknown Themis API key scopes"):
        ApiSettings(
            database=tmp_path / "jobs.sqlite3",
            scope_directory=tmp_path,
            api_key="a" * 32,
            api_key_scopes=("jobs:admin",),
        ).validate()
    with pytest.raises(ValueError, match="scopes must be strings"):
        ApiSettings(
            database=tmp_path / "jobs.sqlite3",
            scope_directory=tmp_path,
            api_key="a" * 32,
            api_key_scopes=(42,),  # type: ignore[arg-type]
        ).validate()


def test_api_settings_accepts_minimum_concurrency_and_rejects_scope_symlinks(
    tmp_path: Path,
) -> None:
    scope_directory = tmp_path / "scope"
    scope_directory.mkdir()
    ApiSettings(
        database=tmp_path / "jobs.sqlite3",
        scope_directory=scope_directory,
        api_key="a" * 32,
        max_concurrent_requests=1,
    ).validate()

    link = tmp_path / "scope-link"
    link.symlink_to(scope_directory, target_is_directory=True)
    with pytest.raises(ValueError, match="non-symlink directory"):
        ApiSettings(
            database=tmp_path / "jobs.sqlite3",
            scope_directory=link,
            api_key="a" * 32,
        ).validate()


def test_api_settings_manifest_trust_anchor_is_nonempty_and_has_revocation_store(
    tmp_path: Path,
) -> None:
    database = tmp_path / "engagements.db"
    valid = ApiSettings(
        database=tmp_path / "jobs.sqlite3",
        scope_directory=tmp_path,
        api_key="a" * 32,
        engagements_database=database,
        trusted_manifest_public_key_pem="-----BEGIN PUBLIC KEY-----\nsynthetic\n",
    )
    valid.validate()

    with pytest.raises(ValueError, match="public key must not be empty"):
        ApiSettings(
            database=tmp_path / "jobs.sqlite3",
            scope_directory=tmp_path,
            api_key="a" * 32,
            engagements_database=database,
            trusted_manifest_public_key_pem=" \n\t",
        ).validate()
    with pytest.raises(ValueError, match="require an engagement database"):
        ApiSettings(
            database=tmp_path / "jobs.sqlite3",
            scope_directory=tmp_path,
            api_key="a" * 32,
            trusted_manifest_public_key_pem="pinned-key",
        ).validate()


def test_api_settings_evidence_trust_anchor_is_paired_pinned_and_non_symlinked(
    tmp_path: Path,
) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    private_pem, public_pem = generate_keypair()
    assert private_pem not in public_pem
    base = {
        "database": tmp_path / "jobs.sqlite3",
        "scope_directory": tmp_path,
        "api_key": "a" * 32,
    }
    paired_error = (
        "Themis evidence_directory and evidence_public_key_pem must be configured together"
    )
    with pytest.raises(ValueError) as directory_only:
        ApiSettings(**base, evidence_directory=evidence).validate()  # type: ignore[arg-type]
    assert str(directory_only.value) == paired_error
    with pytest.raises(ValueError) as key_only:
        ApiSettings(**base, evidence_public_key_pem=public_pem).validate()  # type: ignore[arg-type]
    assert str(key_only.value) == paired_error

    with pytest.raises(ValueError, match=r"^Themis evidence public key is invalid:"):
        ApiSettings(
            **base,  # type: ignore[arg-type]
            evidence_directory=evidence,
            evidence_public_key_pem="invalid",
        ).validate()

    directory_error = "Themis evidence directory must be an existing non-symlink directory"
    evidence_file = tmp_path / "evidence-file"
    evidence_file.write_text("not a directory", encoding="utf-8")
    for rejected in (tmp_path / "missing", evidence_file):
        with pytest.raises(ValueError) as invalid_directory:
            ApiSettings(
                **base,  # type: ignore[arg-type]
                evidence_directory=rejected,
                evidence_public_key_pem=public_pem,
            ).validate()
        assert str(invalid_directory.value) == directory_error
    evidence_link = tmp_path / "evidence-link"
    evidence_link.symlink_to(evidence, target_is_directory=True)
    with pytest.raises(ValueError) as symlink_directory:
        ApiSettings(
            **base,  # type: ignore[arg-type]
            evidence_directory=evidence_link,
            evidence_public_key_pem=public_pem,
        ).validate()
    assert str(symlink_directory.value) == directory_error

    ApiSettings(
        **base,  # type: ignore[arg-type]
        evidence_directory=evidence,
        evidence_public_key_pem=public_pem,
    ).validate()


def test_scope_gate_accepts_domain_and_subdomain_but_rejects_suffix_spoof() -> None:
    allowed = ("example.com",)

    assert ensure_target_allowed("domain", "example.com", allowed) == "example.com"
    assert ensure_target_allowed("domain", "api.example.com", allowed) == "api.example.com"
    assert ensure_target_allowed("domain", "API.EXAMPLE.COM.", allowed) == "api.example.com"
    with pytest.raises(TargetOutOfScopeError):
        ensure_target_allowed("domain", "notexample.com", allowed)
    with pytest.raises(TargetOutOfScopeError):
        ensure_target_allowed("domain", "attacker.invalid", allowed)


def test_scope_gate_normalizes_both_host_and_allowed_entries() -> None:
    # Allowed scope entries are normalized (surrounding space, case, trailing dot)
    # exactly like the host, so a loosely-written engagement entry still matches —
    # both as an exact host and as a parent domain — without widening scope.
    assert ensure_target_allowed("domain", "example.com", (" EXAMPLE.COM. ",)) == "example.com"
    assert (
        ensure_target_allowed("domain", "api.example.com", (" EXAMPLE.COM. ",)) == "api.example.com"
    )
    # The host side is normalized too: a trailing-dot / upper-case host is in scope.
    # Exercised by calling the gate directly, since host_of() pre-normalizes the
    # host before ensure_target_allowed() ever reaches this check.
    _reject_out_of_scope("Example.COM.", ("example.com",))  # in scope: must not raise
    with pytest.raises(TargetOutOfScopeError):
        _reject_out_of_scope("notexample.com", ("example.com",))


def test_themis_lab_scope_requires_intersection_for_every_resolved_address() -> None:
    assert resolve_and_validate(
        "lab.example",
        allowed=(),
        allowed_cidrs=("10.20.0.0/16",),
        required_cidrs=("10.20.1.0/24",),
        resolver=lambda _host: ("10.20.1.7", "10.20.1.8"),
    ) == ("10.20.1.7", "10.20.1.8")

    with pytest.raises(SsrfBlockedError, match="outside the declared lab profile"):
        resolve_and_validate(
            "lab.example",
            allowed=(),
            allowed_cidrs=("10.20.0.0/16",),
            required_cidrs=("10.20.1.0/24",),
            resolver=lambda _host: ("10.20.1.7", "10.20.2.8"),
        )


def test_redaction_covers_nested_sensitive_keys_and_url_queries() -> None:
    result = redact_mapping(
        {
            "Authorization": "Bearer hidden-auth",
            "details": [
                {
                    "api_key": "hidden-key",
                    "url": "https://example.test/?token=hidden-token&page=2#results",
                }
            ],
            "x-api-key": "hidden-header-key",
        }
    )
    serialized = str(result)

    assert result["Authorization"] == "[REDACTED]"
    assert result["details"][0]["api_key"] == "[REDACTED]"  # type: ignore[index]
    assert "hidden-auth" not in serialized
    assert "hidden-key" not in serialized
    assert "hidden-token" not in serialized
    assert "hidden-header-key" not in serialized
    assert "[REDACTED]" in serialized
    assert "page=2" in serialized
    redacted_text = redact_text("failed https://example.test/?token=hidden-token&page=2")
    assert "hidden-token" not in redacted_text
    assert "[REDACTED]" in redacted_text
    assert "page=2" in redacted_text


def test_terminal_text_removes_control_sequences_and_redacts_secrets() -> None:
    safe = safe_terminal_text("ok\x1b]0;title\x07\r\nhttps://x.test/?token=secret")

    assert "\x1b" not in safe and "\n" not in safe
    assert "secret" not in safe and "[REDACTED]" in safe
    # CR/LF/TAB are line separators turned into a single space *before* the
    # control strip, so tokens on either side stay separated (not merged or
    # deleted); runs of whitespace then collapse to one space. This pins the
    # space substitution and the single-space join against mutation.
    assert safe_terminal_text("a\rb\nc\td  e") == "a b c d e"


def _signed_manifest() -> tuple[SignedEngagementManifest, str, datetime]:
    private_key, public_key = generate_keypair()
    valid_from = datetime(2026, 10, 19, tzinfo=UTC)
    manifest = EngagementManifest(
        engagement_id="ENG-2026-00001",
        client="Example Client",
        owner="Security Owner",
        approver="Authorized Approver",
        contract_id="CONTRACT-2026-01",
        scope=EngagementScope(included=("example.com",), excluded=("admin.example.com",)),
        valid_from=valid_from,
        expires_at=valid_from + timedelta(hours=8),
        allowed_techniques=("nmap",),
    )
    return (
        SignedEngagementManifest.sign_manifest(manifest, private_key_pem=private_key),
        public_key,
        valid_from,
    )


def test_signed_manifest_gate_enforces_trusted_signature_and_scope() -> None:
    signed, public_key, valid_from = _signed_manifest()
    authorized = signed.authorize(
        trusted_public_key_pem=public_key,
        target="www.example.com",
        technique="nmap",
        now=valid_from,
    )
    assert authorized.engagement_id == "ENG-2026-00001"

    with pytest.raises(ManifestAuthorizationError):
        signed.authorize(
            trusted_public_key_pem=public_key,
            target="admin.example.com",
            technique="nmap",
            now=valid_from,
        )
    with pytest.raises(ManifestAuthorizationError):
        signed.authorize(
            trusted_public_key_pem=public_key,
            target="www.example.com",
            technique="nmap",
            now=signed.manifest.expires_at,
        )

    _other_private, other_public = generate_keypair()
    with pytest.raises(ManifestVerificationError):
        signed.authorize(
            trusted_public_key_pem=other_public,
            target="www.example.com",
            technique="nmap",
            now=valid_from,
        )


def test_signed_manifest_gate_rejects_wrong_technique_before_window_and_naive_time() -> None:
    signed, public_key, valid_from = _signed_manifest()
    # a technique outside the authorized set is refused
    with pytest.raises(ManifestAuthorizationError):
        signed.authorize(
            trusted_public_key_pem=public_key,
            target="www.example.com",
            technique="nuclei",
            now=valid_from,
        )
    # an instant before the validity window opens is refused (lower time bound)
    with pytest.raises(ManifestAuthorizationError):
        signed.authorize(
            trusted_public_key_pem=public_key,
            target="www.example.com",
            technique="nmap",
            now=valid_from - timedelta(seconds=1),
        )
    # a timezone-naive 'now' is refused outright, never silently treated as UTC
    with pytest.raises(ValueError):
        signed.manifest.authorizes(
            target="www.example.com", technique="nmap", now=datetime(2026, 10, 19)
        )


def test_signed_manifest_gate_enforces_revocation_and_its_input_shape() -> None:
    signed, public_key, valid_from = _signed_manifest()
    # any of the three identity forms, once revoked, blocks authorization even
    # inside the time window
    for identifier in (
        signed.manifest_sha256,
        signed.manifest.manifest_id,
        signed.manifest.engagement_id,
    ):
        with pytest.raises(ManifestRevocationError):
            signed.authorize(
                trusted_public_key_pem=public_key,
                target="www.example.com",
                technique="nmap",
                now=valid_from,
                revoked=(identifier,),
            )
    # an unrelated revocation entry does not block a valid authorization
    authorized = signed.authorize(
        trusted_public_key_pem=public_key,
        target="www.example.com",
        technique="nmap",
        now=valid_from,
        revoked=("ENG-2999-00001",),
    )
    assert authorized.engagement_id == "ENG-2026-00001"
    # the revocation list must be a collection of non-empty strings: a bare
    # string, a blank entry and a non-string entry are each rejected
    for bad in ("ENG-2026-00001", (" ",), (123,)):
        with pytest.raises(ManifestAuthorizationError):
            signed.authorize(
                trusted_public_key_pem=public_key,
                target="www.example.com",
                technique="nmap",
                now=valid_from,
                revoked=bad,  # type: ignore[arg-type]
            )


def test_signed_manifest_gate_enforces_the_risk_ceiling() -> None:
    private_key, public_key = generate_keypair()
    valid_from = datetime(2026, 10, 19, tzinfo=UTC)
    manifest = EngagementManifest(
        engagement_id="ENG-2026-00001",
        client="Example Client",
        owner="Security Owner",
        approver="Authorized Approver",
        contract_id="CONTRACT-2026-01",
        scope=EngagementScope(included=("example.com",), excluded=()),
        valid_from=valid_from,
        expires_at=valid_from + timedelta(hours=8),
        allowed_techniques=("nmap",),
        allowed_risk=RiskClass.ACTIVE,
    )
    signed = SignedEngagementManifest.sign_manifest(manifest, private_key_pem=private_key)
    # an operation within the declared ceiling authorizes
    authorized = signed.authorize(
        trusted_public_key_pem=public_key,
        target="www.example.com",
        technique="nmap",
        now=valid_from,
        risk=RiskClass.ACTIVE,
    )
    assert authorized.engagement_id == "ENG-2026-00001"
    # an operation above the ceiling is refused even though technique/scope/time fit
    with pytest.raises(ManifestAuthorizationError):
        signed.authorize(
            trusted_public_key_pem=public_key,
            target="www.example.com",
            technique="nmap",
            now=valid_from,
            risk=RiskClass.INTRUSIVE,
        )


def _corr(finding_id: str, *, asset_id: str, source: Source, **kw: object) -> Finding:
    return Finding(
        finding_id=finding_id,
        asset_id=asset_id,
        source=source,
        title=f"issue {finding_id}",
        severity=Severity.HIGH,
        **kw,  # type: ignore[arg-type]
    )


def test_correlation_gate_joins_only_on_proven_identity() -> None:
    # asset-overlap needs >= 2 DISTINCT sources on one asset; it is a deterministic
    # high-confidence join, never a hypothesis.
    overlap_in = [
        _corr("F1", asset_id="AST-1", source=Source.ARGUS),
        _corr("F2", asset_id="AST-1", source=Source.THEMIS),
    ]
    overlap = [c for c in correlate_findings(overlap_in) if c.kind == "asset-overlap"]
    assert [c.key for c in overlap] == ["AST-1"]
    assert set(overlap[0].members) == {"F1", "F2"}  # both findings are named members
    assert overlap[0].sources == ("argus", "themis")  # the distinct, sorted sources
    assert overlap[0].confidence is Confidence.HIGH
    assert overlap[0].epistemic_class is EpistemicClass.DETERMINISTIC_RESULT
    # one source alone is not an overlap, and a below-threshold group does not stop a
    # later valid one from being emitted (the skip is a continue, never a break)
    assert not [c for c in correlate_findings(overlap_in[:1]) if c.kind == "asset-overlap"]
    mixed = [
        _corr("S1", asset_id="AST-lonely", source=Source.ARGUS),
        *overlap_in,
    ]
    assert [c.key for c in correlate_findings(mixed) if c.kind == "asset-overlap"] == ["AST-1"]

    # shared-cve needs the same CVE across >= 2 DISTINCT assets
    cve_in = [
        _corr("F3", asset_id="AST-1", source=Source.ARGUS, cve=["CVE-2024-0001"]),
        _corr("F4", asset_id="AST-2", source=Source.THEMIS, cve=["CVE-2024-0001"]),
    ]
    shared_cve = [c for c in correlate_findings(cve_in) if c.kind == "shared-cve"]
    assert [c.key for c in shared_cve] == ["CVE-2024-0001"]
    assert set(shared_cve[0].members) == {"F3", "F4"}
    assert shared_cve[0].sources == ("AST-1", "AST-2")  # the distinct, sorted assets
    same_asset = [
        _corr("F3", asset_id="AST-1", source=Source.ARGUS, cve=["CVE-2024-0001"]),
        _corr("F3b", asset_id="AST-1", source=Source.ARGUS, cve=["CVE-2024-0001"]),
    ]
    assert not [c for c in correlate_findings(same_asset) if c.kind == "shared-cve"]

    # shared-evidence keys ONLY on a real custody id / digest, never free text (CORR-1)
    free_text = [
        _corr("F5", asset_id="AST-1", source=Source.THEMIS, evidence=["tool=sqlmap"]),
        _corr("F6", asset_id="AST-2", source=Source.THEMIS, evidence=["tool=sqlmap"]),
    ]
    assert not [c for c in correlate_findings(free_text) if c.kind == "shared-evidence"]
    # a real reference is honoured even when a free-text entry precedes it on the same
    # finding (every entry is scanned — the free-text skip is a continue, not a break)
    real_refs = [
        _corr(
            "F7", asset_id="AST-1", source=Source.ARGUS, evidence=["tool=sqlmap", "EVD-2026-00001"]
        ),
        _corr("F8", asset_id="AST-2", source=Source.THEMIS, evidence=["EVD-2026-00001"]),
    ]
    shared = [c for c in correlate_findings(real_refs) if c.kind == "shared-evidence"]
    assert [c.key for c in shared] == ["EVD-2026-00001"]
    assert set(shared[0].members) == {"F7", "F8"}
    assert shared[0].epistemic_class is EpistemicClass.DETERMINISTIC_RESULT

    # shared-weakness: the same CWE across >= 2 DISTINCT assets is the WEAKEST kind —
    # an unverified hypothesis of a systemic weakness, never a proven link or a
    # compromise, so it is graded low / unverified_hypothesis (not promoted).
    cwe_in = [
        _corr("F9", asset_id="AST-1", source=Source.ARGUS, cwe=["CWE-89"]),
        _corr("F10", asset_id="AST-2", source=Source.THEMIS, cwe=["CWE-89"]),
    ]
    weakness = [c for c in correlate_findings(cwe_in) if c.kind == "shared-weakness"]
    assert [c.key for c in weakness] == ["CWE-89"]
    assert set(weakness[0].members) == {"F9", "F10"}
    assert weakness[0].sources == ("AST-1", "AST-2")  # the distinct, sorted assets
    assert weakness[0].confidence is Confidence.LOW
    assert weakness[0].epistemic_class is EpistemicClass.UNVERIFIED_HYPOTHESIS
    # the same CWE on ONE asset is not a cross-asset weakness, and a below-threshold
    # group does not stop a later valid one (the skip is a continue, never a break)
    one_asset = [
        _corr("F9", asset_id="AST-1", source=Source.ARGUS, cwe=["CWE-89"]),
        _corr("F9b", asset_id="AST-1", source=Source.ARGUS, cwe=["CWE-89"]),
    ]
    assert not [c for c in correlate_findings(one_asset) if c.kind == "shared-weakness"]


def test_nmap_parser_emits_only_open_ports_and_flags_high_risk_port() -> None:
    xml = (
        "<nmaprun><host><ports>"
        '<port protocol="tcp" portid="23"><state state="open"/><service name="telnet"/></port>'
        '<port protocol="tcp" portid="8000"><state state="open"/><service name="http"/></port>'
        '<port protocol="tcp" portid="443"><state state="closed"/></port>'
        "</ports></host></nmaprun>"
    )
    request = ScanRequest(scanner="nmap", target="127.0.0.1", allowed=("127.0.0.1",))
    output = CommandOutput(exit_code=0, stdout=xml, stderr="")

    findings = NmapAdapter().parse(output, "127.0.0.1", request)

    assert len(findings) == 2
    assert "23/tcp" in findings[0].title
    assert findings[0].severity.value == "medium"
    assert "port=23/tcp" in findings[0].evidence
    assert "service=telnet" in findings[0].evidence
    assert "8000/tcp" in findings[1].title
    assert findings[1].severity.value == "info"
    assert "443/tcp" not in " ".join(finding.title for finding in findings)
    with pytest.raises(ParseError):
        NmapAdapter().parse(
            CommandOutput(exit_code=0, stdout="<broken", stderr=""), "127.0.0.1", request
        )


@pytest.mark.parametrize(
    "record",
    [
        "[]",
        "{}",
        '{"info":{}}',
        '{"template-id":"t"}',
        '{"template-id":"t","info":[]}',
        '{"template-id":"","info":{}}',
    ],
)
def test_nuclei_parser_rejects_json_without_required_record_fields(record: str) -> None:
    request = ScanRequest(scanner="nuclei", target="127.0.0.1", allowed=("127.0.0.1",))
    output = CommandOutput(exit_code=0, stdout=record, stderr="")

    with pytest.raises(ParseError):
        NucleiAdapter().parse(output, "127.0.0.1", request)


def test_nuclei_parser_accepts_a_structurally_valid_finding() -> None:
    request = ScanRequest(scanner="nuclei", target="127.0.0.1", allowed=("127.0.0.1",))
    output = CommandOutput(
        exit_code=0,
        stdout='{"template-id":"lab-template","info":{"name":"Lab finding"}}',
        stderr="",
    )

    findings = NucleiAdapter().parse(output, "127.0.0.1", request)

    assert len(findings) == 1
    assert findings[0].title == "Lab finding (lab-template)"


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        (RunStatus.CLEAN, ExitCode.OK),
        (RunStatus.FINDINGS, ExitCode.FINDINGS),
        (RunStatus.PARTIAL, ExitCode.PARTIAL),
        (RunStatus.FAILED, ExitCode.FAILED),
    ],
)
def test_exit_codes_preserve_run_status(status: RunStatus, expected: ExitCode) -> None:
    assert exit_code_for(status) is expected


def test_coverage_status_keeps_partial_and_failure_distinct() -> None:
    assert Coverage(planned=1, completed=1).status(0) is RunStatus.CLEAN
    assert Coverage(planned=1, completed=1).status(1) is RunStatus.FINDINGS
    assert Coverage(planned=2, completed=1, failed=1).status(1) is RunStatus.PARTIAL
    assert Coverage(planned=1, failed=1).status(0) is RunStatus.FAILED


@pytest.mark.parametrize(
    ("state", "findings", "expected"),
    [
        (AssessmentState.SUCCEEDED, [], ExitCode.OK),
        (AssessmentState.SUCCEEDED, [object()], ExitCode.FINDINGS),
        (AssessmentState.PARTIAL, [], ExitCode.PARTIAL),
        (AssessmentState.CANCELLED, [], ExitCode.CANCELLED),
        (AssessmentState.FAILED, [], ExitCode.FAILED),
    ],
)
def test_athena_exit_code_contract(state, findings, expected) -> None:
    outcome = RunOutcome(assessment_id="ASM-1", state=state, findings=findings)
    assert _exit_code_for(outcome) == expected


def test_job_state_machine_rejects_terminal_skip_and_derives_partial() -> None:
    queued = Job(job_id="JOB-1", adapter="nmap", target_kind="domain", target_value="example.com")
    running = advance_job(queued, JobState.RUNNING)
    succeeded = advance_job(running, JobState.SUCCEEDED, result_id="RES-1")

    assert succeeded.state is JobState.SUCCEEDED
    with pytest.raises(TransitionError):
        advance_job(queued, JobState.SUCCEEDED)
    with pytest.raises(TransitionError):
        advance_job(succeeded, JobState.FAILED)

    failed = Job(
        job_id="JOB-2",
        adapter="nmap",
        target_kind="domain",
        target_value="example.com",
        state=JobState.FAILED,
    )
    assert derive_terminal_state((succeeded, failed)) is AssessmentState.PARTIAL


@pytest.mark.parametrize(
    ("legacy_state", "native_state", "decision"),
    [
        ("completed", "succeeded", "convertible_terminal"),
        ("failed", "failed", "convertible_terminal"),
        ("canceled", "cancelled", "convertible_terminal"),
        ("queued", None, "blocked_active"),
        ("running", None, "blocked_active"),
        ("unknown", None, "unmapped"),
    ],
)
def test_legacy_vap_state_mapping_never_makes_active_rows_executable(
    legacy_state: str,
    native_state: str | None,
    decision: str,
) -> None:
    assert _decision(legacy_state) == (native_state, decision)


def _legacy_vap_fixture(path: Path) -> None:
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(
            """CREATE TABLE scans (
            id INTEGER PRIMARY KEY, target TEXT NOT NULL, scan_type TEXT NOT NULL,
            status TEXT NOT NULL, created_at TEXT NOT NULL, completed_at TEXT,
            deleted_at TEXT, findings_json TEXT, scan_configuration_json TEXT
            )"""
        )
        db.execute(
            """INSERT INTO scans VALUES
            (1, 'example.test', 'nmap', 'completed', '2026-01-01T00:00:00+00:00',
             '2026-01-01T00:01:00+00:00', NULL, '[]', '{}')"""
        )


def test_legacy_vap_verification_binds_all_artifacts(tmp_path: Path) -> None:
    source = tmp_path / "vap.db"
    backup = tmp_path / "backup.db"
    manifest = tmp_path / "manifest.json"
    _legacy_vap_fixture(source)
    created = create_legacy_vap_snapshot(source, backup=backup, manifest=manifest)

    assert verify_legacy_vap_snapshot(source, backup=backup, manifest=manifest) == created

    payload = json.loads(manifest.read_text(encoding="utf-8"))
    payload["scans"][0]["legacy_state"] = "failed"
    manifest.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(LegacyVapSnapshotError, match="inventory does not match"):
        verify_legacy_vap_snapshot(source, backup=backup, manifest=manifest)


def test_legacy_vap_verification_refuses_source_and_backup_changes(tmp_path: Path) -> None:
    source = tmp_path / "vap.db"
    backup = tmp_path / "backup.db"
    manifest = tmp_path / "manifest.json"
    _legacy_vap_fixture(source)
    create_legacy_vap_snapshot(source, backup=backup, manifest=manifest)

    with closing(sqlite3.connect(source)) as db, db:
        db.execute("UPDATE scans SET status = 'failed'")
    with pytest.raises(LegacyVapSnapshotError, match="source does not match"):
        verify_legacy_vap_snapshot(source, backup=backup, manifest=manifest)

    source = tmp_path / "vap-backup-check.db"
    backup = tmp_path / "backup-check.db"
    manifest = tmp_path / "manifest-check.json"
    _legacy_vap_fixture(source)
    create_legacy_vap_snapshot(source, backup=backup, manifest=manifest)
    with closing(sqlite3.connect(backup)) as db, db:
        db.execute("UPDATE scans SET status = 'failed'")
    with pytest.raises(LegacyVapSnapshotError, match="backup does not match"):
        verify_legacy_vap_snapshot(source, backup=backup, manifest=manifest)


def test_legacy_vap_verification_refuses_alias_and_contract_drift(tmp_path: Path) -> None:
    source = tmp_path / "vap.db"
    backup = tmp_path / "backup.db"
    manifest = tmp_path / "manifest.json"
    _legacy_vap_fixture(source)
    create_legacy_vap_snapshot(source, backup=backup, manifest=manifest)

    with pytest.raises(LegacyVapSnapshotError, match="must be different"):
        verify_legacy_vap_snapshot(source, backup=source, manifest=manifest)
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    payload["schema_version"] = "9.0.0"
    manifest.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(ValueError, match=r"1\.0\.0"):
        verify_legacy_vap_snapshot(source, backup=backup, manifest=manifest)


def test_legacy_vap_conversion_plan_never_authorizes_or_creates_jobs(tmp_path: Path) -> None:
    source = tmp_path / "vap.db"
    backup = tmp_path / "backup.db"
    manifest = tmp_path / "manifest.json"
    _legacy_vap_fixture(source)
    create_legacy_vap_snapshot(source, backup=backup, manifest=manifest)

    plan = create_legacy_vap_conversion_plan(
        source,
        backup=backup,
        manifest=manifest,
        output=tmp_path / "plan.json",
        native_scanners=frozenset({"nmap"}),
    )

    assert plan.entry_count == len(plan.entries) == 1
    assert plan.entries[0].disposition == "review_terminal"
    assert plan.entries[0].requires_operator_review is True
    assert plan.executable_jobs_created == 0
    assert plan.authorization_inherited is False


def test_legacy_vap_approval_requires_current_signed_scope_and_creates_no_jobs(
    tmp_path: Path,
) -> None:
    source = tmp_path / "vap.db"
    backup = tmp_path / "backup.db"
    manifest = tmp_path / "manifest.json"
    plan_path = tmp_path / "plan.json"
    signed_path = tmp_path / "signed.json"
    key_path = tmp_path / "approver.pub.pem"
    _legacy_vap_fixture(source)
    snapshot = create_legacy_vap_snapshot(source, backup=backup, manifest=manifest)
    create_legacy_vap_conversion_plan(
        source,
        backup=backup,
        manifest=manifest,
        output=plan_path,
        native_scanners=frozenset({"nmap"}),
    )
    private_key, public_key = generate_keypair()
    now = datetime(2026, 10, 23, 8, 0, tzinfo=UTC)
    current_manifest = EngagementManifest(
        engagement_id="ENG-2026-00001",
        client="Synthetic Client",
        owner="Synthetic Owner",
        approver="Synthetic Approver",
        contract_id="SYNTHETIC-CONTRACT",
        scope=EngagementScope(included=("example.test",), excluded=()),
        valid_from=now - timedelta(hours=1),
        expires_at=now + timedelta(hours=1),
        allowed_techniques=("nmap",),
        max_targets=1,
    )
    signed = SignedEngagementManifest.sign_manifest(current_manifest, private_key_pem=private_key)
    signed_path.write_text(signed.model_dump_json(), encoding="utf-8")
    key_path.write_text(public_key, encoding="utf-8")

    approval_path = tmp_path / "approval.json"
    approval = approve_legacy_vap_import(
        source,
        backup=backup,
        manifest=manifest,
        plan_path=plan_path,
        signed_manifest_path=signed_path,
        trusted_public_key_path=key_path,
        output=approval_path,
        migration_keys=(snapshot.scans[0].migration_key,),
        native_scanners=frozenset({"nmap"}),
        now=now,
    )

    assert approval.approved_count == len(approval.approvals) == 1
    assert approval.approvals[0].native_state == "succeeded"
    assert approval.historical_execution_authorized is False
    assert approval.executable_jobs_created == 0
    receipt = import_legacy_vap_history(
        source,
        backup=backup,
        manifest=manifest,
        plan_path=plan_path,
        approval_path=approval_path,
        signed_manifest_path=signed_path,
        trusted_public_key_path=key_path,
        database=tmp_path / "native.db",
        output=tmp_path / "receipt.json",
        native_scanners=frozenset({"nmap"}),
        now=now,
    )
    assert receipt.imported_count == 1
    assert receipt.imports[0].native_job_state == "partial"
    imported = ThemisJobStore(tmp_path / "native.db").list()
    assert len(imported) == 1
    assert imported[0].state is ThemisJobState.PARTIAL
    assert imported[0].authorized is False
    assert receipt.executable_jobs_created == 0
    with pytest.raises(ValueError):
        approve_legacy_vap_import(
            source,
            backup=backup,
            manifest=manifest,
            plan_path=plan_path,
            signed_manifest_path=signed_path,
            trusted_public_key_path=key_path,
            output=tmp_path / "revoked.json",
            migration_keys=(snapshot.scans[0].migration_key,),
            native_scanners=frozenset({"nmap"}),
            revoked=(signed.manifest_sha256,),
            now=now,
        )


def _retest_finding(status: FindingStatus = FindingStatus.IN_REMEDIATION) -> Finding:
    return Finding(
        finding_id="FND-2026-00001",
        asset_id="AST-1",
        source=Source.THEMIS,
        title="issue",
        severity=Severity.HIGH,
        status=status,
    )


def test_close_gate_requires_real_retest_evidence() -> None:
    # VAL-2 fail-closed boundary: a finding is never recorded as resolved without
    # the evidence of a retest. The generic path must refuse every close...
    with pytest.raises(FindingTransitionError):
        transition(_retest_finding(), FindingStatus.CLOSED)
    with pytest.raises(FindingTransitionError):
        record_transition(_retest_finding(), FindingStatus.CLOSED, actor="a")
    # ...and only a REAL reference (custody id / SHA-256) passes close_after_retest.
    for bogus in ("", "   ", "we retested it", "EVD-1", "z" * 64):
        with pytest.raises(FindingTransitionError):
            close_after_retest(_retest_finding(), actor="qa", retest_evidence=bogus)

    moved, record = close_after_retest(
        _retest_finding(), actor="qa", retest_evidence="EVD-2026-00009"
    )
    assert moved.status is FindingStatus.CLOSED
    assert record.to_status is FindingStatus.CLOSED
    assert record.from_status is FindingStatus.IN_REMEDIATION
    assert record.retest_evidence == "EVD-2026-00009"

    # A SHA-256 digest is accepted and folded to lower-case.
    _, digest_record = close_after_retest(
        _retest_finding(FindingStatus.CONFIRMED), actor="qa", retest_evidence="B" * 64
    )
    assert digest_record.retest_evidence == "b" * 64

    # A structurally illegal source state is rejected even with valid evidence.
    with pytest.raises(FindingTransitionError):
        close_after_retest(
            _retest_finding(FindingStatus.FALSE_POSITIVE),
            actor="qa",
            retest_evidence="EVD-2026-00009",
        )


def test_generic_transition_enforces_the_legality_map() -> None:
    # The generic transition is itself a boundary: it applies ONLY legal moves,
    # refuses illegal ones and no-ops, and returns a fresh validated copy.
    before = _retest_finding(FindingStatus.NEW)
    moved = transition(before, FindingStatus.CONFIRMED)
    assert moved.status is FindingStatus.CONFIRMED  # the legal move is applied...
    assert before.status is FindingStatus.NEW  # ...on a copy, never in place
    assert moved.last_seen >= before.last_seen  # the step is timestamped

    # An illegal edge (new -> in_remediation) is refused and nothing is produced.
    with pytest.raises(FindingTransitionError):
        transition(_retest_finding(FindingStatus.NEW), FindingStatus.IN_REMEDIATION)
    # A no-op to the same status is not a transition.
    with pytest.raises(FindingTransitionError):
        transition(_retest_finding(FindingStatus.CONFIRMED), FindingStatus.CONFIRMED)
    # record_transition applies the same legal move and carries the audit fields.
    audited, record = record_transition(
        _retest_finding(FindingStatus.CONFIRMED),
        FindingStatus.IN_REMEDIATION,
        actor="analyst",
        reason="fix scheduled",
    )
    assert audited.status is FindingStatus.IN_REMEDIATION
    assert record.from_status is FindingStatus.CONFIRMED
    assert record.to_status is FindingStatus.IN_REMEDIATION
    assert record.actor == "analyst"
    assert record.retest_evidence is None  # only a retest-gated close carries it
