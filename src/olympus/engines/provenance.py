"""Attribute verified run evidence to the result that holds a finding (``EXPL-1``)."""

from __future__ import annotations

from olympus.engines.evidence import EvidenceVerificationReport
from olympus.vulcan.explain import EngineRun, RunData


def engine_run(
    report: EvidenceVerificationReport, *, job_id: str | None, engine: str, finding_count: int
) -> EngineRun:
    """Bind verified evidence to a result, or refuse.

    Evidence of another run is genuine too: the same job, engine and number of findings are
    required before its version and command are attributed to this result.
    """
    evidence = report.evidence
    if job_id is None or evidence.authorization.job_id != job_id:
        raise ValueError("the signed evidence belongs to a different job than the result")
    if evidence.engine.name != engine or evidence.outcome.finding_count != finding_count:
        raise ValueError("the signed evidence does not describe this result")
    return EngineRun(
        run_id=evidence.run_id,
        job_id=job_id,
        evidence_sha256=report.evidence_sha256,
        created_at=evidence.created_at,
        engine=evidence.engine.name,
        detected_version=evidence.engine.detected_version,
        pinned_version=evidence.engine.pinned_version,
        source_commit=evidence.engine.source_commit,
        data=[
            RunData(name=item.name, pinned_version=item.pinned_version, commit=item.commit)
            for item in evidence.data_dependencies
        ],
        command=list(evidence.command),
        state=evidence.outcome.state,
        partial=evidence.outcome.partial,
        partial_reason=evidence.outcome.partial_reason,
        manifest_sha256=evidence.authorization.manifest_sha256,
    )
