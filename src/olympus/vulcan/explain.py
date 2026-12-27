"""Unified finding explainability contract (ROADMAP ``EXPL-1``).

Every surface — CLI, API, Web and the Vulcan reports — must answer the same
question the same way: *why is this a finding, why this severity, and how sure
are we?* This module is the single, tested place that derives that answer, as a
**shared, versioned data contract** (not a rendering function): a
:class:`FindingExplanation` built by :func:`explain_finding`. `EXPL-2` then wires
every surface to this one core so they agree by construction (a parity test),
with no explanation logic duplicated in a frontend.

The explanation is **derived purely from the finding's own fields** and, when given, the
verified evidence of the run that reported it — it performs no scanning, opens no network,
and invents nothing. Every claim carries an
:class:`~olympus.core.enums.EpistemicClass` saying *how it is known*, so a weaker
claim is never presented as a stronger one: an identifier parsed from free text is
an ``inference``, not ``observed_evidence``; the risk score is a
``deterministic_result`` computed from the finding's fields, never an observation.
The risk rationale is reproduced from the same constants the score itself uses
(:data:`~olympus.core.models.SEVERITY_RISK_BASE`,
:data:`~olympus.core.models.KEV_RISK_FLOOR`,
:data:`~olympus.core.models.CONFIDENCE_RISK_MODIFIER`) so the score and its
explanation can never diverge, and the explanation states its own **limits**
explicitly. It is pure and deterministic.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict

from olympus.core.enums import Confidence, EpistemicClass, FindingStatus
from olympus.core.i18n import msg
from olympus.core.models import (
    CONFIDENCE_RISK_MODIFIER,
    KEV_RISK_FLOOR,
    SEVERITY_RISK_BASE,
    Finding,
)
from olympus.vulcan.attack import AttackAssociation, associate_attack
from olympus.vulcan.view import FindingView

#: Versioned contract identity, so a consumer can pin and evolve the shape.
#: 1.1.0 adds ``verifications`` (the explicit steps to confirm the finding),
#: an additive field. 1.2.0 adds ``run``, the verified engine run that produced
#: the finding, or null when none was supplied.
SCHEMA_NAME = "olympus.finding-explanation"
SCHEMA_VERSION = "1.2.0"

#: Versioned identity of a *collection* of explanations, e.g. the companion
#: document a Vulcan report writes alongside its JSON (`EXPL-2`). Its version follows
#: the embedded explanation.
EXPLANATIONS_SCHEMA_NAME = "olympus.finding-explanations"
EXPLANATIONS_SCHEMA_VERSION = "1.2.0"


# ---------------------------------------------------------------------------
# Published contract models (JSON Schema catalog, EXPL-1)
#
# These Pydantic models are the machine-readable boundary for the explanation
# contract. The pure core below (:class:`FindingExplanation`) is the ergonomic
# in-process type; its ``to_dict`` output validates against these models, pinned
# by a round-trip test, so the published schema and the core can never diverge.
# ---------------------------------------------------------------------------


class _StatementModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str
    epistemic_class: EpistemicClass


class _RiskFactorModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    factor: str
    detail: str
    decisive: bool


class _AttackRefModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    technique: str
    name: str
    tactic: str
    confidence: Confidence
    rationale: str
    source: str


class RunData(BaseModel):
    """A data set the engine used, such as its templates."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    pinned_version: str
    commit: str


class EngineRun(BaseModel):
    """The engine run behind a finding, copied from signed and verified evidence.

    The finding itself does not name the engine version or the command, so they come only
    from an ``olympus.engine-run-evidence`` whose signature was checked (``DEC-7``):
    :func:`olympus.engines.provenance.engine_run` is the one way to build it.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    run_id: str
    job_id: str
    evidence_sha256: str
    created_at: AwareDatetime
    engine: str
    detected_version: str | None
    pinned_version: str | None
    source_commit: str | None
    data: list[RunData]
    #: The argument vector as recorded: secrets were redacted before signing.
    command: list[str]
    state: str
    partial: bool
    partial_reason: str | None
    manifest_sha256: str | None


class FindingExplanationDocument(BaseModel):
    """The versioned, published shape of one finding explanation (``EXPL-1``)."""

    model_config = ConfigDict(extra="forbid")

    schema_name: Literal["olympus.finding-explanation"] = "olympus.finding-explanation"
    schema_version: Literal["1.2.0"] = "1.2.0"
    finding_id: str
    title: str
    asset_id: str
    source: str
    severity: str
    status: str
    risk_score: float
    summary: str
    risk_factors: list[_RiskFactorModel]
    statements: list[_StatementModel]
    limits: list[str]
    #: Concrete steps an operator would take to confirm the finding, derived from
    #: its epistemic gaps (a suggested correlation, a parsed id, missing evidence).
    #: Suggested actions, not claims — so, like ``limits``, they carry no epistemic
    #: class (every *claim* lives in ``statements``, each with its class).
    verifications: list[str]
    cve: list[str]
    cwe: list[str]
    attack: list[_AttackRefModel]
    remediation: str | None = None
    run: EngineRun | None = None


class FindingExplanationsDocument(BaseModel):
    """The versioned, published shape of a collection of explanations (``EXPL-2``)."""

    model_config = ConfigDict(extra="forbid")

    schema_name: Literal["olympus.finding-explanations"] = "olympus.finding-explanations"
    schema_version: Literal["1.2.0"] = "1.2.0"
    count: int
    explanations: list[FindingExplanationDocument]


@dataclass(frozen=True)
class Statement:
    """One claim in an explanation, tagged with how it is known.

    The ``epistemic_class`` is the guard against presenting a weaker claim as a
    stronger one — the single rule both `EXPL-1` and `CORR-1` enforce.
    """

    text: str
    epistemic_class: EpistemicClass

    def to_dict(self) -> dict[str, object]:
        """A JSON-serialisable projection of this claim."""
        return {"text": self.text, "epistemic_class": self.epistemic_class.value}


@dataclass(frozen=True)
class RiskFactor:
    """One contribution to the contextual risk score, in plain language.

    ``decisive`` marks the factor that set the score's floor (CVSS/severity base,
    a KEV escalation or an EPSS floor); the confidence modifier is never decisive,
    it only nudges.
    """

    factor: str
    detail: str
    decisive: bool = False

    def to_dict(self) -> dict[str, object]:
        """A JSON-serialisable projection of this factor."""
        return {"factor": self.factor, "detail": self.detail, "decisive": self.decisive}


@dataclass(frozen=True)
class FindingExplanation:
    """A shared, surface-agnostic, versioned explanation of one finding.

    ``statements`` carries every claim with its :class:`EpistemicClass`; ``limits``
    states caveats a reader must keep in mind. Nothing here is fetched or invented
    — it is a projection of the finding alone.
    """

    finding_id: str
    title: str
    asset_id: str
    source: str
    severity: str
    status: str
    risk_score: float
    summary: str
    risk_factors: tuple[RiskFactor, ...]
    statements: tuple[Statement, ...]
    limits: tuple[str, ...]
    #: Suggested confirmation steps (``EXPL-1`` "verifiche necessarie"), derived
    #: from the finding's epistemic gaps. Guidance, not claims — never an assertion
    #: about the target, so they carry no epistemic class.
    verifications: tuple[str, ...] = field(default_factory=tuple)
    cve: tuple[str, ...] = field(default_factory=tuple)
    cwe: tuple[str, ...] = field(default_factory=tuple)
    attack: tuple[AttackAssociation, ...] = field(default_factory=tuple)
    remediation: str | None = None
    run: EngineRun | None = None

    def statements_of(self, *classes: EpistemicClass) -> tuple[Statement, ...]:
        """Return the statements whose epistemic class is one of ``classes``."""
        wanted = set(classes)
        return tuple(s for s in self.statements if s.epistemic_class in wanted)

    @property
    def observed(self) -> tuple[Statement, ...]:
        """Only the directly-observed evidence (the strongest class)."""
        return self.statements_of(EpistemicClass.OBSERVED_EVIDENCE)

    @property
    def derived(self) -> tuple[Statement, ...]:
        """Everything Olympus derived rather than observed."""
        return self.statements_of(
            EpistemicClass.DETERMINISTIC_RESULT,
            EpistemicClass.INFERENCE,
            EpistemicClass.SUGGESTED_CORRELATION,
            EpistemicClass.UNVERIFIED_HYPOTHESIS,
        )

    def summary_line(self) -> str:
        """One compact line an operator reads first."""
        return f"[{self.severity}] {self.title} — risk {self.risk_score:g}/100: {self.summary}"

    def to_dict(self) -> dict[str, object]:
        """Full, JSON-serialisable projection; the contract every surface renders."""
        return {
            "schema_name": SCHEMA_NAME,
            "schema_version": SCHEMA_VERSION,
            "finding_id": self.finding_id,
            "title": self.title,
            "asset_id": self.asset_id,
            "source": self.source,
            "severity": self.severity,
            "status": self.status,
            "risk_score": self.risk_score,
            "summary": self.summary,
            "risk_factors": [item.to_dict() for item in self.risk_factors],
            "statements": [item.to_dict() for item in self.statements],
            "limits": list(self.limits),
            "verifications": list(self.verifications),
            "cve": list(self.cve),
            "cwe": list(self.cwe),
            "attack": [item.to_dict() for item in self.attack],
            "remediation": self.remediation,
            "run": self.run.model_dump(mode="json") if self.run else None,
        }


def _risk_factors(finding: Finding) -> tuple[RiskFactor, ...]:
    """Reproduce, from the shared constants, why the finding scored as it did.

    ``decisive`` marks the single factor that set the pre-confidence score — the
    base, or a KEV/EPSS floor only when it actually rose above the base — so the
    explanation never claims an escalation that did not change the number.
    """
    if finding.cvss is not None:
        base_value = finding.cvss * 10.0
        base = RiskFactor(
            "cvss-base",
            msg(
                "CVSS %(cvss)s sets the base at %(base_value)s/100.",
                cvss=f"{finding.cvss:g}",
                base_value=f"{base_value:g}",
            ),
        )
    else:
        base_value = SEVERITY_RISK_BASE[finding.severity]
        base = RiskFactor(
            "severity-base",
            msg(
                "No CVSS recorded; the %(severity)s severity band sets the base at "
                "%(base_value)s/100.",
                severity=msg(finding.severity.value),
                base_value=f"{base_value:g}",
            ),
        )

    escalation: RiskFactor | None = None
    escalation_value = base_value
    if finding.kev:
        escalation_value = max(base_value, KEV_RISK_FLOOR)
        note = (
            msg("raises")
            if base_value < KEV_RISK_FLOOR
            else msg("already below the base, so it does not raise")
        )
        escalation = RiskFactor(
            "kev",
            msg(
                "Listed in the CISA KEV catalogue (confirmed in-the-wild exploitation); its "
                "%(kev_risk_floor)s/100 floor %(note)s the score.",
                kev_risk_floor=f"{KEV_RISK_FLOOR:g}",
                note=note,
            ),
        )
    elif finding.epss is not None:
        epss_floor = finding.epss * 100.0
        escalation_value = max(base_value, epss_floor)
        percentile = (
            msg(
                " (≈%(epss_percentile)sth percentile)",
                epss_percentile=f"{finding.epss_percentile * 100:g}",
            )
            if finding.epss_percentile is not None
            else ""
        )
        note = (
            msg("lifts")
            if epss_floor > base_value
            else msg("stays below the base, so it does not lift")
        )
        escalation = RiskFactor(
            "epss",
            msg(
                "EPSS predicts a %(epss)s%% chance of exploitation%(percentile)s; its "
                "%(epss_floor)s/100 floor %(note)s the score.",
                epss=f"{finding.epss * 100:g}",
                percentile=percentile,
                epss_floor=f"{epss_floor:g}",
                note=note,
            ),
        )

    # The decisive factor is the one equal to the pre-confidence maximum.
    decisive_is_escalation = escalation is not None and escalation_value > base_value
    base = RiskFactor(base.factor, base.detail, decisive=not decisive_is_escalation)
    factors: list[RiskFactor] = [base]
    if escalation is not None:
        factors.append(
            RiskFactor(escalation.factor, escalation.detail, decisive=decisive_is_escalation)
        )

    if finding.confidence in CONFIDENCE_RISK_MODIFIER:
        modifier = CONFIDENCE_RISK_MODIFIER[finding.confidence]
        factors.append(
            RiskFactor(
                "confidence",
                msg(
                    "%(confidence)s confidence adjusts the score by %(modifier)s (a nudge, never "
                    "decisive).",
                    confidence=msg(finding.confidence.value.capitalize()),
                    modifier=f"{modifier:+g}",
                ),
            )
        )
    return tuple(factors)


def _summary(finding: Finding, cwes: tuple[str, ...]) -> str:
    """A one-sentence, invention-free précis of what the finding is."""
    what = finding.title
    if cwes:
        what += f" ({', '.join(cwes)})"
    if finding.kev:
        return msg("%(what)s, a vulnerability under confirmed active exploitation.", what=what)
    if finding.epss is not None and finding.epss >= 0.5:
        return msg("%(what)s, with a high predicted likelihood of exploitation.", what=what)
    return f"{what}."


def _statements(
    finding: Finding,
    cves: tuple[str, ...],
    cwes: tuple[str, ...],
    attack: tuple[AttackAssociation, ...],
    run: EngineRun | None,
) -> tuple[Statement, ...]:
    """Build the classified claims, each tagged with how it is known.

    Observed facts (attached evidence, KEV, CVSS, EPSS, structured identifiers) are
    ``observed_evidence``; an identifier parsed from free text is only an
    ``inference``; the risk score is a ``deterministic_result`` of the fields; an
    ATT&CK technique mapped from a CWE is a ``suggested_correlation`` (the technique
    an attacker *would* use against this weakness class, not observed exploitation).
    """
    items: list[Statement] = []
    if run is not None:
        items.append(
            Statement(
                msg(
                    "Reported by %(engine)s in the run of %(moment)s; its evidence is signed "
                    "and verified.",
                    engine=run.engine,
                    moment=f"{run.created_at.astimezone(UTC):%Y-%m-%d %H:%M} UTC",
                ),
                EpistemicClass.OBSERVED_EVIDENCE,
            )
        )
    if finding.evidence:
        items.append(
            Statement(
                msg(
                    "%(evidence)s evidence reference(s) attached to the finding.",
                    evidence=len(finding.evidence),
                ),
                EpistemicClass.OBSERVED_EVIDENCE,
            )
        )
    if finding.kev:
        items.append(
            Statement(
                msg("CISA KEV: confirmed in-the-wild exploitation."),
                EpistemicClass.OBSERVED_EVIDENCE,
            )
        )
    if finding.cvss is not None:
        items.append(
            Statement(
                msg("Vendor/scanner CVSS score of %(cvss)s.", cvss=f"{finding.cvss:g}"),
                EpistemicClass.OBSERVED_EVIDENCE,
            )
        )
    if finding.epss is not None:
        items.append(
            Statement(
                msg("EPSS exploitation probability: %(epss)s%%.", epss=f"{finding.epss * 100:g}"),
                EpistemicClass.OBSERVED_EVIDENCE,
            )
        )
    if cves:
        # A structured field is observed; a text-derived id is only an inference.
        structured = bool(finding.cve)
        items.append(
            Statement(
                msg("Linked CVE(s): %(cves)s.", cves=", ".join(cves))
                if structured
                else msg("Linked CVE(s): %(cves)s (parsed from free text).", cves=", ".join(cves)),
                EpistemicClass.OBSERVED_EVIDENCE if structured else EpistemicClass.INFERENCE,
            )
        )
    if cwes:
        structured = bool(finding.cwe)
        items.append(
            Statement(
                msg("Weakness class(es): %(cwes)s.", cwes=", ".join(cwes))
                if structured
                else msg(
                    "Weakness class(es): %(cwes)s (parsed from free text).", cwes=", ".join(cwes)
                ),
                EpistemicClass.OBSERVED_EVIDENCE if structured else EpistemicClass.INFERENCE,
            )
        )
    items.append(
        Statement(
            msg(
                "Contextual risk score %(risk_score)s/100, computed from the factors above (KEV"
                " > EPSS > CVSS > severity, with a confidence nudge).",
                risk_score=f"{finding.risk_score():g}",
            ),
            EpistemicClass.DETERMINISTIC_RESULT,
        )
    )
    for association in attack:
        items.append(
            Statement(
                msg(
                    "ATT&CK %(technique)s (%(name)s, %(tactic)s) — %(source)s CWE mapping, "
                    "%(confidence)s confidence; the technique an attacker would use, not observed "
                    "exploitation.",
                    technique=association.technique,
                    name=association.name,
                    tactic=association.tactic,
                    source=msg(association.source.value),
                    confidence=msg(association.confidence.value),
                ),
                EpistemicClass.SUGGESTED_CORRELATION,
            )
        )
    return tuple(items)


def _verifications(
    finding: Finding,
    cves: tuple[str, ...],
    cwes: tuple[str, ...],
    attack: tuple[AttackAssociation, ...],
) -> tuple[str, ...]:
    """Concrete steps to confirm the finding, one per epistemic gap it carries.

    Each step is the actionable counterpart of a caveat in ``limits``: where a claim
    is derived, suggested or unconfirmed, it names what would turn it into an
    observation. Suggested actions only — never a claim about the target, so they
    carry no epistemic class (every claim lives in ``statements`` with its class).
    """
    steps: list[str] = []
    if attack:
        steps.append(
            msg(
                "Confirm each ATT&CK technique against collected telemetry (e.g. Apollo "
                "detections) before treating it as observed behaviour rather than a "
                "CWE-derived lead."
            )
        )
    if not finding.cve and cves:
        steps.append(
            msg(
                "Confirm the CVE id(s) parsed from free text and record them in the structured "
                "`cve` field, so the match is no longer only an inference."
            )
        )
    if not finding.cwe and cwes:
        steps.append(
            msg(
                "Confirm the CWE id(s) parsed from free text against the actual weakness, not "
                "only the text match."
            )
        )
    if not finding.evidence:
        steps.append(
            msg(
                "Attach a custody-tracked evidence artifact (an `olympus.evidence` reference) so "
                "the finding is independently verifiable, not resting on its source's report alone."
            )
        )
    if finding.kev:
        steps.append(
            msg(
                "KEV records in-the-wild exploitation externally; confirm this asset is actually "
                "affected and reachable with an authorized check before acting on that risk floor."
            )
        )
    if finding.status is FindingStatus.NEW:
        steps.append(msg("Validate the finding on the asset to move it past the NEW triage state."))
    if finding.confidence is None or finding.confidence is Confidence.LOW:
        steps.append(
            msg("Re-test to raise confidence before acting; treat it as a lead until confirmed.")
        )
    return tuple(steps)


def explain_finding(finding: Finding, *, run: EngineRun | None = None) -> FindingExplanation:
    """Derive the shared :class:`FindingExplanation` from a finding's own fields.

    Pure and deterministic: no network, no scanning, nothing invented. The
    ``risk_score`` is the finding's authoritative :meth:`~Finding.risk_score`, and
    ``risk_factors`` reproduce how that number was reached from the same shared
    constants. Each claim in ``statements`` carries its epistemic class; ``limits``
    names the caveats. ``run`` adds the engine, version and command of the run that
    reported the finding; it is accepted only as verified evidence (:class:`EngineRun`).
    """
    view = FindingView(finding)
    cves = tuple(view.cves)
    cwes = tuple(view.cwes)
    attack = associate_attack(finding).associations

    limits: list[str] = [
        msg(
            "Derived only from the finding's stored fields — no new scanning or "
            "network lookup was performed."
        ),
    ]
    if run is None:
        limits.append(
            msg(
                "No verified evidence of the run is available: the engine version and command "
                "are unknown here."
            )
        )
    else:
        if run.state != "live":
            limits.append(msg("The run was simulated: no engine contacted the target."))
        if run.partial:
            limits.append(msg("The run was partial: other findings may be missing."))
    if attack:
        limits.append(
            msg(
                "ATT&CK techniques are suggested from the CWE→ATT&CK map, not evidence "
                "of exploitation; confirm against telemetry before treating them as fact."
            )
        )
    if finding.cvss is None:
        limits.append(msg("No CVSS recorded; the base comes from the severity band alone."))
    if not finding.cve and cves:
        limits.append(msg("CVE id(s) were parsed from free text, not a structured field."))
    if not finding.cwe and cwes:
        limits.append(msg("CWE id(s) were parsed from free text, not a structured field."))
    if not finding.evidence:
        limits.append(
            msg("No evidence is attached; the finding rests on its source's report alone.")
        )
    if finding.confidence is None:
        limits.append(msg("No confidence was recorded for this finding."))
    elif finding.confidence is Confidence.LOW:
        limits.append(msg("Confidence is low: treat as a lead to verify, not a confirmed issue."))

    return FindingExplanation(
        finding_id=finding.finding_id,
        title=finding.title,
        asset_id=finding.asset_id,
        source=finding.source.value,
        severity=finding.severity.value,
        status=finding.status.value,
        risk_score=finding.risk_score(),
        summary=_summary(finding, cwes),
        risk_factors=_risk_factors(finding),
        statements=_statements(finding, cves, cwes, attack, run),
        limits=tuple(limits),
        verifications=_verifications(finding, cves, cwes, attack),
        cve=cves,
        cwe=cwes,
        attack=attack,
        remediation=finding.remediation or None,
        run=run,
    )


def explanations_document(findings: Sequence[Finding]) -> dict[str, object]:
    """Build a versioned document of one explanation per finding (``EXPL-2``).

    This is the companion a Vulcan report writes beside its JSON, and it reuses the
    exact same :func:`explain_finding` core as the CLI and the API, so the report,
    the CLI and the API can never disagree about a finding's explanation. Order is
    preserved from the input (reports pass their already-ranked findings).
    """
    return {
        "schema_name": EXPLANATIONS_SCHEMA_NAME,
        "schema_version": EXPLANATIONS_SCHEMA_VERSION,
        "count": len(findings),
        "explanations": [explain_finding(finding).to_dict() for finding in findings],
    }


__all__ = [
    "EXPLANATIONS_SCHEMA_NAME",
    "EXPLANATIONS_SCHEMA_VERSION",
    "SCHEMA_NAME",
    "SCHEMA_VERSION",
    "EngineRun",
    "FindingExplanation",
    "FindingExplanationDocument",
    "FindingExplanationsDocument",
    "RiskFactor",
    "Statement",
    "explain_finding",
    "explanations_document",
]
