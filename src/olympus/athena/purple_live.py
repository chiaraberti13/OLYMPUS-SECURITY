"""Live purple generation: turn a *real* authorized scan into a detection outcome.

The offline core in :mod:`olympus.athena.purple` answers "did a rule fire when the
attack telemetry was replayed?" — but it is handed telemetry recorded earlier.
The roadmap residue shared by ``PURPLE-1``, ``VAL-2`` and ``VAL-3`` is the other
half: *generating* that telemetry from a **live, scope-safe, authorized action**
(not a replay) and emitting **signed evidence** of the exercise (``TOOLS-4.5``).

This module closes that half without inventing anything. It takes the
:class:`~olympus.themis.model.ScanResult` a *real* engine produced under the
Themis authority (scope-gated, sandboxed, audited — the same path validated for
``AI-1``) and projects it faithfully into Apollo telemetry: the scan really ran,
so an honest ``network.scan`` event records that a network-service-discovery
action (ATT&CK ``T1046``) occurred against the in-scope target, one event per
open service the scan actually observed. Those events run through the **same**
Apollo engine and the **same** :func:`evaluate_detection_exercise` the offline
core uses — never a parallel one — so the outcome (detected / gap) is produced
exactly as elsewhere. The exercise is then sealed as a versioned, Ed25519-signed
evidence document whose SHA-256 digest is a real evidence reference
(:func:`olympus.core.references.evidence_reference`), so a retest closed through
the ``VAL-2`` lifecycle gate can cite it.

Safety: this module performs **no** network activity itself and runs no tool. It
only reads a ``ScanResult`` that the authorized, sandboxed engine already
produced, and the projection is pure and deterministic. The real action, its
scope check and its isolation live in Themis; the live demonstration is the
opt-in ``live_lab`` suite.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from olympus.apollo.engine import evaluate_stream
from olympus.apollo.rules import DetectionRule
from olympus.athena.purple import PurpleExerciseReport, evaluate_detection_exercise
from olympus.core.enums import Source
from olympus.core.fileio import atomic_write_text
from olympus.core.models import Event
from olympus.core.signing import sign, verify
from olympus.themis.model import ScanResult

SCHEMA_NAME = "olympus.purple-exercise-evidence"
SCHEMA_VERSION = "1.0.0"

#: The telemetry event type a live service-discovery scan projects to. A detection
#: rule covering ``T1046`` fires on ``action == "service-scan"`` events of this type
#: (see ``examples/input/apollo-purple-live``).
SCAN_EVENT_TYPE = "network.scan"

#: Parses a ``tcp``/``udp`` port out of an nmap-style finding title, e.g.
#: ``"Open port 8080/tcp (http) — ..."``. Best-effort: the detection outcome never
#: depends on it; a port that cannot be read is simply omitted from the event.
_PORT_RE = re.compile(r"\b(\d{1,5})/(tcp|udp)\b")


def scan_to_telemetry(result: ScanResult) -> tuple[Event, ...]:
    """Project a real scan result into faithful Apollo telemetry (one event/service).

    Each event records a fact the scan actually established: a network-service
    discovery action ran against ``result.target`` and observed a given service.
    When the scan opened no service, a single event still records that the scan
    ran (the discovery action itself is the telemetry). The projection is pure and
    deterministic; it fabricates nothing beyond what the result already carries.
    """
    target = result.target
    engine = result.scanner
    events: list[Event] = []
    for finding in result.findings:
        attributes = {
            "action": "service-scan",
            "engine": engine,
            "target": target,
            "observation": finding.title,
        }
        port_match = _PORT_RE.search(finding.title)
        if port_match:
            attributes["port"] = port_match.group(1)
            attributes["transport"] = port_match.group(2)
        events.append(
            Event(
                event_type=SCAN_EVENT_TYPE,
                source=Source.THEMIS,
                asset_id=finding.asset_id,
                attributes=attributes,
            )
        )
    if not events:
        events.append(
            Event(
                event_type=SCAN_EVENT_TYPE,
                source=Source.THEMIS,
                attributes={
                    "action": "service-scan",
                    "engine": engine,
                    "target": target,
                    "observation": "no open service observed",
                },
            )
        )
    return tuple(events)


def _rule_set_digest(rules: Sequence[DetectionRule]) -> str:
    """A stable SHA-256 over the identity of the detection set (order-independent)."""
    identity = sorted(
        (
            {
                "rule_id": rule.rule_id,
                "event_type": rule.event_type,
                "mitre_attack": sorted(rule.mitre_attack),
            }
            for rule in rules
        ),
        key=lambda entry: str(entry["rule_id"]),
    )
    payload = json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(payload).hexdigest()


def _telemetry_digest(events: Sequence[Event]) -> str:
    """A stable SHA-256 over the projected telemetry (ids and timestamps excluded)."""
    payload = json.dumps(
        [
            {
                "event_type": event.event_type,
                "source": event.source.value,
                "asset_id": event.asset_id,
                "attributes": event.attributes,
            }
            for event in events
        ],
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    return hashlib.sha256(payload).hexdigest()


@dataclass(frozen=True)
class LiveExerciseEvidence:
    """A versioned, signable record of one live purple detection exercise."""

    target: str
    engine: str
    execution_state: str
    planned_techniques: tuple[str, ...]
    rule_set_sha256: str
    telemetry_sha256: str
    events_total: int
    report: PurpleExerciseReport
    generated_at: str

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_name": SCHEMA_NAME,
            "schema_version": SCHEMA_VERSION,
            "generated_at": self.generated_at,
            "target": self.target,
            "engine": self.engine,
            "execution_state": self.execution_state,
            "planned_techniques": list(self.planned_techniques),
            "rule_set_sha256": self.rule_set_sha256,
            "telemetry_sha256": self.telemetry_sha256,
            "events_total": self.events_total,
            "report": self.report.to_dict(),
        }

    def canonical_bytes(self) -> bytes:
        """The exact bytes that are signed and digested (stable, sorted JSON)."""
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":")).encode()

    def digest(self) -> str:
        """SHA-256 of :meth:`canonical_bytes` — a valid ``VAL-2`` evidence reference."""
        return hashlib.sha256(self.canonical_bytes()).hexdigest()


@dataclass(frozen=True)
class LiveExerciseResult:
    """The outcome of a live exercise plus the (optional) written signed evidence."""

    report: PurpleExerciseReport
    evidence: LiveExerciseEvidence
    #: Where the signed evidence document was written, or ``None`` when unsigned.
    evidence_path: str | None
    #: The evidence digest (a real ``olympus.evidence`` reference), or ``None``.
    evidence_reference: str | None


def run_live_detection_exercise(
    result: ScanResult,
    rules: Sequence[DetectionRule],
    planned_techniques: Iterable[str],
    *,
    private_pem: str | None = None,
    evidence_path: str | None = None,
    now: datetime | None = None,
) -> LiveExerciseResult:
    """Score a real scan against a detection set and seal signed exercise evidence.

    ``result`` is what a real engine produced under the Themis authority (its
    ``state`` is recorded in the evidence, so a non-live result is never passed off
    as live). ``rules`` and ``planned_techniques`` are evaluated through the shared
    Apollo path. When both ``private_pem`` and ``evidence_path`` are given, a
    versioned Ed25519-signed evidence document is written to ``evidence_path`` and
    its detached envelope to ``<evidence_path>.sig``; the returned
    ``evidence_reference`` is the document's SHA-256 digest, accepted by the
    ``VAL-2`` lifecycle gate. Deterministic given ``result``, ``rules`` and ``now``.
    """
    events = scan_to_telemetry(result)
    alerts = evaluate_stream(list(rules), list(events))
    report = evaluate_detection_exercise(alerts, planned_techniques, events_total=len(events))
    moment = (now or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0)
    evidence = LiveExerciseEvidence(
        target=result.target,
        engine=result.scanner,
        execution_state=result.state.value,
        planned_techniques=tuple(o.technique for o in report.outcomes),
        rule_set_sha256=_rule_set_digest(rules),
        telemetry_sha256=_telemetry_digest(events),
        events_total=len(events),
        report=report,
        generated_at=moment.isoformat(),
    )

    written_path: str | None = None
    reference: str | None = None
    if private_pem is not None and evidence_path is not None:
        document = json.dumps(evidence.to_dict(), indent=2, sort_keys=True) + "\n"
        envelope = sign(evidence.canonical_bytes(), private_pem)
        atomic_write_text(Path(evidence_path), document)
        atomic_write_text(Path(f"{evidence_path}.sig"), envelope)
        written_path = evidence_path
        reference = evidence.digest()

    return LiveExerciseResult(
        report=report,
        evidence=evidence,
        evidence_path=written_path,
        evidence_reference=reference,
    )


def verify_signed_evidence(evidence_path: str, *, public_pem: str) -> bool:
    """Verify the detached signature of a written live-exercise evidence document.

    Reads ``evidence_path`` and its ``<evidence_path>.sig`` envelope and checks the
    signature over the document's canonical bytes with the **trusted** public key.
    The on-disk document is pretty-printed; it is re-canonicalised before
    verification so formatting never affects the result.
    """
    with Path(evidence_path).open(encoding="utf-8") as handle:
        document = json.load(handle)
    with Path(f"{evidence_path}.sig").open(encoding="utf-8") as handle:
        envelope = handle.read()
    canonical = json.dumps(document, sort_keys=True, separators=(",", ":")).encode()
    return verify(canonical, envelope, public_pem=public_pem)


__all__ = [
    "SCAN_EVENT_TYPE",
    "SCHEMA_NAME",
    "SCHEMA_VERSION",
    "LiveExerciseEvidence",
    "LiveExerciseResult",
    "run_live_detection_exercise",
    "scan_to_telemetry",
    "verify_signed_evidence",
]
