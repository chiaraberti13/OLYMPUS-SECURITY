"""Deterministic task planner for the AI layer (AI-1, ADR-012 / DEC-14).

The planner compiles a **declarative goal** — a target and the scanners the
operator wants run — into the ``AgentAction`` graph that the
:class:`~olympus.ai.orchestrator.Orchestrator` schedules. It is the missing
upstream half of the coordinator: today a caller hand-builds the action graph;
the planner builds it from intent, correctly ordered and correctly classified,
so the orchestrator's DEC-14 gating always applies to it.

Everything here is **pure, offline and deterministic**: no model, no network, no
opaque choices — the same request always yields the same graph. It adds no
capability of its own and reuses the single reviewed risk classification in
:mod:`olympus.integrations.activity`; it never re-derives risk locally.

It is **fail-closed by construction**:

* an unknown or duplicated scanner, an empty scanner list or a blank target is
  refused (:class:`PlanError`) — a malformed goal never becomes a graph;
* each scanner step's :class:`~olympus.ai.orchestrator.ActionClass` is derived
  from the scanner's reviewed :class:`~olympus.core.risk.RiskClass`, mapped so
  risk is never understated: a passive **or** active scanner becomes an
  ``ACTIVE`` step (it still runs an engine and needs the authority's in-scope
  authorization), an intrusive scanner becomes a ``DESTRUCTIVE`` step (it needs
  human approval on top), and a prohibited class is refused outright — the
  planner will not schedule a prohibited action;
* scanner steps depend on the read-only ``ingest-findings`` step (when present),
  so reconnaissance context is gathered before any engine runs, and the
  ``correlate`` analysis step depends on every scan, so it never runs on partial
  input.

Building a plan executes nothing, so it is not itself gated by the AI feature
flag (like the fact graph and the eval harness, it is a pure substrate); the
orchestrator that *runs* the plan stays gated and fail-closed.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from olympus.ai.orchestrator import ActionClass, AgentAction, OrchestratorError
from olympus.core.risk import RiskClass
from olympus.integrations.activity import profile

#: Upper bound on scanners in one plan, so a goal cannot expand into an unbounded
#: graph. The whole vendored catalogue is far smaller than this.
MAX_SCANNERS = 64

#: Reviewed risk class → the authority an engine run of that class needs. Mapped
#: so risk is never understated: passive recon still reaches out and still needs
#: authorization, and an intrusive engine needs human approval on top.
#: ``RiskClass.DESTRUCTIVE_PROHIBITED`` is deliberately absent — the planner
#: refuses to schedule a prohibited action rather than mapping it to anything.
_RISK_TO_ACTION: dict[RiskClass, ActionClass] = {
    RiskClass.PASSIVE: ActionClass.ACTIVE,
    RiskClass.ACTIVE: ActionClass.ACTIVE,
    RiskClass.INTRUSIVE: ActionClass.DESTRUCTIVE,
}

#: Fixed names of the non-scanner steps, so a caller can find them in the trail.
INGEST_STEP = "ingest-findings"
CORRELATE_STEP = "correlate"
#: Prefix of a scanner step's name, e.g. ``scan:nmap``.
SCAN_PREFIX = "scan:"


class PlanError(OrchestratorError):
    """A declarative goal that cannot become a valid, safely-gated action graph."""


@dataclass(frozen=True)
class PlanRequest:
    """A declarative goal: a target and the scanners to run against it.

    ``ingest_findings`` prepends a read-only step the scans depend on (gather
    existing context first); ``correlate`` appends an analysis step that depends
    on every scan (never correlate partial results). Both default on.
    """

    target: str
    scanners: tuple[str, ...]
    ingest_findings: bool = True
    correlate: bool = True


@dataclass(frozen=True)
class Plan:
    """A validated, deterministic action graph plus the goal it came from."""

    target: str
    actions: tuple[AgentAction, ...] = field(default_factory=tuple)

    def names(self) -> tuple[str, ...]:
        return tuple(action.name for action in self.actions)


def action_class_for(scanner: str) -> ActionClass:
    """Return the gating class for a scanner step, derived from its risk class.

    Raises :class:`PlanError` for an unknown scanner or one whose reviewed risk
    class is prohibited, so an unsafe or unrecognised step is never produced.
    """
    activity = profile(scanner)
    if activity is None:
        raise PlanError(f"unknown scanner {scanner!r}: not in the Themis catalogue")
    try:
        return _RISK_TO_ACTION[activity.risk]
    except KeyError as exc:
        raise PlanError(
            f"scanner {scanner!r} has prohibited risk class {activity.risk.value!r}; "
            "the planner will not schedule it"
        ) from exc


def build_plan(request: PlanRequest) -> Plan:
    """Compile a declarative goal into a validated, dependency-ordered action graph.

    Deterministic and fail-closed: a blank target, an empty or over-long scanner
    list, an unknown or duplicated scanner, or a prohibited risk class all raise
    :class:`PlanError` before any action is produced.
    """
    target = request.target.strip()
    if not target:
        raise PlanError("a plan needs a non-empty target")
    if not request.scanners:
        raise PlanError("a plan needs at least one scanner")
    if len(request.scanners) > MAX_SCANNERS:
        raise PlanError(f"a plan may hold at most {MAX_SCANNERS} scanners")

    seen: set[str] = set()
    for scanner in request.scanners:
        if scanner in seen:
            raise PlanError(f"scanner {scanner!r} is listed more than once in the plan")
        seen.add(scanner)

    # Resolve every class first, so an invalid scanner aborts the whole plan
    # before any partial graph is built (fail-closed, all-or-nothing).
    classes = {scanner: action_class_for(scanner) for scanner in request.scanners}

    actions: list[AgentAction] = []
    scan_dependencies: tuple[str, ...] = ()
    if request.ingest_findings:
        actions.append(AgentAction(INGEST_STEP, ActionClass.OBSERVE))
        scan_dependencies = (INGEST_STEP,)

    scan_names: list[str] = []
    for scanner in request.scanners:
        name = f"{SCAN_PREFIX}{scanner}"
        scan_names.append(name)
        actions.append(AgentAction(name, classes[scanner], depends_on=scan_dependencies))

    if request.correlate:
        actions.append(
            AgentAction(CORRELATE_STEP, ActionClass.ANALYZE, depends_on=tuple(scan_names))
        )

    return Plan(target=target, actions=tuple(actions))
