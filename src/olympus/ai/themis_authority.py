"""The live bridge between the AI orchestrator and Themis (AI-1 / API-3).

The orchestrator never executes: it delegates every gated step to an injected
:class:`~olympus.ai.orchestrator.ExecutionAuthority`. In unit tests that port is a
double; **in production it is this class**, which maps an ``AgentAction`` onto a
real :class:`~olympus.themis.application.ThemisApplicationService` run. This is
the seam ``API-3`` asks for — it carries no scanning logic of its own, so Themis
stays the single authority for scope, isolation and authorization (ADR-011); the
AI layer only decides *what* to attempt, never *how* to run it.

Two independent checks apply, by design (defense in depth):

* :meth:`authorize` answers the orchestrator's gate — is this action's target in
  the engagement scope, and is the engagement authorized — **without running
  anything**. It loads the real scope file and uses the same canonical
  :func:`~olympus.themis.scope.ensure_allowed` gate every adapter uses, so an
  out-of-scope or unauthorized action is refused before execution.
* :meth:`execute` dispatches a scanner action to the real Themis application,
  which re-loads the scope and re-checks authorization itself before touching an
  engine — the orchestrator's gate is never Themis's only guard.

Non-scanner steps (the planner's read-only ``ingest-findings`` and the
``correlate`` analysis step) touch no engine: they are coordinator-internal, so
:meth:`authorize` allows them and :meth:`execute` returns a benign detail without
calling Themis.

Nothing here weakens a Themis invariant or runs a live scan on its own: a live
run still requires ``authorized`` and ``live_enabled`` to be set deliberately by
the operator who constructs the authority, and Themis still refuses an
unauthorized or out-of-scope target at run time.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from olympus.ai.orchestrator import AgentAction
from olympus.ai.planner import SCAN_PREFIX
from olympus.engines.evidence import Signer
from olympus.themis.application import (
    ThemisApplicationService,
    ThemisRunRequest,
    load_scope,
)
from olympus.themis.model import ScanResult
from olympus.themis.scope import OutOfScopeError, SsrfBlockedError, ensure_allowed


def scanner_of(action_name: str) -> str | None:
    """Return the scanner an action runs, or ``None`` for a coordinator step."""
    if action_name.startswith(SCAN_PREFIX):
        return action_name[len(SCAN_PREFIX) :]
    return None


@dataclass
class ThemisExecutionAuthority:
    """Execute AI orchestrator actions as real Themis scans of one target.

    One authority binds one engagement target and its scope file. Scanner steps
    (`scan:<name>`) run against that target through Themis; coordinator steps run
    as no-ops. ``authorized``/``live_enabled`` must be set deliberately for a live
    run — the default is a scope-checked but non-live posture.
    """

    scope_path: Path
    target: str
    target_kind: str = "host"
    authorized: bool = False
    live_enabled: bool = False
    timeout_seconds: float | None = None
    audit_path: Path | None = None
    #: When both are set, each scan writes a signed evidence manifest under
    #: ``evidence_dir`` (``<scanner>-<n>.evidence.json`` and its ``.sig``).
    evidence_dir: Path | None = None
    evidence_signer: Signer | None = None
    service: ThemisApplicationService = field(default_factory=ThemisApplicationService)
    #: Names of the scan actions this authority actually ran, for inspection.
    executed: list[str] = field(default_factory=list, init=False)
    #: Paths of the signed evidence manifests written, in execution order.
    evidence_written: list[Path] = field(default_factory=list, init=False)
    #: The real :class:`ScanResult` of each executed scan action, so a downstream
    #: consumer (e.g. the AI-4 agents) can read the observed findings it produced.
    results: dict[str, ScanResult] = field(default_factory=dict, init=False)

    def authorize(self, action: AgentAction) -> bool:
        """Whether this action may run: in scope and the engagement authorized.

        Coordinator steps are always allowed (they touch no engine). A scanner
        step is allowed only when the engagement is authorized and its target
        passes the canonical scope gate — loaded from the real scope file, with
        no network activity. Any scope or scope-file problem fails closed.
        """
        if scanner_of(action.name) is None:
            return True
        if not self.authorized:
            return False
        try:
            scope = load_scope(self.scope_path)
            ensure_allowed(
                self.target_kind,
                self.target,
                scope.allowed_hosts,
                scope.allowed_domains,
                scope.allowed_cidrs,
                legacy_suffixes=False,
            )
        except (OutOfScopeError, SsrfBlockedError, ValueError, OSError):
            return False
        return True

    def execute(self, action: AgentAction) -> str:
        """Run a scanner action through the real Themis application.

        A coordinator step returns a benign detail without calling Themis. A
        scanner step dispatches to :class:`ThemisApplicationService`, which
        re-checks authorization and scope before running the engine; its result
        (state and finding count) is returned as the step detail. A Themis
        failure propagates, so the orchestrator records the step as ``failed``.
        """
        scanner = scanner_of(action.name)
        if scanner is None:
            return f"coordinator step: {action.name}"
        evidence_path: Path | None = None
        if self.evidence_dir is not None and self.evidence_signer is not None:
            evidence_path = self.evidence_dir / f"{scanner}-{len(self.executed)}.evidence.json"
        request = ThemisRunRequest(
            scanner=scanner,
            target=self.target,
            target_kind=self.target_kind,
            scope_path=self.scope_path,
            authorized=self.authorized,
            live_enabled=self.live_enabled,
            audit_path=self.audit_path,
            timeout_seconds=self.timeout_seconds,
            evidence_path=evidence_path,
            evidence_signer=self.evidence_signer if evidence_path is not None else None,
        )
        result = self.service.run(request)
        self.executed.append(action.name)
        self.results[action.name] = result
        detail = f"{scanner}: {result.state.value}, {len(result.findings)} finding(s)"
        if evidence_path is not None:
            self.evidence_written.append(evidence_path)
            detail += f", signed evidence {evidence_path.name}"
        return detail
