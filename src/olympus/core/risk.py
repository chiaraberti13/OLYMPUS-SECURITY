"""How intrusive an operation is, and what an engagement allows.

The classes belong to the shared kernel because an engagement manifest, a scanner, a
preview and a job all compare them; none of these should depend on another for that.
"""

from __future__ import annotations

from enum import StrEnum


class RiskClass(StrEnum):
    """How intrusive one scanner is against a target, worst-case.

    The ordering is meaningful: ``PASSIVE < ACTIVE < INTRUSIVE <
    DESTRUCTIVE_PROHIBITED``. The first three drive how much friction the guided
    flow puts in front of a launch. ``DESTRUCTIVE_PROHIBITED`` is different in
    kind: it is a **declared product boundary**, not a launchable class — no
    catalogued scanner carries it, and :func:`within_product_scope` is ``False``
    for it, so a capability classified this way is refused, never run.
    """

    PASSIVE = "passive"
    ACTIVE = "active"
    INTRUSIVE = "intrusive"
    DESTRUCTIVE_PROHIBITED = "destructive-prohibited"


def within_product_scope(risk: RiskClass) -> bool:
    """Return whether a capability of this risk class may ever run.

    Everything up to and including ``INTRUSIVE`` can run under the normal scope
    and authorization gates; ``DESTRUCTIVE_PROHIBITED`` is a declared boundary a
    guardrail refuses, so it is the only class for which this is ``False``.
    """
    return risk is not RiskClass.DESTRUCTIVE_PROHIBITED


#: Ascending rank used to compare risk classes (PASSIVE < ACTIVE < INTRUSIVE <
#: DESTRUCTIVE_PROHIBITED), so a manifest can declare a ceiling it will not exceed.
_RISK_RANK: dict[RiskClass, int] = {
    RiskClass.PASSIVE: 0,
    RiskClass.ACTIVE: 1,
    RiskClass.INTRUSIVE: 2,
    RiskClass.DESTRUCTIVE_PROHIBITED: 3,
}


def risk_within(risk: RiskClass, ceiling: RiskClass) -> bool:
    """Return whether ``risk`` is permitted under a ``ceiling`` risk class.

    Used to gate an operation against an engagement manifest's declared maximum:
    an ``intrusive`` scan is allowed only when the manifest's ceiling is
    ``intrusive`` (or higher), so intrusive capabilities run only when explicitly
    enabled. ``DESTRUCTIVE_PROHIBITED`` is never within scope as a ceiling or an
    operation (see :func:`within_product_scope`).
    """
    if not within_product_scope(risk):
        return False
    return _RISK_RANK[risk] <= _RISK_RANK[ceiling]
