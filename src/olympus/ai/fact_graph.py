"""Verifiable shared knowledge for the optional AI layer (ROADMAP ``AI-3``).

The Fact Graph is the AI layer's **memory**: a single, inspectable graph in
which *every* node and edge is an **assertion** carrying its own provenance —
who asserted it, how confident Olympus is (:class:`~olympus.core.enums.Confidence`),
what *kind* of knowledge it is (:class:`~olympus.core.enums.EpistemicClass`, the
shared ``EXPL-1``/``CORR-1`` taxonomy) and which custody evidence backs it. It is
a pure, offline substrate: it reads already-built structures and talks to no
network, so the same inputs always yield the same graph.

It does not run any model and adds no capability of its own; it only *reuses* two
existing substrates, never reimplementing them:

* :class:`olympus.argus.graph.Investigation` — OSINT entities/relationships;
* :class:`olympus.vulcan.correlate.Correlation` — correlations over the shared
  contracts, which already carry a confidence and an epistemic class.

**The load-bearing invariant is non-promotion: a hypothesis is never presented as
a fact.** It is enforced structurally, not by convention — the only way to combine
two assertions about the same node or edge (:meth:`FactGraph.add_node` /
:meth:`FactGraph.add_edge`, and :meth:`FactGraph.merge`) keeps the **weaker**
epistemic class and the **lower** confidence of the two. There is deliberately no
API that raises an assertion's epistemic standing, so a ``suggested_correlation``
lead or an ``unverified_hypothesis`` can never be silently upgraded to
``observed_evidence`` by a later, stronger-looking claim. :meth:`FactGraph.facts`
returns only the demonstrable tier so a caller can show facts without ever leaking
a hypothesis into them.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from olympus.core.enums import Confidence, EpistemicClass

if TYPE_CHECKING:  # pragma: no cover - imported only for type checking
    from olympus.argus.graph import Investigation
    from olympus.vulcan.correlate import Correlation

#: Self-describing header for the serialised graph (not a published catalog
#: contract: the Fact Graph is an internal AI substrate, not a cross-tool boundary).
DOCUMENT_KIND = "olympus.fact-graph"
DOCUMENT_VERSION = "1.0.0"

#: Epistemic standing, strongest (0) to weakest. Mirrors the ordering documented
#: on :class:`~olympus.core.enums.EpistemicClass`; a larger rank is weaker.
_EPISTEMIC_RANK: dict[EpistemicClass, int] = {
    EpistemicClass.OBSERVED_EVIDENCE: 0,
    EpistemicClass.DETERMINISTIC_RESULT: 1,
    EpistemicClass.INFERENCE: 2,
    EpistemicClass.SUGGESTED_CORRELATION: 3,
    EpistemicClass.UNVERIFIED_HYPOTHESIS: 4,
}

#: The two classes that may be shown as established facts. Everything weaker is a
#: lead/hypothesis and is excluded by :meth:`FactGraph.facts`.
_FACT_CLASSES: frozenset[EpistemicClass] = frozenset(
    {EpistemicClass.OBSERVED_EVIDENCE, EpistemicClass.DETERMINISTIC_RESULT}
)

_CONFIDENCE_RANK: dict[Confidence, int] = {
    Confidence.LOW: 0,
    Confidence.MEDIUM: 1,
    Confidence.HIGH: 2,
}

#: An evidence reference only names a real custody artifact when it is an
#: ``olympus.evidence`` custody id (``EVD-YYYY-NNNNN``) or a SHA-256 digest — the
#: same rule Vulcan's correlation engine applies. Free-text scanner diagnostics
#: ("tool=sqlmap") are not artifact references and are dropped, so the graph never
#: presents incidental text as backing evidence.
_EVIDENCE_ID_RE = re.compile(r"EVD-[0-9]{4}-[0-9]{5}")
_SHA256_RE = re.compile(r"[0-9a-fA-F]{64}")


def weaker_epistemic_class(left: EpistemicClass, right: EpistemicClass) -> EpistemicClass:
    """Return the weaker (more cautious) of two epistemic classes."""
    return left if _EPISTEMIC_RANK[left] >= _EPISTEMIC_RANK[right] else right


def _lower_confidence(left: Confidence, right: Confidence) -> Confidence:
    return left if _CONFIDENCE_RANK[left] <= _CONFIDENCE_RANK[right] else right


def _clean_evidence_refs(references: Iterable[str]) -> tuple[str, ...]:
    """Keep only custody ids / digests, deduplicated and deterministically ordered."""
    kept: dict[str, None] = {}
    for reference in references:
        candidate = reference.strip()
        if _EVIDENCE_ID_RE.fullmatch(candidate):
            kept[candidate] = None
        elif _SHA256_RE.fullmatch(candidate):
            kept[candidate.lower()] = None
    return tuple(sorted(kept))


@dataclass(frozen=True)
class Provenance:
    """Why an assertion is believed: source, grading and backing evidence."""

    source: str
    confidence: Confidence
    epistemic_class: EpistemicClass
    statement: str
    evidence_refs: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        # Clean evidence references at the data boundary, so free-text diagnostics
        # are dropped however a Provenance is built (constructor, from_dict,
        # builders or _combine) — the "no fictitious evidence" rule is structural,
        # exactly like non-promotion, not something only the builders honour.
        object.__setattr__(self, "evidence_refs", _clean_evidence_refs(self.evidence_refs))

    def to_dict(self) -> dict[str, object]:
        """A JSON-serialisable projection of this provenance."""
        return {
            "source": self.source,
            "confidence": self.confidence.value,
            "epistemic_class": self.epistemic_class.value,
            "statement": self.statement,
            "evidence_refs": list(self.evidence_refs),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> Provenance:
        """Rebuild a :class:`Provenance` from :meth:`to_dict` output.

        Raises ``ValueError`` on a missing or invalid grading; the caller
        (:meth:`FactGraph.from_dict`) skips such an item rather than crashing, so
        a hand-made or cross-version document can be loaded defensively.
        """
        raw_refs = data.get("evidence_refs", [])
        refs = tuple(str(ref) for ref in raw_refs) if isinstance(raw_refs, list) else ()
        try:
            confidence = Confidence(str(data.get("confidence")))
            epistemic_class = EpistemicClass(str(data.get("epistemic_class")))
        except ValueError as exc:
            raise ValueError(f"invalid provenance grading: {exc}") from exc
        return cls(
            source=str(data.get("source", "")),
            confidence=confidence,
            epistemic_class=epistemic_class,
            statement=str(data.get("statement", "")),
            evidence_refs=refs,
        )


def _combine(existing: Provenance, incoming: Provenance) -> Provenance:
    """Combine two assertions, **never** raising the epistemic standing.

    The result takes the weaker epistemic class and the lower confidence of the
    two, keeps the statement/source of whichever side is the weaker (the cautious
    one; ties keep ``existing``), and unions the backing evidence. This is the one
    place assertions merge, so non-promotion holds for the whole graph.
    """
    weaker = weaker_epistemic_class(existing.epistemic_class, incoming.epistemic_class)
    # The side that defines the (weaker) standing drives the human-facing fields.
    cautious = (
        incoming
        if _EPISTEMIC_RANK[incoming.epistemic_class] > _EPISTEMIC_RANK[existing.epistemic_class]
        else existing
    )
    merged_refs = _clean_evidence_refs((*existing.evidence_refs, *incoming.evidence_refs))
    return Provenance(
        source=cautious.source,
        confidence=_lower_confidence(existing.confidence, incoming.confidence),
        epistemic_class=weaker,
        statement=cautious.statement,
        evidence_refs=merged_refs,
    )


@dataclass(frozen=True)
class FactNode:
    """One node: a typed, valued thing plus the assertion that introduced it."""

    key: str
    kind: str
    value: str
    provenance: Provenance

    def to_dict(self) -> dict[str, object]:
        """A JSON-serialisable projection of this node."""
        return {
            "key": self.key,
            "kind": self.kind,
            "value": self.value,
            "provenance": self.provenance.to_dict(),
        }


@dataclass(frozen=True)
class FactEdge:
    """One directed, labelled edge between two node keys, with its assertion."""

    source_key: str
    target_key: str
    label: str
    provenance: Provenance

    @property
    def id(self) -> tuple[str, str, str]:
        """Stable identity used for deduplication."""
        return (self.source_key, self.target_key, self.label)

    def to_dict(self) -> dict[str, object]:
        """A JSON-serialisable projection of this edge."""
        return {
            "source": self.source_key,
            "target": self.target_key,
            "label": self.label,
            "provenance": self.provenance.to_dict(),
        }


@dataclass
class FactGraph:
    """An inspectable, reproducible graph of provenance-carrying assertions."""

    _nodes: dict[str, FactNode] = field(default_factory=dict)
    _edges: dict[tuple[str, str, str], FactEdge] = field(default_factory=dict)

    @property
    def nodes(self) -> list[FactNode]:
        """Nodes in deterministic (key) order."""
        return [self._nodes[key] for key in sorted(self._nodes)]

    @property
    def edges(self) -> list[FactEdge]:
        """Edges in deterministic (source, target, label) order."""
        return [self._edges[edge_id] for edge_id in sorted(self._edges)]

    def get_node(self, key: str) -> FactNode | None:
        """Return the node with ``key``, or ``None``."""
        return self._nodes.get(key)

    def get_edge(self, source_key: str, target_key: str, label: str) -> FactEdge | None:
        """Return the edge ``source -> target`` labelled ``label``, or ``None``."""
        return self._edges.get((source_key, target_key, label))

    def add_node(self, node: FactNode) -> FactNode:
        """Add ``node``; if the key exists, combine provenance (never promoting)."""
        existing = self._nodes.get(node.key)
        if existing is None:
            self._nodes[node.key] = node
            return node
        combined = FactNode(
            key=existing.key,
            kind=existing.kind,
            value=existing.value,
            provenance=_combine(existing.provenance, node.provenance),
        )
        self._nodes[node.key] = combined
        return combined

    def add_edge(self, edge: FactEdge) -> FactEdge:
        """Add ``edge``; if it exists, combine provenance (never promoting)."""
        existing = self._edges.get(edge.id)
        if existing is None:
            self._edges[edge.id] = edge
            return edge
        combined = FactEdge(
            source_key=existing.source_key,
            target_key=existing.target_key,
            label=existing.label,
            provenance=_combine(existing.provenance, edge.provenance),
        )
        self._edges[edge.id] = combined
        return combined

    def merge(self, other: FactGraph) -> None:
        """Fold ``other`` into this graph, combining shared nodes/edges cautiously."""
        for node in other.nodes:
            self.add_node(node)
        for edge in other.edges:
            self.add_edge(edge)

    def facts(self) -> tuple[tuple[FactNode, ...], tuple[FactEdge, ...]]:
        """Return only the demonstrable tier (observed/deterministic).

        A caller that wants to *show facts* uses this and can never leak a lead or
        a hypothesis into them.
        """
        nodes = tuple(n for n in self.nodes if n.provenance.epistemic_class in _FACT_CLASSES)
        edges = tuple(e for e in self.edges if e.provenance.epistemic_class in _FACT_CLASSES)
        return nodes, edges

    def hypotheses(self) -> tuple[tuple[FactNode, ...], tuple[FactEdge, ...]]:
        """Return the weaker tier: inferences, suggested correlations, hypotheses."""
        nodes = tuple(n for n in self.nodes if n.provenance.epistemic_class not in _FACT_CLASSES)
        edges = tuple(e for e in self.edges if e.provenance.epistemic_class not in _FACT_CLASSES)
        return nodes, edges

    def to_dict(self) -> dict[str, object]:
        """A deterministic, JSON-serialisable projection of the whole graph."""
        return {
            "kind": DOCUMENT_KIND,
            "version": DOCUMENT_VERSION,
            "nodes": [node.to_dict() for node in self.nodes],
            "edges": [edge.to_dict() for edge in self.edges],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> FactGraph:
        """Reconstruct a :class:`FactGraph` from :meth:`to_dict` output (round-trip)."""
        graph = cls()
        raw_nodes = data.get("nodes", [])
        if isinstance(raw_nodes, list):
            for item in raw_nodes:
                if not isinstance(item, Mapping):
                    continue
                provenance = item.get("provenance")
                if not isinstance(provenance, Mapping):
                    continue
                try:
                    parsed = Provenance.from_dict(provenance)
                except ValueError:
                    continue  # malformed grading: skip, like a non-Mapping item
                graph.add_node(
                    FactNode(
                        key=str(item.get("key", "")),
                        kind=str(item.get("kind", "")),
                        value=str(item.get("value", "")),
                        provenance=parsed,
                    )
                )
        raw_edges = data.get("edges", [])
        if isinstance(raw_edges, list):
            for item in raw_edges:
                if not isinstance(item, Mapping):
                    continue
                provenance = item.get("provenance")
                if not isinstance(provenance, Mapping):
                    continue
                try:
                    parsed = Provenance.from_dict(provenance)
                except ValueError:
                    continue  # malformed grading: skip, like a non-Mapping item
                graph.add_edge(
                    FactEdge(
                        source_key=str(item.get("source", "")),
                        target_key=str(item.get("target", "")),
                        label=str(item.get("label", "")),
                        provenance=parsed,
                    )
                )
        return graph


def from_investigation(
    investigation: Investigation,
    *,
    source: str = "argus.investigation",
    confidence: Confidence = Confidence.MEDIUM,
    node_class: EpistemicClass = EpistemicClass.OBSERVED_EVIDENCE,
    edge_class: EpistemicClass = EpistemicClass.INFERENCE,
    evidence_refs: Mapping[str, Sequence[str]] | None = None,
) -> FactGraph:
    """Build a Fact Graph from an Argus investigation (reusing, not copying, it).

    Entity values are recorded observations, so they default to
    ``observed_evidence``. A relationship is a *pivot* a transform derived and may
    be wrong, so edges default to the more cautious ``inference`` rather than
    claiming a deterministic result; a caller with stronger grounds can pass a
    different ``edge_class`` (it is still subject to non-promotion on merge).
    ``evidence_refs`` optionally maps an entity id to custody references.
    """
    refs_by_entity = evidence_refs or {}
    graph = FactGraph()
    for entity in investigation.entities:
        graph.add_node(
            FactNode(
                key=entity.id,
                kind=f"entity:{entity.entity_type.value}",
                value=entity.value,
                provenance=Provenance(
                    source=f"{source}:{entity.discovered_by}",
                    confidence=confidence,
                    epistemic_class=node_class,
                    statement=(
                        f"{entity.entity_type.value} {entity.value} "
                        f"recorded by {entity.discovered_by}"
                    ),
                    evidence_refs=_clean_evidence_refs(refs_by_entity.get(entity.id, ())),
                ),
            )
        )
    for relationship in investigation.relationships:
        graph.add_edge(
            FactEdge(
                source_key=relationship.source_id,
                target_key=relationship.target_id,
                label=relationship.label,
                provenance=Provenance(
                    source=source,
                    confidence=confidence,
                    epistemic_class=edge_class,
                    statement=(
                        f"{relationship.source_id} {relationship.label} {relationship.target_id}"
                    ),
                ),
            )
        )
    return graph


def from_correlations(
    correlations: Sequence[Correlation],
    *,
    source: str = "vulcan.correlate",
) -> FactGraph:
    """Build a Fact Graph from Vulcan correlations, preserving each one's grading.

    Each correlation becomes a ``correlation`` node (keyed ``kind:key``) linked
    from every member finding by an edge labelled with the correlation kind. The
    correlation's own :class:`~olympus.core.enums.Confidence` and
    :class:`~olympus.core.enums.EpistemicClass` are carried through unchanged — a
    ``suggested_correlation`` lead or an ``unverified_hypothesis`` stays exactly
    that, never promoted. A ``shared-evidence`` correlation's key is a custody
    reference, so it is attached as backing evidence.
    """
    graph = FactGraph()
    for correlation in correlations:
        correlation_key = f"correlation:{correlation.kind}:{correlation.key}"
        evidence = (correlation.key,) if correlation.kind == "shared-evidence" else ()
        provenance = Provenance(
            source=f"{source}:{correlation.kind}",
            confidence=correlation.confidence,
            epistemic_class=correlation.epistemic_class,
            statement=correlation.reason,
            evidence_refs=_clean_evidence_refs(evidence),
        )
        graph.add_node(
            FactNode(
                key=correlation_key,
                kind="correlation",
                value=correlation.key,
                provenance=provenance,
            )
        )
        for member in correlation.members:
            member_key = f"finding:{member}"
            graph.add_node(
                FactNode(
                    key=member_key,
                    kind="finding",
                    value=member,
                    provenance=Provenance(
                        source=f"{source}:{correlation.kind}",
                        confidence=correlation.confidence,
                        epistemic_class=correlation.epistemic_class,
                        statement=f"finding {member} participates in {correlation.kind}",
                        evidence_refs=provenance.evidence_refs,
                    ),
                )
            )
            graph.add_edge(
                FactEdge(
                    source_key=member_key,
                    target_key=correlation_key,
                    label=correlation.kind,
                    provenance=provenance,
                )
            )
    return graph


__all__ = [
    "DOCUMENT_KIND",
    "DOCUMENT_VERSION",
    "FactEdge",
    "FactGraph",
    "FactNode",
    "Provenance",
    "from_correlations",
    "from_investigation",
    "weaker_epistemic_class",
]
