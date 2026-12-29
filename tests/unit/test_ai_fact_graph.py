"""Tests for the AI Fact Graph substrate (ROADMAP ``AI-3``).

The acceptance criteria are exercised directly:

* every node and edge cites source + confidence + epistemic class (+ custody
  evidence where it applies);
* **non-promotion** — a hypothesis is never upgraded to a fact, whether by a
  later stronger assertion, by a merge, or by the correlation builder;
* the graph is inspectable and reproducible at parity of input (deterministic
  ``to_dict`` + round-trip);
* the core makes no network call.
"""

from __future__ import annotations

import pytest

from olympus.ai.fact_graph import (
    DOCUMENT_KIND,
    FactEdge,
    FactGraph,
    FactNode,
    Provenance,
    from_correlations,
    from_investigation,
    weaker_epistemic_class,
)
from olympus.argus.graph import Entity, EntityType, Investigation
from olympus.core.enums import Confidence, EpistemicClass
from olympus.vulcan.correlate import Correlation

pytestmark = pytest.mark.unit


def _observed(source: str = "test") -> Provenance:
    return Provenance(
        source=source,
        confidence=Confidence.HIGH,
        epistemic_class=EpistemicClass.OBSERVED_EVIDENCE,
        statement="observed",
    )


def _hypothesis(source: str = "test") -> Provenance:
    return Provenance(
        source=source,
        confidence=Confidence.LOW,
        epistemic_class=EpistemicClass.UNVERIFIED_HYPOTHESIS,
        statement="guessed",
    )


def test_every_node_and_edge_cites_source_confidence_and_epistemic_class() -> None:
    graph = FactGraph()
    graph.add_node(FactNode("n1", "host", "example.com", _observed("argus")))
    graph.add_node(FactNode("n2", "ip", "203.0.113.1", _observed("argus")))
    graph.add_edge(FactEdge("n1", "n2", "resolves_to", _observed("argus")))

    for item in (*graph.nodes, *graph.edges):
        prov = item.provenance
        assert prov.source
        assert isinstance(prov.confidence, Confidence)
        assert isinstance(prov.epistemic_class, EpistemicClass)
        assert prov.statement


def test_evidence_refs_keep_only_custody_ids_and_digests() -> None:
    digest = "a" * 64
    prov = Provenance(
        source="s",
        confidence=Confidence.HIGH,
        epistemic_class=EpistemicClass.OBSERVED_EVIDENCE,
        statement="x",
        evidence_refs=(),
    )
    node = FactNode("k", "finding", "F", prov)
    graph = FactGraph()
    graph.add_node(node)
    # Re-assert with a mix of a real custody id, a digest and free text.
    graph.add_node(
        FactNode(
            "k",
            "finding",
            "F",
            Provenance(
                source="s",
                confidence=Confidence.HIGH,
                epistemic_class=EpistemicClass.OBSERVED_EVIDENCE,
                statement="x",
                evidence_refs=("EVD-2026-00001", digest.upper(), "tool=sqlmap"),
            ),
        )
    )
    refs = graph.get_node("k").provenance.evidence_refs  # type: ignore[union-attr]
    assert "EVD-2026-00001" in refs
    assert digest in refs  # folded to lower-case
    assert "tool=sqlmap" not in refs  # free-text diagnostic dropped


def test_evidence_refs_cleaned_on_a_fresh_add_and_through_from_dict() -> None:
    # Regression: cleaning must happen at the data boundary, not only on
    # re-assertion through _combine. A brand-new node and a reloaded document must
    # both drop free-text diagnostics.
    graph = FactGraph()
    graph.add_node(
        FactNode(
            "k",
            "finding",
            "F",
            Provenance(
                source="s",
                confidence=Confidence.HIGH,
                epistemic_class=EpistemicClass.OBSERVED_EVIDENCE,
                statement="x",
                evidence_refs=("tool=sqlmap", "not-a-ref", "EVD-2026-00001"),
            ),
        )
    )
    node = graph.get_node("k")
    assert node is not None
    assert node.provenance.evidence_refs == ("EVD-2026-00001",)
    # And the same when rebuilt from a serialised document carrying free text.
    reloaded = FactGraph.from_dict(
        {
            "nodes": [
                {
                    "key": "k",
                    "kind": "finding",
                    "value": "F",
                    "provenance": {
                        "source": "s",
                        "confidence": "high",
                        "epistemic_class": "observed_evidence",
                        "statement": "x",
                        "evidence_refs": ["tool=sqlmap", "EVD-2026-00001"],
                    },
                }
            ]
        }
    )
    reloaded_node = reloaded.get_node("k")
    assert reloaded_node is not None
    assert reloaded_node.provenance.evidence_refs == ("EVD-2026-00001",)


def test_from_dict_skips_malformed_provenance_without_crashing() -> None:
    # Regression: a missing or invalid grading must be skipped like a non-Mapping
    # item, not raise out of from_dict (defensive load of untrusted documents).
    graph = FactGraph.from_dict(
        {
            "nodes": [
                {"key": "a", "provenance": {}},  # missing grading
                {
                    "key": "b",
                    "provenance": {
                        "confidence": "bogus",
                        "epistemic_class": "observed_evidence",
                    },
                },  # invalid enum value
                {
                    "key": "c",
                    "kind": "ip",
                    "value": "203.0.113.1",
                    "provenance": {
                        "confidence": "high",
                        "epistemic_class": "observed_evidence",
                        "source": "s",
                        "statement": "ok",
                    },
                },  # the one good node
            ],
            "edges": [
                {"source": "x", "target": "y", "label": "l", "provenance": {}},
            ],
        }
    )
    assert [n.key for n in graph.nodes] == ["c"]
    assert graph.edges == []


def test_weaker_epistemic_class_helper() -> None:
    assert (
        weaker_epistemic_class(
            EpistemicClass.OBSERVED_EVIDENCE, EpistemicClass.UNVERIFIED_HYPOTHESIS
        )
        is EpistemicClass.UNVERIFIED_HYPOTHESIS
    )
    assert (
        weaker_epistemic_class(EpistemicClass.INFERENCE, EpistemicClass.DETERMINISTIC_RESULT)
        is EpistemicClass.INFERENCE
    )


def test_adding_a_stronger_assertion_never_promotes_a_hypothesis() -> None:
    graph = FactGraph()
    graph.add_node(FactNode("k", "finding", "F", _hypothesis()))
    # A later, stronger-looking assertion must NOT upgrade the standing.
    graph.add_node(FactNode("k", "finding", "F", _observed()))
    node = graph.get_node("k")
    assert node is not None
    assert node.provenance.epistemic_class is EpistemicClass.UNVERIFIED_HYPOTHESIS
    assert node.provenance.confidence is Confidence.LOW


def test_edge_non_promotion_and_evidence_union() -> None:
    graph = FactGraph()
    graph.add_edge(
        FactEdge(
            "a",
            "b",
            "linked",
            Provenance(
                source="weak",
                confidence=Confidence.LOW,
                epistemic_class=EpistemicClass.SUGGESTED_CORRELATION,
                statement="lead",
                evidence_refs=("EVD-2026-00002",),
            ),
        )
    )
    graph.add_edge(
        FactEdge(
            "a",
            "b",
            "linked",
            Provenance(
                source="strong",
                confidence=Confidence.HIGH,
                epistemic_class=EpistemicClass.DETERMINISTIC_RESULT,
                statement="proved",
                evidence_refs=("EVD-2026-00003",),
            ),
        )
    )
    edge = graph.get_edge("a", "b", "linked")
    assert edge is not None
    assert edge.provenance.epistemic_class is EpistemicClass.SUGGESTED_CORRELATION
    assert edge.provenance.confidence is Confidence.LOW
    assert edge.provenance.source == "weak"  # the cautious side drives the statement/source
    # Evidence is unioned regardless (more references do not raise the standing).
    assert edge.provenance.evidence_refs == ("EVD-2026-00002", "EVD-2026-00003")


def test_facts_excludes_leads_and_hypotheses() -> None:
    graph = FactGraph()
    graph.add_node(FactNode("fact", "ip", "203.0.113.9", _observed()))
    graph.add_node(FactNode("lead", "finding", "F", _hypothesis()))
    fact_nodes, _ = graph.facts()
    hypo_nodes, _ = graph.hypotheses()
    assert [n.key for n in fact_nodes] == ["fact"]
    assert [n.key for n in hypo_nodes] == ["lead"]


def test_merge_combines_shared_nodes_cautiously() -> None:
    left = FactGraph()
    left.add_node(FactNode("k", "finding", "F", _observed()))
    right = FactGraph()
    right.add_node(FactNode("k", "finding", "F", _hypothesis()))
    left.merge(right)
    node = left.get_node("k")
    assert node is not None
    assert node.provenance.epistemic_class is EpistemicClass.UNVERIFIED_HYPOTHESIS


def test_to_dict_is_deterministic_and_round_trips() -> None:
    graph = FactGraph()
    # Insert out of sorted order to prove the projection sorts.
    graph.add_node(FactNode("z", "ip", "203.0.113.2", _observed()))
    graph.add_node(FactNode("a", "host", "example.com", _observed()))
    graph.add_edge(FactEdge("a", "z", "resolves_to", _observed()))

    first = graph.to_dict()
    second = graph.to_dict()
    assert first == second
    assert first["kind"] == DOCUMENT_KIND
    assert [n["key"] for n in first["nodes"]] == ["a", "z"]  # type: ignore[index,union-attr]

    restored = FactGraph.from_dict(first)
    assert restored.to_dict() == first


def test_build_from_investigation_grades_nodes_and_edges() -> None:
    investigation = Investigation("acme")
    domain = investigation.add_entity(Entity(EntityType.DOMAIN, "example.com"))
    ip = investigation.add_entity(Entity(EntityType.IP, "203.0.113.5", discovered_by="dns-resolve"))
    investigation.add_relationship(domain, ip, "resolves_to")

    graph = from_investigation(investigation)
    node = graph.get_node(domain.id)
    assert node is not None
    assert node.provenance.epistemic_class is EpistemicClass.OBSERVED_EVIDENCE
    edge = graph.get_edge(domain.id, ip.id, "resolves_to")
    assert edge is not None
    # A pivot defaults to the cautious INFERENCE, not a claimed deterministic fact.
    assert edge.provenance.epistemic_class is EpistemicClass.INFERENCE


def test_build_from_correlations_preserves_each_grade() -> None:
    correlations = [
        Correlation(
            kind="asset-overlap",
            key="asset-1",
            members=("finding-1", "finding-2"),
            sources=("argus", "themis"),
            reason="two tools agree",
            confidence=Confidence.HIGH,
            epistemic_class=EpistemicClass.DETERMINISTIC_RESULT,
        ),
        Correlation(
            kind="shared-weakness",
            key="CWE-79",
            members=("finding-2", "finding-3"),
            sources=("asset-1", "asset-2"),
            reason="systemic weakness lead",
            confidence=Confidence.LOW,
            epistemic_class=EpistemicClass.UNVERIFIED_HYPOTHESIS,
        ),
    ]
    graph = from_correlations(correlations)

    overlap = graph.get_node("correlation:asset-overlap:asset-1")
    assert overlap is not None
    assert overlap.provenance.epistemic_class is EpistemicClass.DETERMINISTIC_RESULT

    weakness = graph.get_node("correlation:shared-weakness:CWE-79")
    assert weakness is not None
    # The hypothesis stays a hypothesis in the graph — never promoted.
    assert weakness.provenance.epistemic_class is EpistemicClass.UNVERIFIED_HYPOTHESIS

    # The edge from the shared finding keeps the weaker grade on that correlation.
    hypo_edge = graph.get_edge(
        "finding:finding-2", "correlation:shared-weakness:CWE-79", "shared-weakness"
    )
    assert hypo_edge is not None
    assert hypo_edge.provenance.epistemic_class is EpistemicClass.UNVERIFIED_HYPOTHESIS
    fact_nodes, _ = graph.facts()
    assert "correlation:shared-weakness:CWE-79" not in {n.key for n in fact_nodes}


def test_shared_evidence_correlation_attaches_custody_reference() -> None:
    correlations = [
        Correlation(
            kind="shared-evidence",
            key="EVD-2026-00009",
            members=("finding-1", "finding-2"),
            sources=("argus",),
            reason="same artifact",
            confidence=Confidence.HIGH,
            epistemic_class=EpistemicClass.DETERMINISTIC_RESULT,
        )
    ]
    graph = from_correlations(correlations)
    node = graph.get_node("correlation:shared-evidence:EVD-2026-00009")
    assert node is not None
    assert node.provenance.evidence_refs == ("EVD-2026-00009",)


def test_build_makes_no_network_call(forbid_preflight_network) -> None:  # type: ignore[no-untyped-def]
    investigation = Investigation("acme")
    a = investigation.add_entity(Entity(EntityType.DOMAIN, "example.com"))
    b = investigation.add_entity(Entity(EntityType.IP, "203.0.113.5"))
    investigation.add_relationship(a, b, "resolves_to")
    graph = from_investigation(investigation)
    graph.merge(
        from_correlations(
            [
                Correlation(
                    kind="asset-overlap",
                    key="asset-1",
                    members=("finding-1", "finding-2"),
                    sources=("argus", "themis"),
                    reason="r",
                    confidence=Confidence.HIGH,
                    epistemic_class=EpistemicClass.DETERMINISTIC_RESULT,
                )
            ]
        )
    )
    assert graph.to_dict() == FactGraph.from_dict(graph.to_dict()).to_dict()
