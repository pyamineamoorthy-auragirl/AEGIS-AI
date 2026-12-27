from collections import defaultdict

from analysis.threat_graph import ThreatGraph


def collect_indicator_sources(graph: ThreatGraph) -> dict:
    """Build an indicator-to-source mapping."""

    sources_by_indicator = defaultdict(set)

    for edge in graph.edges:

        source_node = graph.nodes.get(edge.source)
        target_node = graph.nodes.get(edge.target)

        if source_node is None or target_node is None:
            continue

        if source_node.node_type != "source":
            continue

        if target_node.node_type == "source":
            continue

        sources_by_indicator[edge.target].add(
            source_node.label
        )

    return sources_by_indicator


def collect_relationship_evidence(graph: ThreatGraph) -> dict:
    """Collect evidence metadata for each graph relationship."""

    evidence_by_pair = defaultdict(list)

    for edge in graph.edges:

        pair = (edge.source, edge.target)

        evidence = {
            "relationship": edge.relationship,
            "evidence_type": edge.properties.get(
                "evidence_type",
                "unspecified",
            ),
            "evidence_class": edge.properties.get(
                "evidence_class",
                "unspecified",
            ),
            "evidence_description": edge.properties.get(
                "evidence_description",
                "",
            ),
            "is_direct_evidence": edge.properties.get(
                "is_direct_evidence",
                False,
            ),
        }

        evidence_by_pair[pair].append(evidence)

    return evidence_by_pair


def correlate_threats(graph: ThreatGraph) -> list[dict]:
    """
    Identify explainable relationships between valid indicators.

    Correlation signals:
    - Shared source
    - Shared risk level
    - Shared indicator type

    Explicit graph-edge evidence is also preserved.

    Contextual similarity does not prove a common attack.
    """

    correlations = []

    indicator_nodes = [
        node
        for node in graph.nodes.values()
        if (
            node.node_type != "source"
            and node.properties.get("is_valid", True) is True
        )
    ]

    sources_by_indicator = collect_indicator_sources(graph)

    relationship_evidence = collect_relationship_evidence(
        graph
    )

    for index, first in enumerate(indicator_nodes):

        for second in indicator_nodes[index + 1:]:

            reasons = []

            # SHARED RISK LEVEL

            first_risk = str(
                first.properties.get(
                    "risk_level",
                    "unscored",
                )
            ).strip().lower()

            second_risk = str(
                second.properties.get(
                    "risk_level",
                    "unscored",
                )
            ).strip().lower()

            if (
                first_risk == second_risk
                and first_risk not in {
                    "",
                    "unscored",
                    "unknown",
                    "none",
                }
            ):

                reasons.append(
                    f"shared risk level: {first_risk}"
                )

            # SHARED INDICATOR TYPE

            if first.node_type == second.node_type:

                reasons.append(
                    f"shared indicator type: {first.node_type}"
                )

            # SHARED INTELLIGENCE SOURCE

            first_sources = sources_by_indicator.get(
                first.node_id,
                set(),
            )

            second_sources = sources_by_indicator.get(
                second.node_id,
                set(),
            )

            shared_sources = (
                first_sources & second_sources
            )

            if shared_sources:

                reasons.append(
                    "shared source: "
                    + ", ".join(sorted(shared_sources))
                )

            # EXPLICIT RELATIONSHIP EVIDENCE

            direct_evidence = (
                relationship_evidence.get(
                    (first.node_id, second.node_id),
                    [],
                )
                +
                relationship_evidence.get(
                    (second.node_id, first.node_id),
                    [],
                )
            )

            for evidence in direct_evidence:

                description = evidence.get(
                    "evidence_description",
                    "",
                )

                if description:

                    reasons.append(
                        f"relationship evidence: {description}"
                    )

            # CREATE CORRELATION RESULT

            if reasons:

                if direct_evidence:

                    relationship_class = (
                        "direct_relationship_evidence"
                    )

                elif shared_sources:

                    relationship_class = (
                        "shared_source_context"
                    )

                else:

                    relationship_class = (
                        "contextual_similarity"
                    )

                correlations.append({

                    "source": first.node_id,

                    "target": second.node_id,

                    "strength": len(reasons),

                    "reasons": reasons,

                    "relationship_class": relationship_class,

                    "has_shared_source": bool(
                        shared_sources
                    ),

                    "direct_evidence": direct_evidence,

                })

    return correlations