from analysis.threat_graph import ThreatGraph
from analysis.threat_correlation import correlate_threats


def apply_correlations(graph: ThreatGraph) -> list[dict]:
    """
    Detect correlations between threat indicators and add
    CORRELATED relationships to the threat graph.

    Returns the correlation records that were applied.
    """

    correlations = correlate_threats(graph)

    existing_edges = {
        (
            edge.source,
            edge.target,
            edge.relationship,
        )
        for edge in graph.edges
    }

    applied_correlations = []

    for correlation in correlations:

        source = correlation["source"]
        target = correlation["target"]

        edge_key = (
            source,
            target,
            "CORRELATED",
        )

        if edge_key in existing_edges:
            continue

        graph.add_edge(
            source=source,
            target=target,
            relationship="CORRELATED",
            properties={
                "strength": correlation["strength"],
                "reasons": correlation["reasons"],
            },
        )

        existing_edges.add(edge_key)

        applied_correlations.append(
            correlation
        )

    return applied_correlations