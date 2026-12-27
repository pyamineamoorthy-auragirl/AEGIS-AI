from analysis.threat_graph import ThreatGraph
from analysis.apply_correlations import apply_correlations


def build_test_graph():
    graph = ThreatGraph()

    graph.add_node(
        node_id="ip:10.0.0.1",
        node_type="ip",
        label="10.0.0.1",
        properties={
            "risk_score": 80,
            "risk_level": "high",
        },
    )

    graph.add_node(
        node_id="ip:10.0.0.2",
        node_type="ip",
        label="10.0.0.2",
        properties={
            "risk_score": 75,
            "risk_level": "high",
        },
    )

    graph.add_node(
        node_id="source:TestFeed",
        node_type="source",
        label="TestFeed",
    )

    graph.add_edge(
        source="source:TestFeed",
        target="ip:10.0.0.1",
        relationship="PROVIDED",
    )

    graph.add_edge(
        source="source:TestFeed",
        target="ip:10.0.0.2",
        relationship="PROVIDED",
    )

    return graph


def test_correlations_are_added_as_edges():

    graph = build_test_graph()

    correlations = apply_correlations(graph)

    assert len(correlations) == 1

    correlated_edges = [
        edge
        for edge in graph.edges
        if edge.relationship == "CORRELATED"
    ]

    assert len(correlated_edges) == 1


def test_correlation_edge_contains_strength():

    graph = build_test_graph()

    apply_correlations(graph)

    edge = next(
        edge
        for edge in graph.edges
        if edge.relationship == "CORRELATED"
    )

    assert edge.properties["strength"] >= 1


def test_correlation_edge_contains_reasons():

    graph = build_test_graph()

    apply_correlations(graph)

    edge = next(
        edge
        for edge in graph.edges
        if edge.relationship == "CORRELATED"
    )

    assert isinstance(
        edge.properties["reasons"],
        list,
    )

    assert len(
        edge.properties["reasons"]
    ) >= 1


def test_existing_correlation_is_not_duplicated():

    graph = build_test_graph()

    apply_correlations(graph)

    first_edge_count = len(graph.edges)

    apply_correlations(graph)

    second_edge_count = len(graph.edges)

    assert second_edge_count == first_edge_count


def test_no_correlation_for_empty_graph():

    graph = ThreatGraph()

    correlations = apply_correlations(graph)

    assert correlations == []
    assert len(graph.edges) == 0
