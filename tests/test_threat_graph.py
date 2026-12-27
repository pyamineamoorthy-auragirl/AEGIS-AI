import pytest

from analysis.threat_graph import ThreatGraph


def test_add_node():
    graph = ThreatGraph()

    node = graph.add_node(
        node_id="ip:192.0.2.10",
        node_type="ip",
        label="192.0.2.10",
    )

    assert node.node_id == "ip:192.0.2.10"
    assert node.node_type == "ip"
    assert node.label == "192.0.2.10"


def test_add_edge():
    graph = ThreatGraph()

    graph.add_node(
        node_id="ip:192.0.2.10",
        node_type="ip",
        label="192.0.2.10",
    )

    graph.add_node(
        node_id="source:abuseipdb",
        node_type="source",
        label="AbuseIPDB",
    )

    edge = graph.add_edge(
        source="source:abuseipdb",
        target="ip:192.0.2.10",
        relationship="REPORTED",
    )

    assert edge.source == "source:abuseipdb"
    assert edge.target == "ip:192.0.2.10"
    assert edge.relationship == "REPORTED"


def test_unknown_edge_source_rejected():
    graph = ThreatGraph()

    graph.add_node(
        node_id="ip:192.0.2.10",
        node_type="ip",
        label="192.0.2.10",
    )

    with pytest.raises(ValueError):
        graph.add_edge(
            source="unknown",
            target="ip:192.0.2.10",
            relationship="REPORTED",
        )


def test_neighbors():
    graph = ThreatGraph()

    graph.add_node(
        node_id="ip:192.0.2.10",
        node_type="ip",
        label="192.0.2.10",
    )

    graph.add_node(
        node_id="source:abuseipdb",
        node_type="source",
        label="AbuseIPDB",
    )

    graph.add_edge(
        source="source:abuseipdb",
        target="ip:192.0.2.10",
        relationship="REPORTED",
    )

    neighbors = graph.get_neighbors(
        "ip:192.0.2.10"
    )

    assert len(neighbors) == 1
    assert neighbors[0].node_id == "source:abuseipdb"


def test_graph_summary():
    graph = ThreatGraph()

    graph.add_node(
        node_id="ip:192.0.2.10",
        node_type="ip",
        label="192.0.2.10",
    )

    graph.add_node(
        node_id="source:abuseipdb",
        node_type="source",
        label="AbuseIPDB",
    )

    graph.add_edge(
        source="source:abuseipdb",
        target="ip:192.0.2.10",
        relationship="REPORTED",
    )

    summary = graph.summary()

    assert summary["node_count"] == 2
    assert summary["edge_count"] == 1


def test_graph_to_dict():
    graph = ThreatGraph()

    graph.add_node(
        node_id="ip:192.0.2.10",
        node_type="ip",
        label="192.0.2.10",
        properties={"risk_score": 75},
    )

    output = graph.to_dict()

    assert len(output["nodes"]) == 1
    assert output["nodes"][0]["properties"]["risk_score"] == 75
    assert output["edges"] == []


def test_empty_node_id_rejected():
    graph = ThreatGraph()

    with pytest.raises(ValueError):
        graph.add_node(
            node_id="",
            node_type="ip",
            label="192.0.2.10",
        )