from analysis.threat_graph import ThreatGraph
from analysis.build_timeline import (
    build_investigation_timeline,
)


def create_test_graph():
    graph = ThreatGraph()

    graph.add_node(
        node_id="ip:192.0.2.10",
        node_type="ip",
        label="192.0.2.10",
        properties={
            "risk_score": 50,
            "risk_level": "medium",
        },
    )

    graph.add_node(
        node_id="domain:example.com",
        node_type="domain",
        label="example.com",
        properties={
            "risk_score": 20,
            "risk_level": "low",
        },
    )

    graph.add_node(
        node_id="source:test",
        node_type="source",
        label="test",
    )

    graph.add_edge(
        source="source:test",
        target="ip:192.0.2.10",
        relationship="PROVIDED",
    )

    graph.add_edge(
        source="source:test",
        target="domain:example.com",
        relationship="PROVIDED",
    )

    graph.add_edge(
        source="ip:192.0.2.10",
        target="domain:example.com",
        relationship="CORRELATED",
        properties={
            "strength": 2,
            "reasons": [
                "shared source: test",
                "shared risk evidence",
            ],
        },
    )

    return graph


def test_timeline_is_created():
    graph = create_test_graph()

    timeline = build_investigation_timeline(graph)

    assert timeline is not None
    assert len(timeline.events) > 0


def test_timeline_contains_observation_events():
    graph = create_test_graph()

    timeline = build_investigation_timeline(graph)

    observations = [
        event
        for event in timeline.events
        if event.event_type == "observation"
    ]

    assert len(observations) == 2


def test_timeline_contains_risk_events():
    graph = create_test_graph()

    timeline = build_investigation_timeline(graph)

    risk_events = [
        event
        for event in timeline.events
        if event.event_type == "risk"
    ]

    assert len(risk_events) == 2


def test_timeline_contains_correlation_events():
    graph = create_test_graph()

    timeline = build_investigation_timeline(graph)

    correlation_events = [
        event
        for event in timeline.events
        if event.event_type == "correlation"
    ]

    assert len(correlation_events) == 1


def test_correlation_event_contains_relationship_data():
    graph = create_test_graph()

    timeline = build_investigation_timeline(graph)

    correlation_events = [
        event
        for event in timeline.events
        if event.event_type == "correlation"
    ]

    event = correlation_events[0]

    assert (
        event.properties["related_indicator"]
        == "example.com"
    )

    assert (
        event.properties["correlation_strength"]
        == 2
    )

    assert len(event.properties["reasons"]) == 2


def test_timeline_contains_expected_indicators():
    graph = create_test_graph()

    timeline = build_investigation_timeline(graph)

    indicators = {
        event.indicator
        for event in timeline.events
    }

    assert "192.0.2.10" in indicators
    assert "example.com" in indicators


def test_timeline_events_are_serializable():
    graph = create_test_graph()

    timeline = build_investigation_timeline(graph)

    data = timeline.to_dict()

    assert isinstance(data, list)
    assert len(data) == len(timeline.events)

    assert "event_id" in data[0]
    assert "timestamp" in data[0]
    assert "event_type" in data[0]
    assert "indicator" in data[0]