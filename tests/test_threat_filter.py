import pandas as pd

from analysis.build_threat_graph import build_threat_graph
from analysis.threat_filter import filter_threat_graph


def create_test_graph(tmp_path):

    input_file = tmp_path / "scored_iocs.csv"

    df = pd.DataFrame([
        {
            "normalized_indicator": "192.0.2.10",
            "indicator_type": "ip",
            "source": "abuse_feed",
            "risk_score": 90,
            "risk_level": "high",
        },
        {
            "normalized_indicator": "example.com",
            "indicator_type": "domain",
            "source": "dns_feed",
            "risk_score": 50,
            "risk_level": "medium",
        },
        {
            "normalized_indicator": "malicious.example.org",
            "indicator_type": "domain",
            "source": "threat_feed",
            "risk_score": 80,
            "risk_level": "high",
        },
        {
            "normalized_indicator": "safe.example.net",
            "indicator_type": "domain",
            "source": "dns_feed",
            "risk_score": 10,
            "risk_level": "low",
        },
    ])

    df.to_csv(input_file, index=False)

    return build_threat_graph(str(input_file))


# ==========================================================
# ORIGINAL TESTS
# ==========================================================

def test_filter_high_risk(tmp_path):

    graph = create_test_graph(tmp_path)

    results = filter_threat_graph(
        graph,
        risk_level="high",
    )

    assert "ip:192.0.2.10" in results
    assert "domain:malicious.example.org" in results
    assert "domain:example.com" not in results


def test_filter_by_type(tmp_path):

    graph = create_test_graph(tmp_path)

    results = filter_threat_graph(
        graph,
        node_type="domain",
    )

    assert len(results) == 3
    assert "ip:192.0.2.10" not in results


def test_filter_by_source(tmp_path):

    graph = create_test_graph(tmp_path)

    results = filter_threat_graph(
        graph,
        source="dns_feed",
    )

    assert "domain:example.com" in results
    assert "domain:safe.example.net" in results
    assert "ip:192.0.2.10" not in results


def test_combined_filters(tmp_path):

    graph = create_test_graph(tmp_path)

    results = filter_threat_graph(
        graph,
        query="example",
        risk_level="high",
        node_type="domain",
        source="threat_feed",
    )

    assert results == [
        "domain:malicious.example.org"
    ]


def test_query_and_risk_filter(tmp_path):

    graph = create_test_graph(tmp_path)

    results = filter_threat_graph(
        graph,
        query="example",
        risk_level="low",
    )

    assert results == [
        "domain:safe.example.net"
    ]


def test_all_filters_return_all_indicators(tmp_path):

    graph = create_test_graph(tmp_path)

    results = filter_threat_graph(
        graph,
        risk_level="all",
        node_type="all",
        source="all",
    )

    assert len(results) == 4


def test_invalid_risk_level_rejected(tmp_path):

    graph = create_test_graph(tmp_path)

    try:
        filter_threat_graph(
            graph,
            risk_level="critical",
        )
    except ValueError:
        return

    assert False, "Invalid risk level was accepted"


# ==========================================================
# NEW ADVANCED FILTER TESTS
# ==========================================================

def test_filter_unassessed_indicators(tmp_path):

    graph = create_test_graph(tmp_path)

    node = graph.nodes["domain:example.com"]
    node.properties["risk_level"] = "unassessed"
    node.properties["risk_score"] = None

    results = filter_threat_graph(
        graph,
        risk_level="unassessed",
    )

    assert results == ["domain:example.com"]


def test_filter_valid_indicators(tmp_path):

    graph = create_test_graph(tmp_path)

    results = filter_threat_graph(
        graph,
        validation_status="valid",
    )

    assert len(results) == 4


def test_filter_invalid_indicators(tmp_path):

    graph = create_test_graph(tmp_path)

    node = graph.nodes["domain:example.com"]
    node.properties["validation_status"] = "invalid"
    node.properties["is_valid"] = False

    results = filter_threat_graph(
        graph,
        validation_status="invalid",
    )

    assert results == ["domain:example.com"]


def test_filter_independently_confirmed_indicators(tmp_path):

    graph = create_test_graph(tmp_path)

    node = graph.nodes["ip:192.0.2.10"]
    node.properties["independently_confirmed"] = True

    results = filter_threat_graph(
        graph,
        independently_confirmed=True,
    )

    assert results == ["ip:192.0.2.10"]


def test_search_node_properties(tmp_path):

    graph = create_test_graph(tmp_path)

    node = graph.nodes["domain:example.com"]
    node.properties["investigation_status"] = "under_review"

    results = filter_threat_graph(
        graph,
        query="under_review",
    )

    assert results == ["domain:example.com"]