import pandas as pd

from analysis.build_threat_graph import build_threat_graph
from analysis.threat_correlation import correlate_threats


def create_test_graph(tmp_path):

    input_file = tmp_path / "scored_iocs.csv"

    df = pd.DataFrame([
        {
            "normalized_indicator": "192.0.2.10",
            "indicator_type": "ip",
            "source": "threat_feed",
            "risk_score": 90,
            "risk_level": "high",
        },
        {
            "normalized_indicator": "192.0.2.20",
            "indicator_type": "ip",
            "source": "threat_feed",
            "risk_score": 80,
            "risk_level": "high",
        },
        {
            "normalized_indicator": "example.com",
            "indicator_type": "domain",
            "source": "dns_feed",
            "risk_score": 50,
            "risk_level": "medium",
        },
    ])

    df.to_csv(input_file, index=False)

    return build_threat_graph(
        str(input_file)
    )


def test_shared_source_creates_correlation(tmp_path):

    graph = create_test_graph(tmp_path)

    results = correlate_threats(graph)

    pair = {
        results[0]["source"],
        results[0]["target"],
    }

    assert pair == {
        "ip:192.0.2.10",
        "ip:192.0.2.20",
    }


def test_shared_risk_and_type_increase_strength(tmp_path):

    graph = create_test_graph(tmp_path)

    results = correlate_threats(graph)

    correlation = next(
        result
        for result in results
        if {
            result["source"],
            result["target"],
        } == {
            "ip:192.0.2.10",
            "ip:192.0.2.20",
        }
    )

    assert correlation["strength"] >= 3


def test_shared_source_reason_is_explained(tmp_path):

    graph = create_test_graph(tmp_path)

    results = correlate_threats(graph)

    correlation = next(
        result
        for result in results
        if {
            result["source"],
            result["target"],
        } == {
            "ip:192.0.2.10",
            "ip:192.0.2.20",
        }
    )

    assert any(
        "shared source" in reason
        for reason in correlation["reasons"]
    )


def test_different_domain_does_not_share_source(tmp_path):

    graph = create_test_graph(tmp_path)

    results = correlate_threats(graph)

    domain_pairs = [
        result
        for result in results
        if (
            "domain:example.com"
            in {
                result["source"],
                result["target"],
            }
        )
    ]

    assert domain_pairs == []


def test_empty_graph_returns_no_correlations():

    from analysis.threat_graph import ThreatGraph

    graph = ThreatGraph()

    results = correlate_threats(graph)

    assert results == []