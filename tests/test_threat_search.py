import pandas as pd

from analysis.build_threat_graph import build_threat_graph
from analysis.threat_search import search_threat_graph


def create_test_graph(tmp_path):

    input_file = tmp_path / "scored_iocs.csv"

    df = pd.DataFrame([
        {
            "normalized_indicator": "192.0.2.10",
            "indicator_type": "ip",
            "source": "abuse_feed",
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
        {
            "normalized_indicator": "malicious.example.org",
            "indicator_type": "domain",
            "source": "threat_feed",
            "risk_score": 70,
            "risk_level": "high",
        },
    ])

    df.to_csv(input_file, index=False)

    return build_threat_graph(str(input_file))


def test_search_exact_indicator(tmp_path):

    graph = create_test_graph(tmp_path)

    results = search_threat_graph(
        graph,
        "192.0.2.10",
    )

    assert results == ["ip:192.0.2.10"]


def test_search_partial_indicator(tmp_path):

    graph = create_test_graph(tmp_path)

    results = search_threat_graph(
        graph,
        "example",
    )

    assert "domain:example.com" in results
    assert "domain:malicious.example.org" in results


def test_search_is_case_insensitive(tmp_path):

    graph = create_test_graph(tmp_path)

    results = search_threat_graph(
        graph,
        "EXAMPLE.COM",
    )

    assert results == ["domain:example.com"]


def test_search_by_node_type(tmp_path):

    graph = create_test_graph(tmp_path)

    results = search_threat_graph(
        graph,
        "domain",
    )

    assert "domain:example.com" in results
    assert "domain:malicious.example.org" in results


def test_empty_search_returns_no_results(tmp_path):

    graph = create_test_graph(tmp_path)

    results = search_threat_graph(
        graph,
        "",
    )

    assert results == []