import pandas as pd
import pytest

from analysis.build_threat_graph import build_threat_graph


def test_build_threat_graph(tmp_path):
    input_file = tmp_path / "scored_iocs.csv"

    df = pd.DataFrame([
        {
            "normalized_indicator": "192.0.2.10",
            "indicator_type": "ip",
            "source": "demo_dataset",
            "risk_score": 50,
            "risk_level": "medium",
        }
    ])

    df.to_csv(input_file, index=False)

    graph = build_threat_graph(str(input_file))

    assert "ip:192.0.2.10" in graph.nodes
    assert "source:demo_dataset" in graph.nodes
    assert len(graph.edges) == 1


def test_graph_contains_risk_properties(tmp_path):
    input_file = tmp_path / "scored_iocs.csv"

    df = pd.DataFrame([
        {
            "normalized_indicator": "example.com",
            "indicator_type": "domain",
            "source": "test_source",
            "risk_score": 75,
            "risk_level": "high",
        }
    ])

    df.to_csv(input_file, index=False)

    graph = build_threat_graph(str(input_file))

    node = graph.get_node("domain:example.com")

    assert node is not None
    assert node.properties["risk_score"] == 75
    assert node.properties["risk_level"] == "high"


def test_missing_columns_rejected(tmp_path):
    input_file = tmp_path / "invalid.csv"

    pd.DataFrame([
        {
            "indicator": "192.0.2.10",
        }
    ]).to_csv(input_file, index=False)

    with pytest.raises(ValueError):
        build_threat_graph(str(input_file))