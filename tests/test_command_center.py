import pandas as pd

from analysis.build_threat_graph import build_threat_graph
from visualization.command_center import (
    build_command_center_data,
)


def create_test_graph(tmp_path):

    input_file = tmp_path / "scored_iocs.csv"

    df = pd.DataFrame([
        {
            "normalized_indicator": "192.0.2.10",
            "indicator_type": "ip",
            "source": "source_a",
            "risk_score": 80,
            "risk_level": "high",
        },
        {
            "normalized_indicator": "example.com",
            "indicator_type": "domain",
            "source": "source_a",
            "risk_score": 50,
            "risk_level": "medium",
        },
        {
            "normalized_indicator": "example.org",
            "indicator_type": "domain",
            "source": "source_b",
            "risk_score": 10,
            "risk_level": "low",
        },
    ])

    df.to_csv(input_file, index=False)

    return build_threat_graph(
        str(input_file)
    )


def test_command_center_counts_nodes(tmp_path):

    graph = create_test_graph(tmp_path)

    data = build_command_center_data(graph)

    assert data["total_indicators"] == 3


def test_command_center_counts_risk_levels(tmp_path):

    graph = create_test_graph(tmp_path)

    data = build_command_center_data(graph)

    assert data["high"] == 1
    assert data["medium"] == 1
    assert data["low"] == 1


def test_command_center_counts_graph_structure(tmp_path):

    graph = create_test_graph(tmp_path)

    data = build_command_center_data(graph)

    assert data["total_nodes"] == 5
    assert data["total_edges"] == 3