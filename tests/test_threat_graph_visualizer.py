from pathlib import Path

import pandas as pd

from analysis.build_threat_graph import build_threat_graph
from visualization.threat_graph_visualizer import (
    visualize_threat_graph,
)


def create_test_graph(tmp_path):
    input_file = tmp_path / "scored_iocs.csv"

    df = pd.DataFrame([
        {
            "normalized_indicator": "192.0.2.10",
            "indicator_type": "ip",
            "source": "test_source",
            "risk_score": 75,
            "risk_level": "high",
        },
        {
            "normalized_indicator": "example.com",
            "indicator_type": "domain",
            "source": "test_source",
            "risk_score": 25,
            "risk_level": "low",
        },
    ])

    df.to_csv(input_file, index=False)

    return build_threat_graph(str(input_file))


def test_visualization_creates_html(tmp_path):

    graph = create_test_graph(tmp_path)

    output_file = tmp_path / "threat_graph.html"

    visualize_threat_graph(
        graph,
        str(output_file),
    )

    assert output_file.exists()


def test_visualization_html_is_not_empty(tmp_path):

    graph = create_test_graph(tmp_path)

    output_file = tmp_path / "threat_graph.html"

    visualize_threat_graph(
        graph,
        str(output_file),
    )

    assert output_file.stat().st_size > 0


def test_visualization_contains_node_labels(tmp_path):

    graph = create_test_graph(tmp_path)

    output_file = tmp_path / "threat_graph.html"

    visualize_threat_graph(
        graph,
        str(output_file),
    )

    html = output_file.read_text(
        encoding="utf-8"
    )

    assert "192.0.2.10" in html
    assert "example.com" in html
    assert "test_source" in html