import math

import pytest

from analysis.threat_graph import ThreatGraph
from analysis.timeline import InvestigationTimeline
from reporting.pdf_report import (
    generate_investigation_report,
    format_score,
)


def test_pdf_report_generation(tmp_path):
    graph = ThreatGraph()
    timeline = InvestigationTimeline()

    graph.add_node(
        node_id="ioc_001",
        node_type="ip",
        label="192.0.2.10",
        properties={
            "is_valid": True,
            "risk_score": 75,
            "risk_level": "high",
        },
    )

    timeline.add_event(
        event_id="event_001",
        timestamp="2026-12-09T10:00:00Z",
        event_type="investigation",
        title="IOC identified",
        description="Suspicious IP identified.",
        indicator="192.0.2.10",
        severity="high",
    )

    output_file = tmp_path / "test_report.pdf"

    generate_investigation_report(
        graph=graph,
        timeline=timeline,
        output_file=output_file,
    )

    assert output_file.exists()
    assert output_file.stat().st_size > 0
    assert output_file.read_bytes().startswith(b"%PDF")


def test_empty_investigation_report(tmp_path):
    graph = ThreatGraph()
    timeline = InvestigationTimeline()

    output_file = tmp_path / "empty_report.pdf"

    generate_investigation_report(
        graph=graph,
        timeline=timeline,
        output_file=output_file,
    )

    assert output_file.exists()
    assert output_file.read_bytes().startswith(b"%PDF")


def test_missing_risk_score_format():
    assert format_score(None) == "Not assessed"
    assert format_score(math.nan) == "Not assessed"


def test_none_graph_raises_error(tmp_path):
    timeline = InvestigationTimeline()

    with pytest.raises(
        ValueError,
        match="Threat graph cannot be None",
    ):
        generate_investigation_report(
            graph=None,
            timeline=timeline,
            output_file=tmp_path / "invalid.pdf",
        )


def test_none_timeline_raises_error(tmp_path):
    graph = ThreatGraph()

    with pytest.raises(
        ValueError,
        match="Investigation timeline cannot be None",
    ):
        generate_investigation_report(
            graph=graph,
            timeline=None,
            output_file=tmp_path / "invalid.pdf",
        )