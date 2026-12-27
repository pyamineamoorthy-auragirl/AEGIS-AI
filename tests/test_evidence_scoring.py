
import sys
from pathlib import Path

import pytest

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "src" / "scoring"),
)

from risk_scorer import calculate_risk_score


def test_two_reports_with_reliable_source():
    result = calculate_risk_score(
        feed_reports=2,
        source_reliability=0.8,
        independently_confirmed=False,
    )
    assert result["risk_score"] == 49
    assert result["risk_level"] == "medium"


def test_three_reports_and_confirmation():
    result = calculate_risk_score(
        feed_reports=3,
        source_reliability=0.9,
        independently_confirmed=True,
    )
    assert result["risk_score"] == 97
    assert result["risk_level"] == "high"


def test_no_evidence_is_not_high_risk():
    result = calculate_risk_score()
    assert result["risk_score"] == 0
    assert result["risk_level"] == "low"


def test_negative_report_count_rejected():
    with pytest.raises(ValueError):
        calculate_risk_score(feed_reports=-1)


def test_reliability_out_of_range_rejected():
    with pytest.raises(ValueError):
        calculate_risk_score(source_reliability=1.5)


def test_score_never_exceeds_100():
    result = calculate_risk_score(
        feed_reports=10,
        source_reliability=1.0,
        independently_confirmed=True,
    )
    assert result["risk_score"] == 100
