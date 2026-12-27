
import sys
from pathlib import Path

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "src" / "scoring"),
)

import pytest
from risk_scorer import calculate_risk_score


def test_no_evidence_has_low_score():
    result = calculate_risk_score()
    assert result["risk_score"] == 0
    assert result["risk_level"] == "low"


def test_multiple_reports_and_reliability():
    result = calculate_risk_score(
        feed_reports=2,
        source_reliability=0.8,
    )
    assert result["risk_score"] == 49
    assert result["risk_level"] == "medium"


def test_independent_confirmation():
    result = calculate_risk_score(
        feed_reports=3,
        source_reliability=1.0,
        independently_confirmed=True,
    )
    assert result["risk_score"] == 100
    assert result["risk_level"] == "high"


def test_negative_report_count_is_rejected():
    with pytest.raises(ValueError):
        calculate_risk_score(feed_reports=-1)


def test_invalid_reliability_is_rejected():
    with pytest.raises(ValueError):
        calculate_risk_score(source_reliability=1.5)
