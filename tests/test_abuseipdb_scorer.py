import sys
from pathlib import Path

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "src" / "scoring"),
)

import pytest
from abuseipdb_scorer import calculate_abuseipdb_risk_score


def test_zero_confidence_is_low():
    result = calculate_abuseipdb_risk_score(
        abuse_confidence_score=0,
        total_reports=247,
    )

    assert result["risk_score"] == 0
    assert result["risk_level"] == "low"


def test_medium_confidence():
    result = calculate_abuseipdb_risk_score(
        abuse_confidence_score=50,
        total_reports=10,
    )

    assert result["risk_score"] == 50
    assert result["risk_level"] == "medium"


def test_high_confidence():
    result = calculate_abuseipdb_risk_score(
        abuse_confidence_score=85,
        total_reports=20,
    )

    assert result["risk_score"] == 85
    assert result["risk_level"] == "high"


def test_report_count_does_not_increase_score():
    result = calculate_abuseipdb_risk_score(
        abuse_confidence_score=0,
        total_reports=500,
    )

    assert result["risk_score"] == 0


def test_invalid_confidence_is_rejected():
    with pytest.raises(ValueError):
        calculate_abuseipdb_risk_score(
            abuse_confidence_score=120
        )