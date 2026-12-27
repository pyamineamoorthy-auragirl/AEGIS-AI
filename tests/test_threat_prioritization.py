import pandas as pd
import pytest

from analysis.threat_prioritization import build_threat_priorities


def make_ioc_data():
    return pd.DataFrame([
        {
            "normalized_indicator": "192.0.2.10",
            "indicator_type": "ip",
            "is_valid": True,
            "source": "feed_alpha",
        },
        {
            "normalized_indicator": "192.0.2.10",
            "indicator_type": "ip",
            "is_valid": True,
            "source": "feed_beta",
        },
        {
            "normalized_indicator": "example.com",
            "indicator_type": "domain",
            "is_valid": True,
            "source": "feed_alpha",
        },
        {
            "normalized_indicator": "invalid-value",
            "indicator_type": "unknown",
            "is_valid": False,
            "source": "feed_alpha",
        },
    ])


def make_evidence_data():
    return pd.DataFrame([
        {
            "indicator": "192.0.2.10",
            "source": "evidence_alpha",
            "source_reliability": 0.8,
            "report_count": 2,
            "independently_confirmed": False,
        },
        {
            "indicator": "example.com",
            "source": "evidence_beta",
            "source_reliability": 0.5,
            "report_count": 1,
            "independently_confirmed": False,
        },
    ])


def test_duplicate_iocs_are_combined():
    result = build_threat_priorities(
        make_ioc_data(),
        make_evidence_data(),
    )

    ip_result = result[
        result["indicator"] == "192.0.2.10"
    ]

    assert len(ip_result) == 1
    assert ip_result.iloc[0]["ioc_record_count"] == 2
    assert ip_result.iloc[0]["ioc_sources"] == (
        "feed_alpha; feed_beta"
    )


def test_invalid_iocs_are_excluded():
    result = build_threat_priorities(
        make_ioc_data(),
        make_evidence_data(),
    )

    assert "invalid-value" not in result["indicator"].values


def test_missing_evidence_is_unassessed():
    ioc_data = pd.DataFrame([
        {
            "normalized_indicator": "198.51.100.10",
            "indicator_type": "ip",
            "is_valid": True,
            "source": "feed_alpha",
        }
    ])

    result = build_threat_priorities(
        ioc_data,
        make_evidence_data(),
    )

    assert result.iloc[0]["risk_level"] == "unassessed"
    assert result.iloc[0]["priority_status"] == (
        "insufficient_evidence"
    )
    assert pd.isna(result.iloc[0]["risk_score"])


def test_duplicate_evidence_from_same_source_is_not_counted_twice():
    ioc_data = pd.DataFrame([
        {
            "normalized_indicator": "192.0.2.10",
            "indicator_type": "ip",
            "is_valid": True,
            "source": "feed_alpha",
        }
    ])

    evidence_data = pd.DataFrame([
        {
            "indicator": "192.0.2.10",
            "source": "evidence_alpha",
            "source_reliability": 0.8,
            "report_count": 2,
            "independently_confirmed": False,
        },
        {
            "indicator": "192.0.2.10",
            "source": "evidence_alpha",
            "source_reliability": 0.8,
            "report_count": 2,
            "independently_confirmed": False,
        },
    ])

    result = build_threat_priorities(
        ioc_data,
        evidence_data,
    )

    assert result.iloc[0]["report_count"] == 2
    assert result.iloc[0]["evidence_source_count"] == 1


def test_source_claim_does_not_prove_independent_confirmation():
    ioc_data = pd.DataFrame([
        {
            "normalized_indicator": "203.0.113.10",
            "indicator_type": "ip",
            "is_valid": True,
            "source": "feed_alpha",
        }
    ])

    evidence_data = pd.DataFrame([
        {
            "indicator": "203.0.113.10",
            "source": "evidence_alpha",
            "source_reliability": 0.9,
            "report_count": 3,
            "independently_confirmed": True,
        }
    ])

    result = build_threat_priorities(
        ioc_data,
        evidence_data,
    )

    row = result.iloc[0]

    assert bool(
        row["source_claimed_independent_confirmation"]
    ) is True

    assert bool(row["independently_confirmed"]) is False
    assert row["risk_score"] == 67


def test_priority_ranking():
    result = build_threat_priorities(
        make_ioc_data(),
        make_evidence_data(),
    )

    assert result["priority_rank"].tolist() == [1, 2]
    assert result["risk_score"].tolist() == [49, 25]


def test_missing_required_columns_raise_error():
    with pytest.raises(ValueError):
        build_threat_priorities(
            pd.DataFrame(),
            make_evidence_data(),
        )


def test_invalid_boolean_raises_error():
    ioc_data = make_ioc_data()

    ioc_data["is_valid"] = (
        ioc_data["is_valid"].astype(object)
    )

    ioc_data.loc[0, "is_valid"] = "unknown"

    with pytest.raises(ValueError):
        build_threat_priorities(
            ioc_data,
            make_evidence_data(),
        )