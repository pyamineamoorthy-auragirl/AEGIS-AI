import pytest

from scoring.evidence_fusion import fuse_evidence


def test_fuse_multiple_evidence_signals():
    result = fuse_evidence(
        report_count=5,
        source_reliability=0.8,
        independently_confirmed=True,
        enrichment_confidence=0.9,
    )

    assert result["report_count"] == 5
    assert result["source_reliability"] == 0.8
    assert result["independently_confirmed"] is True
    assert result["enrichment_confidence"] == 0.9
    assert result["evidence_signal_count"] == 4


def test_fuse_empty_evidence():
    result = fuse_evidence()

    assert result["evidence_signal_count"] == 0
    assert result["evidence_signals"] == []


def test_negative_reports_rejected():
    with pytest.raises(ValueError):
        fuse_evidence(report_count=-1)


def test_invalid_reliability_rejected():
    with pytest.raises(ValueError):
        fuse_evidence(source_reliability=1.5)


def test_invalid_confidence_rejected():
    with pytest.raises(ValueError):
        fuse_evidence(enrichment_confidence=-0.1)