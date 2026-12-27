from scoring.evidence_adapter import abuseipdb_to_evidence


def test_abuseipdb_evidence_conversion():
    enrichment = {
        "abuse_confidence_score": 80,
        "total_reports": 5,
    }

    result = abuseipdb_to_evidence(enrichment)

    assert result["report_count"] == 0
    assert result["total_reports_context"] == 5
    assert result["source_reliability"] == 0.8
    assert result["independently_confirmed"] is False


def test_abuseipdb_empty_evidence():
    enrichment = {
        "abuse_confidence_score": None,
        "total_reports": None,
    }

    result = abuseipdb_to_evidence(enrichment)

    assert result["report_count"] == 0
    assert result["total_reports_context"] == 0
    assert result["source_reliability"] == 0.0
    assert result["independently_confirmed"] is False


def test_abuseipdb_single_report():
    enrichment = {
        "abuse_confidence_score": 40,
        "total_reports": 1,
    }

    result = abuseipdb_to_evidence(enrichment)

    assert result["report_count"] == 0
    assert result["total_reports_context"] == 1
    assert result["source_reliability"] == 0.4
    assert result["independently_confirmed"] is False