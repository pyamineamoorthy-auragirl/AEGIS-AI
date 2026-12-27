
import sys
from pathlib import Path

import pandas as pd
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from enrichment import enrich_iocs

def test_enrich_public_ip_with_mocked_response(tmp_path, monkeypatch):
    input_file = tmp_path / "input.csv"
    output_file = tmp_path / "output.csv"

    pd.DataFrame({
        "normalized_indicator": ["8.8.8.8"]
    }).to_csv(input_file, index=False)

    def fake_check_ip_reputation(ip):
        assert ip == "8.8.8.8"
        return {
            "abuse_confidence_score": 75,
            "total_reports": 12,
            "last_reported_at": "2026-10-20T12:00:00+00:00",
            "country_code": "US",
            "is_public": True,
        }

    monkeypatch.setattr(
        enrich_iocs,
        "check_ip_reputation",
        fake_check_ip_reputation,
    )

    result = enrich_iocs.enrich_iocs(
        str(input_file), str(output_file)
    )

    assert result.loc[0, "abuse_confidence_score"] == 75
    assert result.loc[0, "total_reports"] == 12
    assert result.loc[0, "enrichment_status"] == "success"
    assert output_file.exists()


def test_domain_is_skipped(tmp_path, monkeypatch):
    input_file = tmp_path / "input.csv"
    output_file = tmp_path / "output.csv"

    pd.DataFrame({
        "normalized_indicator": ["example.com"]
    }).to_csv(input_file, index=False)

    def should_not_be_called(ip):
        pytest.fail("Domain indicators should not be sent to AbuseIPDB")

    monkeypatch.setattr(
        enrich_iocs,
        "check_ip_reputation",
        should_not_be_called,
    )

    result = enrich_iocs.enrich_iocs(
        str(input_file), str(output_file)
    )

    assert result.loc[0, "enrichment_status"] == "skipped"
    assert pd.isna(result.loc[0, "abuse_confidence_score"])
