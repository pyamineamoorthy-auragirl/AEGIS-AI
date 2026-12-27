
import sys
from pathlib import Path

import pytest

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "src" / "enrichment"),
)

from abuseipdb_client import check_ip_reputation


def test_invalid_ip_rejected():
    with pytest.raises(ValueError, match="Invalid IP"):
        check_ip_reputation("not-an-ip")


def test_private_ip_rejected():
    with pytest.raises(ValueError, match="Only public"):
        check_ip_reputation("192.168.1.10")


def test_missing_api_key_rejected(monkeypatch):
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)

    with pytest.raises(RuntimeError, match="API key is missing"):
        check_ip_reputation("8.8.8.8")

def test_successful_lookup_with_mocked_response(monkeypatch):
    import abuseipdb_client

    monkeypatch.setenv("ABUSEIPDB_API_KEY", "test-key")

    class FakeResponse:
        def raise_for_status(self):
            pass

        def json(self):
            return {
                "data": {
                    "abuseConfidenceScore": 75,
                    "totalReports": 12,
                    "lastReportedAt": "2026-10-20T12:00:00+00:00",
                    "countryCode": "US",
                    "isPublic": True,
                }
            }

    def fake_get(*args, **kwargs):
        assert kwargs["headers"]["Key"] == "test-key"
        assert kwargs["params"]["ipAddress"] == "8.8.8.8"
        assert kwargs["timeout"] == 10
        return FakeResponse()

    monkeypatch.setattr(abuseipdb_client.requests, "get", fake_get)

    result = abuseipdb_client.check_ip_reputation("8.8.8.8")

    assert result["source"] == "AbuseIPDB"
    assert result["abuse_confidence_score"] == 75
    assert result["total_reports"] == 12
    assert result["is_public"] is True
