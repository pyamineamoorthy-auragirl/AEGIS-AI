import json
from unittest.mock import patch

from integrations.sheets_webhook import (
    compute_live_dashboard_metrics,
    fetch_live_sheets_records,
)
from webapp.main import live_dashboard_page, sheets_live_data


def _sample_rows() -> list[dict]:
    return [
        {
            "timestamp": "2026-12-28T00:00:00+00:00",
            "investigation_id": "AEGIS-1",
            "ioc_value": "185.220.101.1",
            "ioc_type": "ip",
            "risk_score": 88,
            "verdict": "Malicious",
            "confidence": 95,
            "source_mode": "live_api",
            "country": "DE",
            "asn": "AS205100",
        },
        {
            "timestamp": "2026-12-28T01:00:00+00:00",
            "investigation_id": "AEGIS-2",
            "ioc_value": "suspicious.example",
            "ioc_type": "domain",
            "risk_score": 55,
            "verdict": "Suspicious",
            "confidence": 60,
            "source_mode": "offline_fallback",
            "country": "US",
            "asn": "AS13335",
        },
        {
            "timestamp": "2026-12-28T02:00:00+00:00",
            "investigation_id": "AEGIS-3",
            "ioc_value": "8.8.8.8",
            "ioc_type": "ip",
            "risk_score": 12,
            "verdict": "Benign",
            "confidence": 0,
            "source_mode": "live_telemetry",
            "country": "US",
            "asn": "AS15169",
        },
    ]


def test_compute_live_dashboard_metrics_math():
    metrics = compute_live_dashboard_metrics(_sample_rows(), data_source="google_sheets_webhook")
    assert metrics["total_investigations"] == 3
    assert metrics["avg_risk_score"] == round((88 + 55 + 12) / 3, 2)
    assert metrics["malicious_count"] == 1
    assert metrics["suspicious_count"] == 1
    assert metrics["benign_count"] == 1
    assert metrics["malicious_rate_pct"] == 33.3
    assert metrics["live_telemetry_pct"] == 66.7
    assert metrics["unique_countries"] == 2
    assert metrics["unique_asns"] == 3
    assert len(metrics["records"]) == 3


def test_compute_live_dashboard_metrics_empty():
    metrics = compute_live_dashboard_metrics([], data_source="empty")
    assert metrics["total_investigations"] == 0
    assert metrics["avg_risk_score"] == 0.0
    assert metrics["malicious_count"] == 0
    assert metrics["malicious_rate_pct"] == 0.0
    assert metrics["live_telemetry_pct"] == 0.0
    assert metrics["records"] == []


def test_fetch_live_sheets_records_empty_fallback(tmp_path):
    rows, source = fetch_live_sheets_records(
        csv_url="",
        webhook_url="",
        fallback_csv_path=tmp_path / "missing.csv",
        fallback_records=None,
    )
    assert rows == []
    assert source == "fallback"


def test_full_website_to_sheet_to_dashboard_pipeline(monkeypatch):
    from unittest.mock import MagicMock
    from integrations.sheets_webhook import send_investigation_to_sheets

    monkeypatch.setenv("SHEETS_WEBHOOK_URL", "https://script.google.com/macros/s/demo/exec")
    captured_rows = []

    def fake_post(url, json=None, timeout=None, allow_redirects=None):
        assert allow_redirects is True
        captured_rows.append(json)
        return MagicMock(status_code=200)

    def fake_get(url, timeout=None, allow_redirects=None):
        assert allow_redirects is True
        resp = MagicMock(status_code=200)
        resp.json.return_value = {"status": "ok", "rows": captured_rows}
        return resp

    sample_inv = {
        "indicator": "185.220.101.1",
        "investigated_at": "2026-12-28T01:00:00+00:00",
        "classification": {"type": "ip", "normalized_indicator": "185.220.101.1"},
        "risk_assessment": {"risk_score": 88, "risk_level": "critical"},
        "enrichment": {"mode": "live_api", "abuse_confidence_score": 95, "country_code": "DE", "isp": "AS205100"},
    }

    with patch("integrations.sheets_webhook.requests.post", side_effect=fake_post), \
         patch("integrations.sheets_webhook.requests.get", side_effect=fake_get):
        assert send_investigation_to_sheets(sample_inv) is True
        resp = sheets_live_data()
        assert resp.status_code == 200
        body = json.loads(resp.body.decode("utf-8"))
        assert body["data_source"] == "google_sheets_live"
        assert body["total_investigations"] == 1
        assert body["malicious_count"] == 1
        assert body["records"][0]["ioc_value"] == "185.220.101.1"
        assert body["records"][0]["risk_score"] == 88.0


def test_sheets_live_data_endpoint():
    with patch("webapp.main.fetch_live_sheets_records", return_value=(_sample_rows(), "google_sheets_webhook")):
        resp = sheets_live_data()
        assert resp.status_code == 200
        body = json.loads(resp.body.decode("utf-8"))
        assert body["data_source"] == "google_sheets_webhook"
        assert body["total_investigations"] == 3
        assert body["malicious_count"] == 1
        assert len(body["records"]) == 3


def test_live_dashboard_page_returns_200():
    resp = live_dashboard_page()
    assert resp.status_code == 200
    html = resp.body.decode("utf-8")
    assert "AEGIS Live CTI Data Science Dashboard" in html
    assert "/api/sheets/live-data" in html
