import csv
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import requests
from fastapi import BackgroundTasks

from integrations.sheets_webhook import (
    SHEETS_COLUMNS,
    build_sheets_payload,
    send_investigation_to_sheets,
)
from webapp.main import (
    LiveInvestigateRequest,
    live_investigate_get,
    live_investigate_post,
)


def _sample_investigation_result() -> dict:
    return {
        "indicator": "185.220.101.1",
        "investigated_at": "2026-12-28T00:00:00+00:00",
        "classification": {
            "type": "ip",
            "normalized_indicator": "185.220.101.1",
        },
        "risk_assessment": {
            "risk_score": 88.0,
            "risk_level": "critical",
        },
        "enrichment": {
            "mode": "live_api",
            "abuse_confidence_score": 95,
            "country_code": "DE",
            "isp": "AS205100",
        },
        "investigation": {
            "source_reliability": 0.9,
        },
    }


def _dummy_request() -> SimpleNamespace:
    return SimpleNamespace(client=SimpleNamespace(host="testclient"))


def _run_background_tasks(bg: BackgroundTasks) -> None:
    for task in bg.tasks:
        task.func(*task.args, **task.kwargs)


def test_payload_keys_match_10_column_schema():
    payload = build_sheets_payload(_sample_investigation_result())
    assert tuple(payload.keys()) == SHEETS_COLUMNS
    assert len(payload) == 10
    assert payload["ioc_value"] == "185.220.101.1"
    assert payload["ioc_type"] == "ip"
    assert payload["risk_score"] == 88.0
    assert payload["verdict"] == "Malicious"
    assert payload["confidence"] == 95
    assert payload["source_mode"] == "live_api"
    assert payload["country"] == "DE"
    assert payload["asn"] == "AS205100"


def test_missing_webhook_url_skips_silently(monkeypatch):
    monkeypatch.delenv("SHEETS_WEBHOOK_URL", raising=False)
    with patch("integrations.sheets_webhook.requests.post") as mock_post:
        ok = send_investigation_to_sheets(_sample_investigation_result())
        assert ok is False
        mock_post.assert_not_called()


def test_webhook_posts_expected_payload(monkeypatch):
    monkeypatch.setenv("SHEETS_WEBHOOK_URL", "https://script.google.com/macros/s/demo/exec")
    mock_response = MagicMock(status_code=200)
    with patch("integrations.sheets_webhook.requests.post", return_value=mock_response) as mock_post:
        ok = send_investigation_to_sheets(_sample_investigation_result())
        assert ok is True
        mock_post.assert_called_once()
        _, kwargs = mock_post.call_args
        assert kwargs["timeout"] == 15
        assert kwargs["allow_redirects"] is True
        assert tuple(kwargs["json"].keys()) == SHEETS_COLUMNS


def test_placeholder_webhook_url_rejected(monkeypatch):
    from integrations.sheets_webhook import send_investigation_to_sheets_with_status

    monkeypatch.setenv("SHEETS_WEBHOOK_URL", "https://script.google.com/macros/s/உங்க_URL/exec")
    with patch("integrations.sheets_webhook.requests.post") as mock_post:
        status = send_investigation_to_sheets_with_status(_sample_investigation_result())
        assert status["attempted"] is False
        assert status["ok"] is False
        assert "placeholder" in status["error"].lower()
        mock_post.assert_not_called()


def test_webhook_timeout_does_not_break_live_endpoint(monkeypatch):
    monkeypatch.setenv("SHEETS_WEBHOOK_URL", "https://script.google.com/macros/s/demo/exec")
    bg = BackgroundTasks()
    with patch(
        "integrations.sheets_webhook.requests.post",
        side_effect=requests.Timeout("webhook timed out"),
    ) as mock_post:
        resp = live_investigate_post(
            _dummy_request(),
            LiveInvestigateRequest(indicator="8.8.8.8", force_offline=True),
            bg,
        )
        assert resp.status_code == 200
        mock_post.assert_called_once()


def test_webhook_500_does_not_break_live_endpoint(monkeypatch):
    monkeypatch.setenv("SHEETS_WEBHOOK_URL", "https://script.google.com/macros/s/demo/exec")
    bg = BackgroundTasks()
    mock_response = MagicMock(status_code=500)
    with patch("integrations.sheets_webhook.requests.post", return_value=mock_response) as mock_post:
        resp = live_investigate_get(
            _dummy_request(),
            bg,
            indicator="8.8.8.8",
            force_offline=True,
        )
        assert resp.status_code == 200
        mock_post.assert_called_once()


def test_optional_csv_log_append(tmp_path):
    csv_file = tmp_path / "tableau_investigations_log.csv"
    ok = send_investigation_to_sheets(
        _sample_investigation_result(),
        webhook_url="",
        log_csv=True,
        csv_path=csv_file,
    )
    assert ok is False
    assert csv_file.exists()
    with csv_file.open("r", encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 1
    assert tuple(rows[0].keys()) == SHEETS_COLUMNS
    assert rows[0]["ioc_value"] == "185.220.101.1"
