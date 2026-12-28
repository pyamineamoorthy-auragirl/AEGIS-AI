"""Non-blocking Google Sheets webhook & optional Tableau CSV log integration."""

from __future__ import annotations

import csv
import hashlib
import io
import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests

logger = logging.getLogger(__name__)

SHEETS_COLUMNS: tuple[str, ...] = (
    "timestamp",
    "investigation_id",
    "ioc_value",
    "ioc_type",
    "risk_score",
    "verdict",
    "confidence",
    "source_mode",
    "country",
    "asn",
)

DEFAULT_TABLEAU_CSV = Path(__file__).resolve().parents[2] / "data" / "processed" / "tableau_investigations_log.csv"

LAST_PUSH_RESULT: dict[str, Any] = {
    "attempted": False,
    "ok": False,
    "status_code": None,
    "error": None,
    "investigation_id": None,
    "timestamp": None,
    "url_tail": "",
    "response_snippet": None,
}

_PLACEHOLDER_MARKERS = ("உங்க_URL", "YOUR_DEPLOYMENT_ID", "<DEPLOYMENT_ID>", "REPLACE_ME")


def _validate_webhook_url(url: str) -> str | None:
    """Return an error message if the webhook URL is missing, a placeholder, or invalid."""
    if not url:
        return "SHEETS_WEBHOOK_URL not configured"
    for marker in _PLACEHOLDER_MARKERS:
        if marker in url:
            return f"SHEETS_WEBHOOK_URL contains placeholder text ({marker!r}); replace with your real Google Apps Script /exec URL"
    if not url.startswith("https://script.google.com/"):
        return "SHEETS_WEBHOOK_URL must start with https://script.google.com/"
    return None


def _derive_verdict(risk_score: float | int | None, risk_level: str | None) -> str:
    if risk_score is not None:
        try:
            score = float(risk_score)
            if score >= 75:
                return "Malicious"
            if score >= 40:
                return "Suspicious"
            return "Benign"
        except (TypeError, ValueError):
            pass
    level = (risk_level or "").strip().lower()
    if level in {"critical", "high"}:
        return "Malicious"
    if level == "medium":
        return "Suspicious"
    return "Benign"


def build_sheets_payload(result: dict[str, Any]) -> dict[str, Any]:
    """Extract the exact 10-column AEGIS_Live_Investigations schema from an investigation result."""
    if not isinstance(result, dict):
        result = {}

    classification = result.get("classification") if isinstance(result.get("classification"), dict) else {}
    risk = result.get("risk_assessment") if isinstance(result.get("risk_assessment"), dict) else {}
    enrichment = result.get("enrichment") if isinstance(result.get("enrichment"), dict) else {}
    investigation = result.get("investigation") if isinstance(result.get("investigation"), dict) else {}

    timestamp = (
        result.get("investigated_at")
        or result.get("timestamp")
        or datetime.now(timezone.utc).isoformat()
    )
    ioc_value = str(
        result.get("indicator")
        or classification.get("normalized_indicator")
        or result.get("ioc_value")
        or ""
    ).strip()
    ioc_type = str(
        classification.get("type")
        or result.get("ioc_type")
        or "unknown"
    ).strip().lower()

    raw_score = risk.get("risk_score", result.get("risk_score"))
    try:
        risk_score: float | int = round(float(raw_score), 2) if raw_score is not None else 0.0
    except (TypeError, ValueError):
        risk_score = 0.0

    verdict = str(
        result.get("verdict")
        or _derive_verdict(risk_score, risk.get("risk_level"))
    )

    confidence_raw = enrichment.get("abuse_confidence_score")
    if confidence_raw is None:
        confidence_raw = investigation.get("source_reliability")
    if confidence_raw is None:
        confidence_raw = result.get("confidence", 0)
    try:
        confidence: float | int = round(float(confidence_raw), 2)
    except (TypeError, ValueError):
        confidence = 0

    source_mode = str(
        enrichment.get("mode")
        or result.get("source_mode")
        or "offline_fallback"
    )
    country = str(
        enrichment.get("country_code")
        or result.get("country")
        or ""
    )
    asn = str(
        enrichment.get("asn")
        or enrichment.get("isp")
        or result.get("asn")
        or ""
    )

    inv_id = str(result.get("investigation_id") or "").strip()
    if not inv_id:
        digest = hashlib.sha1(f"{timestamp}:{ioc_value}".encode("utf-8")).hexdigest()[:12]
        inv_id = f"AEGIS-{digest}"

    return {
        "timestamp": str(timestamp),
        "investigation_id": inv_id,
        "ioc_value": ioc_value,
        "ioc_type": ioc_type,
        "risk_score": risk_score,
        "verdict": verdict,
        "confidence": confidence,
        "source_mode": source_mode,
        "country": country,
        "asn": asn,
    }


def append_tableau_csv_row(payload: dict[str, Any], csv_path: Path | None = None) -> bool:
    """Optionally append a normalized 10-column row to a local CSV log for Tableau."""
    target = csv_path or DEFAULT_TABLEAU_CSV
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        write_header = not target.exists() or target.stat().st_size == 0
        with target.open("a", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(SHEETS_COLUMNS))
            if write_header:
                writer.writeheader()
            writer.writerow({col: payload.get(col, "") for col in SHEETS_COLUMNS})
        return True
    except Exception as exc:  # pragma: no cover - defensive logging
        logger.warning("Failed to append Tableau CSV log at %s: %s", target, exc)
        return False


def send_investigation_to_sheets_with_status(
    result: dict[str, Any],
    *,
    webhook_url: str | None = None,
    timeout: int = 15,
    log_csv: bool | None = None,
    csv_path: Path | None = None,
) -> dict[str, Any]:
    """Send an investigation result to Google Sheets webhook without ever raising.

    Returns a status dict:
    ``{"attempted": bool, "ok": bool, "status_code": int | None, "error": str | None}``
    """
    global LAST_PUSH_RESULT
    payload = build_sheets_payload(result)

    should_log_csv = log_csv
    if should_log_csv is None:
        env_flag = (os.getenv("AEGIS_TABLEAU_LOG_CSV") or "").strip().lower()
        should_log_csv = env_flag in {"1", "true", "yes", "on"}
    if should_log_csv:
        append_tableau_csv_row(payload, csv_path=csv_path)

    url = (webhook_url if webhook_url is not None else os.getenv("SHEETS_WEBHOOK_URL") or "").strip()
    url_tail = url[-16:] if len(url) > 16 else url
    validation_error = _validate_webhook_url(url)
    if validation_error:
        logger.warning("Sheets webhook skipped: %s (url_tail=%s)", validation_error, url_tail)
        status = {"attempted": False, "ok": False, "status_code": None, "error": validation_error}
        LAST_PUSH_RESULT = {
            **status,
            "investigation_id": payload.get("investigation_id"),
            "timestamp": payload.get("timestamp"),
            "url_tail": url_tail,
            "response_snippet": None,
        }
        return status

    try:
        response = requests.post(url, json=payload, timeout=timeout, allow_redirects=True)
        raw_text = getattr(response, "text", "") or ""
        snippet = raw_text[:160].replace("\n", " ")
        is_html_error = "<html" in raw_text.lower() or "<!doctype html" in raw_text.lower()
        ok = (200 <= response.status_code < 300) and not is_html_error
        if ok:
            logger.info(
                "Sheets webhook POST succeeded status=%s id=%s resp=%s",
                response.status_code,
                payload.get("investigation_id"),
                snippet,
            )
            status = {"attempted": True, "ok": True, "status_code": response.status_code, "error": None}
        elif is_html_error:
            logger.warning(
                "Sheets webhook returned HTML instead of JSON status=%s id=%s resp=%s",
                response.status_code,
                payload.get("investigation_id"),
                snippet,
            )
            status = {
                "attempted": True,
                "ok": False,
                "status_code": response.status_code,
                "error": f"Apps Script returned HTML error page (HTTP {response.status_code}): {snippet}",
            }
        else:
            logger.warning(
                "Sheets webhook returned non-2xx status=%s id=%s resp=%s",
                response.status_code,
                payload.get("investigation_id"),
                snippet,
            )
            status = {
                "attempted": True,
                "ok": False,
                "status_code": response.status_code,
                "error": f"HTTP {response.status_code}: {snippet}" if snippet else f"HTTP {response.status_code}",
            }
        LAST_PUSH_RESULT = {
            **status,
            "investigation_id": payload.get("investigation_id"),
            "timestamp": payload.get("timestamp"),
            "url_tail": url_tail,
            "response_snippet": snippet,
        }
        return status
    except Exception as exc:
        logger.warning(
            "Sheets webhook POST failed for %s: %s",
            payload.get("investigation_id"),
            exc,
        )
        status = {"attempted": True, "ok": False, "status_code": None, "error": str(exc)}
        LAST_PUSH_RESULT = {
            **status,
            "investigation_id": payload.get("investigation_id"),
            "timestamp": payload.get("timestamp"),
            "url_tail": url_tail,
            "response_snippet": None,
        }
        return status


def send_investigation_to_sheets(
    result: dict[str, Any],
    *,
    webhook_url: str | None = None,
    timeout: int = 15,
    log_csv: bool | None = None,
    csv_path: Path | None = None,
) -> bool:
    """Send an investigation result to Google Sheets webhook without ever raising.

    Returns True if the webhook POST returned HTTP 2xx, False otherwise.
    """
    return bool(
        send_investigation_to_sheets_with_status(
            result,
            webhook_url=webhook_url,
            timeout=timeout,
            log_csv=log_csv,
            csv_path=csv_path,
        )["ok"]
    )


def get_sheets_status(*, timeout: int = 10) -> dict[str, Any]:
    """Return Sheets webhook configuration, last push result, and live row count."""
    url = (os.getenv("SHEETS_WEBHOOK_URL") or "").strip()
    configured = bool(url)
    url_tail = url[-16:] if len(url) > 16 else url
    row_count = 0
    data_source = "fallback"
    if configured:
        rows, data_source = fetch_live_sheets_records(timeout=timeout, webhook_url=url, fallback_records=None)
        if data_source == "google_sheets_live":
            row_count = len(rows)
    return {
        "configured": configured,
        "url_tail": url_tail,
        "last_push_result": dict(LAST_PUSH_RESULT),
        "data_source": data_source,
        "row_count": row_count,
    }


def _normalize_sheet_row(row: dict[str, Any]) -> dict[str, Any]:
    """Normalize a raw Google Sheets / CSV / JSON row to the exact 10-column schema."""
    lowered = {str(k).strip().lower(): v for k, v in (row or {}).items() if k is not None}
    raw_score = lowered.get("risk_score")
    try:
        risk_score = round(float(raw_score), 2) if raw_score not in (None, "") else 0.0
    except (TypeError, ValueError):
        risk_score = 0.0

    raw_conf = lowered.get("confidence")
    try:
        confidence: float | int = round(float(raw_conf), 2) if raw_conf not in (None, "") else 0
    except (TypeError, ValueError):
        confidence = 0

    verdict = str(lowered.get("verdict") or "").strip() or _derive_verdict(risk_score, None)
    return {
        "timestamp": str(lowered.get("timestamp") or ""),
        "investigation_id": str(lowered.get("investigation_id") or ""),
        "ioc_value": str(lowered.get("ioc_value") or ""),
        "ioc_type": str(lowered.get("ioc_type") or "unknown").strip().lower(),
        "risk_score": risk_score,
        "verdict": verdict,
        "confidence": confidence,
        "source_mode": str(lowered.get("source_mode") or "offline_fallback").strip().lower(),
        "country": str(lowered.get("country") or "").strip(),
        "asn": str(lowered.get("asn") or "").strip(),
    }


def fetch_live_sheets_records(
    *,
    timeout: int = 10,
    csv_url: str | None = None,
    webhook_url: str | None = None,
    fallback_csv_path: Path | None = None,
    fallback_records: list[dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], str]:
    """Fetch live investigation rows from Google Sheets with graceful local fallback.

    Returns ``(records, data_source)`` where ``data_source`` is
    ``"google_sheets_live"`` when fetched from Google Sheets, or ``"fallback"``
    when falling back to local CSV, in-memory records, or empty state.
    """
    target_hook = (webhook_url if webhook_url is not None else os.getenv("SHEETS_WEBHOOK_URL") or "").strip()
    if target_hook:
        try:
            resp = requests.get(target_hook, timeout=timeout, allow_redirects=True)
            if 200 <= resp.status_code < 300:
                data = resp.json()
                raw_rows: list[Any] = []
                if isinstance(data, list):
                    raw_rows = data
                elif isinstance(data, dict):
                    for key in ("rows", "records", "data", "values"):
                        if isinstance(data.get(key), list):
                            raw_rows = data[key]
                            break
                rows = [_normalize_sheet_row(r) for r in raw_rows if isinstance(r, dict)]
                if rows:
                    return rows, "google_sheets_live"
                logger.warning("SHEETS_WEBHOOK_URL GET returned empty rows; using fallback.")
            else:
                logger.warning("SHEETS_WEBHOOK_URL GET returned status %s; using fallback.", resp.status_code)
        except Exception as exc:
            logger.warning("Failed to fetch SHEETS_WEBHOOK_URL JSON: %s", exc)

    target_csv = (csv_url if csv_url is not None else os.getenv("SHEETS_CSV_URL") or "").strip()
    if target_csv:
        try:
            resp = requests.get(target_csv, timeout=timeout, allow_redirects=True)
            if 200 <= resp.status_code < 300 and resp.text.strip():
                reader = csv.DictReader(io.StringIO(resp.text))
                rows = [_normalize_sheet_row(r) for r in reader if any(str(v).strip() for v in r.values() if v is not None)]
                if rows:
                    return rows, "google_sheets_live"
        except Exception as exc:
            logger.warning("Failed to fetch SHEETS_CSV_URL: %s", exc)

    local_csv = fallback_csv_path or DEFAULT_TABLEAU_CSV
    if local_csv.exists():
        try:
            with local_csv.open("r", encoding="utf-8-sig", newline="") as fh:
                reader = csv.DictReader(fh)
                rows = [_normalize_sheet_row(r) for r in reader if any(str(v).strip() for v in r.values() if v is not None)]
                if rows:
                    return rows, "fallback"
        except Exception as exc:
            logger.warning("Failed to read fallback CSV %s: %s", local_csv, exc)

    if fallback_records:
        return [build_sheets_payload(r) for r in fallback_records], "fallback"

    return [], "fallback"


def compute_live_dashboard_metrics(
    records: list[dict[str, Any]],
    data_source: str = "unknown",
) -> dict[str, Any]:
    """Compute KPI metrics for /api/sheets/live-data."""
    normalized = [_normalize_sheet_row(r) for r in records]
    total = len(normalized)
    if total == 0:
        return {
            "data_source": data_source,
            "total_investigations": 0,
            "avg_risk_score": 0.0,
            "malicious_count": 0,
            "malicious_rate_pct": 0.0,
            "suspicious_count": 0,
            "benign_count": 0,
            "live_telemetry_pct": 0.0,
            "unique_countries": 0,
            "unique_asns": 0,
            "records": [],
        }

    total_score = sum(r["risk_score"] for r in normalized)
    malicious = sum(1 for r in normalized if r["verdict"].lower() == "malicious" or r["risk_score"] >= 75)
    suspicious = sum(
        1
        for r in normalized
        if not (r["verdict"].lower() == "malicious" or r["risk_score"] >= 75)
        and (r["verdict"].lower() == "suspicious" or r["risk_score"] >= 40)
    )
    benign = total - malicious - suspicious
    live_count = sum(
        1
        for r in normalized
        if "live" in r["source_mode"] and "fallback" not in r["source_mode"]
    )
    countries = {r["country"] for r in normalized if r["country"]}
    asns = {r["asn"] for r in normalized if r["asn"]}

    return {
        "data_source": data_source,
        "total_investigations": total,
        "avg_risk_score": round(total_score / total, 2),
        "malicious_count": malicious,
        "malicious_rate_pct": round((malicious / total) * 100, 1),
        "suspicious_count": suspicious,
        "benign_count": benign,
        "live_telemetry_pct": round((live_count / total) * 100, 1),
        "unique_countries": len(countries),
        "unique_asns": len(asns),
        "records": normalized,
    }
