"""Non-blocking Google Sheets webhook & optional Tableau CSV log integration."""

from __future__ import annotations

import csv
import hashlib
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

    confidence = enrichment.get("abuse_confidence_score")
    if confidence is None:
        confidence = investigation.get("source_reliability")
    if confidence is None:
        confidence = result.get("confidence", 0)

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


def send_investigation_to_sheets(
    result: dict[str, Any],
    *,
    webhook_url: str | None = None,
    timeout: int = 5,
    log_csv: bool | None = None,
    csv_path: Path | None = None,
) -> bool:
    """Send an investigation result to Google Sheets webhook without ever raising.

    Returns True if the webhook POST returned HTTP 2xx, False otherwise.
    """
    payload = build_sheets_payload(result)

    should_log_csv = log_csv
    if should_log_csv is None:
        env_flag = (os.getenv("AEGIS_TABLEAU_LOG_CSV") or "").strip().lower()
        should_log_csv = env_flag in {"1", "true", "yes", "on"}
    if should_log_csv:
        append_tableau_csv_row(payload, csv_path=csv_path)

    url = (webhook_url if webhook_url is not None else os.getenv("SHEETS_WEBHOOK_URL") or "").strip()
    if not url:
        return False

    try:
        response = requests.post(url, json=payload, timeout=timeout)
        if 200 <= response.status_code < 300:
            return True
        logger.warning(
            "Sheets webhook returned non-2xx status %s for %s",
            response.status_code,
            payload.get("investigation_id"),
        )
        return False
    except Exception as exc:
        logger.warning(
            "Sheets webhook POST failed for %s: %s",
            payload.get("investigation_id"),
            exc,
        )
        return False
