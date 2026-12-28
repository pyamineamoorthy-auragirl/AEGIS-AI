import csv
import math
from collections import Counter
import os
from pathlib import Path

try:
    from dotenv import load_dotenv
    load_dotenv(Path(__file__).resolve().parents[2] / ".env", override=True)
except ImportError:
    pass

_SHEETS_URL_INIT = (os.getenv("SHEETS_WEBHOOK_URL") or "").strip()
print(
    f"[AEGIS] SHEETS_WEBHOOK_URL configured: {bool(_SHEETS_URL_INIT)}"
    + (f" (...{_SHEETS_URL_INIT[-12:]})" if _SHEETS_URL_INIT else "")
)

from fastapi import BackgroundTasks, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from pydantic import BaseModel

from analysis.apply_correlations import apply_correlations
from analysis.build_threat_graph import build_threat_graph
from analysis.build_timeline import build_investigation_timeline
from analysis.live_investigation import (
    _build_vulnerabilities_and_points,
    build_evidence_ledger,
    build_full_3d_graph,
    get_saved_and_session_investigations,
    get_system_diagnostics,
    investigate_batch_iocs,
    investigate_live_ioc,
    save_live_investigation,
)
from integrations.sheets_webhook import (
    compute_live_dashboard_metrics,
    fetch_live_sheets_records,
    get_sheets_status,
    send_investigation_to_sheets,
    send_investigation_to_sheets_with_status,
)
from reporting.pdf_report import generate_investigation_report
from webapp.security import (
    SecurityValidationError,
    SlidingWindowRateLimiter,
    build_security_headers,
    sanitize_ioc_input,
)


# --------------------------------------------------
# AEGIS CONFIGURATION
# --------------------------------------------------

ROOT = Path(__file__).resolve().parents[2]

DATA_ROOT = ROOT / "data"
DATA_DIR = DATA_ROOT / "processed"
REPORT_DIR = ROOT / "reports"

SCORED_FILE = DATA_DIR / "scored_iocs.csv"
PRIORITY_FILE = DATA_DIR / "threat_priorities.csv"

DASHBOARD_FILE = ROOT / "src" / "webapp" / "dashboard.html"
LIVE_DASHBOARD_FILE = ROOT / "src" / "webapp" / "templates" / "live_dashboard.html"

RATE_LIMITER = SlidingWindowRateLimiter(max_requests=60, window_seconds=60)
SECURITY_HEADERS = build_security_headers()


app = FastAPI(
    title="AEGIS",
    description="Evidence-Driven Cyber Threat Intelligence & 3D IOC Investigation Platform",
    version="4.0.0",
)


@app.middleware("http")
async def add_security_headers_middleware(request: Request, call_next):
    response = await call_next(request)
    for header_name, header_val in SECURITY_HEADERS.items():
        response.headers[header_name] = header_val
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


class LiveInvestigateRequest(BaseModel):
    indicator: str
    force_offline: bool = False


class BatchInvestigateRequest(BaseModel):
    dataset_text: str
    force_offline: bool = False


class SaveInvestigationRequest(BaseModel):
    indicator: str
    force_offline: bool = False


# --------------------------------------------------
# CSV & UTF-8 HELPERS
# --------------------------------------------------

def read_csv_rows(file_path: Path) -> list[dict[str, str]]:
    if not file_path.exists():
        raise HTTPException(
            status_code=404,
            detail=f"Data file not found: {file_path.name}",
        )

    with file_path.open("r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(line for line in file if line.strip())
        return list(reader)


def safe_int(value, default: int = 0) -> int:
    try:
        return int(float(value))
    except (TypeError, ValueError, OverflowError):
        return default


def safe_float(value) -> float | None:
    try:
        number = float(value)
        if not math.isfinite(number):
            return None
        return number
    except (TypeError, ValueError, OverflowError):
        return None


def utf8_json(payload: dict | list, status_code: int = 200) -> JSONResponse:
    return JSONResponse(
        content=payload,
        status_code=status_code,
        media_type="application/json; charset=utf-8",
    )


def _enforce_rate_limit(request: Request) -> None:
    client_host = request.client.host if request.client else "local"
    allowed, retry_after = RATE_LIMITER.check_and_record(client_host)
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit exceeded. Retry after {retry_after}s.",
        )


# --------------------------------------------------
# BUILD THREAT GRAPH
# --------------------------------------------------

def load_threat_graph():
    if not SCORED_FILE.exists():
        raise HTTPException(
            status_code=404,
            detail="Scored IOC data file not found.",
        )

    if not PRIORITY_FILE.exists():
        raise HTTPException(
            status_code=404,
            detail="Threat priority data file not found.",
        )

    return build_threat_graph(
        str(SCORED_FILE),
        str(PRIORITY_FILE),
    )


# --------------------------------------------------
# 3D THREAT INTELLIGENCE WEBSITE
# --------------------------------------------------

@app.get("/", response_class=HTMLResponse)
@app.get("/portal", response_class=HTMLResponse)
def home():
    if not DASHBOARD_FILE.exists():
        raise HTTPException(
            status_code=404,
            detail="Dashboard HTML file not found.",
        )

    return HTMLResponse(
        content=DASHBOARD_FILE.read_text(encoding="utf-8"),
        media_type="text/html; charset=utf-8",
    )


@app.get("/dashboard/live", response_class=HTMLResponse)
def live_dashboard_page():
    if not LIVE_DASHBOARD_FILE.exists():
        raise HTTPException(
            status_code=404,
            detail="Live dashboard HTML file not found.",
        )

    return HTMLResponse(
        content=LIVE_DASHBOARD_FILE.read_text(encoding="utf-8"),
        media_type="text/html; charset=utf-8",
    )


@app.get("/api/sheets/status")
def sheets_status():
    return utf8_json(get_sheets_status())


@app.post("/api/sheets/test-push")
def sheets_test_push():
    from datetime import datetime, timezone
    import hashlib

    now_iso = datetime.now(timezone.utc).isoformat()
    digest = hashlib.sha1(now_iso.encode("utf-8")).hexdigest()[:8].upper()
    inv_id = f"AEGIS-VERIFY-{digest}"
    sample = {
        "timestamp": now_iso,
        "investigation_id": inv_id,
        "ioc_value": "8.8.8.8",
        "ioc_type": "ip",
        "risk_score": 5.0,
        "verdict": "Benign",
        "confidence": 100,
        "source_mode": "verify_test",
        "country": "US",
        "asn": "AS15169",
    }
    sync = send_investigation_to_sheets_with_status(sample)
    return utf8_json({
        "investigation_id": inv_id,
        "sheets_sync": sync,
        "status": get_sheets_status(),
    })


@app.get("/api/sheets/live-data")
def sheets_live_data():
    fallback_investigations = list(get_saved_and_session_investigations(DATA_ROOT).values())
    records, data_source = fetch_live_sheets_records(
        fallback_records=fallback_investigations,
    )
    payload = compute_live_dashboard_metrics(records, data_source=data_source)
    return utf8_json(payload)


# --------------------------------------------------
# DASHBOARD DATA API
# --------------------------------------------------

@app.get("/api/dashboard")
def dashboard_data():
    priority_rows = read_csv_rows(PRIORITY_FILE)

    risk_counts = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "unassessed": 0,
    }

    indicators = []
    seen_indicators: set[str] = set()
    type_counts: Counter = Counter()
    all_vulnerabilities: list[dict] = []
    total_risk_points = 0.0

    for row in priority_rows:
        indicator_val = (row.get("indicator") or "").strip()
        seen_indicators.add(indicator_val)

        risk_level = (row.get("risk_level") or "").strip().lower()
        risk_score = safe_float(row.get("risk_score"))

        if risk_level not in risk_counts or risk_score is None:
            risk_level = "unassessed"
        elif risk_score >= 85:
            risk_level = "critical"

        risk_counts[risk_level] += 1
        if risk_score is not None:
            total_risk_points += risk_score

        indicator_type = (row.get("indicator_type") or "unknown").strip().lower()
        type_counts[indicator_type] += 1

        reasons = [
            r.strip()
            for r in (row.get("priority_reasons") or "").split(";")
            if r.strip()
        ]
        vulns, score_pts = _build_vulnerabilities_and_points(
            indicator=indicator_val,
            ioc_type=indicator_type,
            is_valid=True,
            risk_score=risk_score,
            reasons=reasons,
            enrichment={
                "abuse_confidence_score": safe_float(row.get("abuse_confidence_score")),
                "total_reports": safe_int(row.get("abuse_total_reports")),
            },
        )
        for v in vulns:
            all_vulnerabilities.append({**v, "indicator": indicator_val, "data_origin": "sample_baseline"})

        indicators.append({
            "priority_rank": safe_int(row.get("priority_rank")),
            "indicator": indicator_val,
            "indicator_type": indicator_type,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "evidence_signal_count": safe_int(row.get("evidence_signal_count")),
            "priority_status": (row.get("priority_status") or "unassessed"),
            "priority_reasons": reasons,
            "score_points": score_pts,
            "vulnerabilities": vulns,
            "vulnerability_count": len(vulns),
            "is_live": False,
            "is_saved": True,
            "data_origin": "sample_baseline",
        })

    # Include user live / saved investigations distinctly marked as user_live
    extra_investigations = get_saved_and_session_investigations(DATA_ROOT)
    user_live_count = 0
    for inv in extra_investigations.values():
        ind = inv.get("indicator", "").strip()
        if not ind:
            continue
        user_live_count += 1
        if ind in seen_indicators:
            # Update baseline entry with live vulnerabilities if newly enriched
            continue
        seen_indicators.add(ind)
        risk = inv.get("risk_assessment", {})
        level = (risk.get("risk_level") or "unassessed").lower()
        if level not in risk_counts:
            level = "unassessed"
        risk_counts[level] += 1
        score_val = safe_float(risk.get("risk_score"))
        if score_val is not None:
            total_risk_points += score_val

        ioc_type = inv.get("classification", {}).get("type", "unknown").lower()
        type_counts[ioc_type] += 1

        vulns = inv.get("vulnerabilities", [])
        for v in vulns:
            all_vulnerabilities.append({**v, "indicator": ind, "data_origin": "user_live"})

        indicators.append({
            "priority_rank": None,
            "indicator": ind,
            "indicator_type": ioc_type,
            "risk_score": score_val,
            "risk_level": level,
            "evidence_signal_count": inv.get("evidence", {}).get("signal_count", 0),
            "priority_status": "saved_investigation" if inv.get("is_saved") else "live_ad_hoc",
            "priority_reasons": risk.get("priority_reasons", []),
            "score_points": risk.get("score_points", []),
            "vulnerabilities": vulns,
            "vulnerability_count": len(vulns),
            "is_live": True,
            "is_saved": bool(inv.get("is_saved", False)),
            "data_origin": "user_live",
        })

    graph = load_threat_graph()
    correlations = apply_correlations(graph)
    timeline = build_investigation_timeline(graph)
    graph_3d = build_full_3d_graph(DATA_ROOT, include_live=True)
    ledger = build_evidence_ledger(DATA_ROOT)
    diagnostics = get_system_diagnostics(DATA_ROOT)

    activity = []
    events = timeline.sort_events()
    for event in events[-10:]:
        timestamp = event.timestamp
        if hasattr(timestamp, "isoformat"):
            timestamp = timestamp.isoformat()
        else:
            timestamp = str(timestamp)
        activity.append({
            "title": event.title,
            "description": event.description,
            "level": event.severity,
            "timestamp": timestamp,
        })

    ioc_type_distribution = [
        {"type": indicator_type, "count": count}
        for indicator_type, count in sorted(type_counts.items())
    ]

    sample_count = sum(1 for item in indicators if item["data_origin"] == "sample_baseline")

    return utf8_json({
        "summary": {
            "total_indicators": len(indicators),
            "sample_baseline_count": sample_count,
            "user_live_count": user_live_count,
            "critical": risk_counts["critical"],
            "high": risk_counts["high"] + risk_counts["critical"],
            "high_only": risk_counts["high"],
            "medium": risk_counts["medium"],
            "low": risk_counts["low"],
            "unassessed": risk_counts["unassessed"],
            "total_risk_points": round(total_risk_points, 1),
            "average_risk_score": round(total_risk_points / max(1, len(indicators)), 1),
            "vulnerabilities_count": len(all_vulnerabilities),
            "evidence_chains": len(ledger),
            "total_nodes": graph_3d["summary"]["total_nodes"],
            "total_edges": graph_3d["summary"]["total_edges"],
            "correlations": len(correlations),
            "live_iocs": graph_3d["summary"]["live_iocs"],
        },
        "indicators": indicators,
        "vulnerabilities": all_vulnerabilities,
        "ioc_type_distribution": ioc_type_distribution,
        "activity": activity,
        "diagnostics": diagnostics,
        "security_posture": {
            "csp_enabled": True,
            "xss_injection_guard": True,
            "ssrf_guard": True,
            "api_keys_server_only": True,
            "rate_limit_rpm": RATE_LIMITER.max_requests,
            "utf8_verified": diagnostics["utf8_encoding_verified"],
        },
    })


# --------------------------------------------------
# LIVE AD-HOC IOC INVESTIGATION & BATCH DATASET API
# --------------------------------------------------

@app.get("/api/investigate/live")
def live_investigate_get(
    request: Request,
    background_tasks: BackgroundTasks,
    indicator: str = Query(..., description="Any IP, domain, URL, or hash IOC"),
    force_offline: bool = Query(False),
):
    _enforce_rate_limit(request)
    try:
        cleaned = sanitize_ioc_input(indicator)
        result = investigate_live_ioc(
            cleaned,
            data_dir=DATA_ROOT,
            force_offline=force_offline,
            data_origin="user_live",
        )
    except SecurityValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    try:
        result["sheets_sync"] = send_investigation_to_sheets_with_status(result)
    except Exception as exc:
        result["sheets_sync"] = {"attempted": True, "ok": False, "status_code": None, "error": str(exc)}
    return utf8_json(result)


@app.post("/api/investigate/live")
def live_investigate_post(
    request: Request,
    body: LiveInvestigateRequest,
    background_tasks: BackgroundTasks,
):
    _enforce_rate_limit(request)
    try:
        cleaned = sanitize_ioc_input(body.indicator)
        result = investigate_live_ioc(
            cleaned,
            data_dir=DATA_ROOT,
            force_offline=body.force_offline,
            data_origin="user_live",
        )
    except SecurityValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    try:
        result["sheets_sync"] = send_investigation_to_sheets_with_status(result)
    except Exception as exc:
        result["sheets_sync"] = {"attempted": True, "ok": False, "status_code": None, "error": str(exc)}
    return utf8_json(result)


@app.post("/api/investigate/batch")
def batch_investigate_post(request: Request, body: BatchInvestigateRequest):
    _enforce_rate_limit(request)
    try:
        result = investigate_batch_iocs(
            body.dataset_text,
            data_dir=DATA_ROOT,
            force_offline=body.force_offline,
        )
    except SecurityValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return utf8_json(result)


@app.post("/api/investigate/save")
def save_investigation_endpoint(request: Request, body: SaveInvestigationRequest):
    _enforce_rate_limit(request)
    try:
        cleaned = sanitize_ioc_input(body.indicator)
        saved = save_live_investigation(
            cleaned,
            data_dir=DATA_ROOT,
            force_offline=body.force_offline,
        )
    except SecurityValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return utf8_json(saved)


@app.get("/api/graph/3d")
def graph_3d_data(include_live: bool = Query(True)):
    payload = build_full_3d_graph(data_dir=DATA_ROOT, include_live=include_live)
    return utf8_json(payload)


@app.get("/api/evidence/ledger")
def evidence_ledger_data():
    rows = build_evidence_ledger(data_dir=DATA_ROOT)
    return utf8_json({"count": len(rows), "records": rows})


@app.get("/api/diagnostics")
def diagnostics_endpoint():
    diag = get_system_diagnostics(data_dir=DATA_ROOT)
    diag["security_posture"] = {
        "csp_enabled": True,
        "nosniff_enabled": True,
        "x_frame_options": "DENY",
        "xss_injection_guard": True,
        "ssrf_guard": True,
        "rate_limit_rpm": RATE_LIMITER.max_requests,
    }
    return utf8_json(diag)


# --------------------------------------------------
# IOC DEEP INVESTIGATION API (BASELINE + LIVE FALLBACK)
# --------------------------------------------------

@app.get("/api/investigation")
def investigate_ioc(request: Request, indicator: str, live: bool = Query(True)):
    _enforce_rate_limit(request)
    try:
        cleaned = sanitize_ioc_input(indicator)
    except SecurityValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    priority_rows = read_csv_rows(PRIORITY_FILE)
    priority = next(
        (row for row in priority_rows if row.get("indicator", "").strip() == cleaned),
        None,
    )

    if priority is None:
        extra = get_saved_and_session_investigations(DATA_ROOT)
        if cleaned in extra:
            return utf8_json(extra[cleaned])
        if live:
            return utf8_json(investigate_live_ioc(cleaned, data_dir=DATA_ROOT, data_origin="user_live"))
        raise HTTPException(
            status_code=404,
            detail="IOC not found in threat priority records.",
        )

    return utf8_json(
        investigate_live_ioc(
            cleaned,
            data_dir=DATA_ROOT,
            force_offline=True,
            data_origin="sample_baseline",
        )
    )


# --------------------------------------------------
# SYSTEM HEALTH
# --------------------------------------------------

@app.get("/health")
def health_check():
    diag = get_system_diagnostics(DATA_ROOT)
    return utf8_json({
        "status": "online",
        "application": "AEGIS",
        "version": "4.0.0",
        "graph_mode": "3d_only",
        "utf8_encoding_verified": diag["utf8_encoding_verified"],
        "abuseipdb_configured": diag["abuseipdb"]["api_key_configured"],
    })


# --------------------------------------------------
# PDF INVESTIGATION REPORT
# --------------------------------------------------

@app.get("/report")
def investigation_report():
    graph = load_threat_graph()
    apply_correlations(graph)
    timeline = build_investigation_timeline(graph)

    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    output_file = REPORT_DIR / "aegis_web_investigation_report.pdf"

    report_path = generate_investigation_report(
        graph=graph,
        timeline=timeline,
        output_file=output_file,
    )

    return FileResponse(
        path=str(report_path),
        media_type="application/pdf",
        filename="AEGIS_Investigation_Report.pdf",
    )
