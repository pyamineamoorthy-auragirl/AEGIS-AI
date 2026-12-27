import csv
import math
from collections import Counter
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, FileResponse

from analysis.build_threat_graph import build_threat_graph
from analysis.apply_correlations import apply_correlations
from analysis.build_timeline import build_investigation_timeline

from visualization.threat_graph_visualizer import visualize_threat_graph
from reporting.pdf_report import generate_investigation_report


# --------------------------------------------------
# AEGIS CONFIGURATION
# --------------------------------------------------

ROOT = Path(__file__).resolve().parents[2]

DATA_DIR = ROOT / "data" / "processed"
REPORT_DIR = ROOT / "reports"

SCORED_FILE = DATA_DIR / "scored_iocs.csv"
PRIORITY_FILE = DATA_DIR / "threat_priorities.csv"

DASHBOARD_FILE = ROOT / "src" / "webapp" / "dashboard.html"


app = FastAPI(
    title="AEGIS",
    description="Cybersecurity Threat Intelligence and Investigation Platform",
    version="2.0.0",
)


# --------------------------------------------------
# CSV HELPERS
# --------------------------------------------------

def read_csv_rows(file_path):

    if not file_path.exists():
        raise HTTPException(
            status_code=404,
            detail=f"Data file not found: {file_path.name}",
        )

    with file_path.open(
        "r",
        encoding="utf-8-sig",
        newline="",
    ) as file:

        return list(csv.DictReader(file))


def safe_int(value, default=0):

    try:
        return int(float(value))
    except (TypeError, ValueError, OverflowError):
        return default


def safe_float(value):


    try:
        number = float(value)

        if not math.isfinite(number):
            return None

        return number

    except (TypeError, ValueError, OverflowError):
        return None

# --------------------------------------------------
# CSV READER WITH DUPLICATE HEADER SUPPORT
# --------------------------------------------------

def read_csv_rows_unique(file_path):

    if not file_path.exists():
        raise HTTPException(
            status_code=404,
            detail=f"Data file not found: {file_path.name}",
        )

    with file_path.open(
        "r",
        encoding="utf-8-sig",
        newline="",
    ) as file:

        reader = csv.reader(file)

        headers = next(reader, [])

        unique_headers = []
        header_counts = {}

        for header in headers:

            count = header_counts.get(header, 0) + 1
            header_counts[header] = count

            if count == 1:
                unique_headers.append(header)
            else:
                unique_headers.append(
                    f"{header}__{count}"
                )

        rows = []

        for values in reader:

            if not values:
                continue

            row = {}

            for index, header in enumerate(unique_headers):

                row[header] = (
                    values[index]
                    if index < len(values)
                    else ""
                )

            rows.append(row)

        return rows
    try:
        number = float(value)

        if not math.isfinite(number):
            return None

        return number

    except (TypeError, ValueError, OverflowError):
        return None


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
# ADVANCED DASHBOARD
# --------------------------------------------------

@app.get("/", response_class=HTMLResponse)
def home():

    if not DASHBOARD_FILE.exists():
        raise HTTPException(
            status_code=404,
            detail="Dashboard HTML file not found.",
        )

    return HTMLResponse(
        content=DASHBOARD_FILE.read_text(
            encoding="utf-8"
        )
    )


# --------------------------------------------------
# DASHBOARD DATA API
# --------------------------------------------------

@app.get("/api/dashboard")
def dashboard_data():

    priority_rows = read_csv_rows(PRIORITY_FILE)

    risk_counts = {
        "high": 0,
        "medium": 0,
        "low": 0,
        "unassessed": 0,
    }

    indicators = []
    type_counts = Counter()

    # ----------------------------------------------
    # IOC AND RISK ANALYSIS
    # ----------------------------------------------

    for row in priority_rows:

        risk_level = (
            row.get("risk_level") or ""
        ).strip().lower()

        risk_score = safe_float(
            row.get("risk_score")
        )

        if risk_level not in risk_counts or risk_score is None:
            risk_level = "unassessed"

        risk_counts[risk_level] += 1

        indicator_type = (
            row.get("indicator_type") or "unknown"
        ).strip().lower()

        type_counts[indicator_type] += 1

        indicators.append({
            "priority_rank": safe_int(
                row.get("priority_rank")
            ),
            "indicator": row.get("indicator", ""),
            "indicator_type": indicator_type,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "evidence_signal_count": safe_int(
                row.get("evidence_signal_count")
            ),
            "priority_status": (
                row.get("priority_status") or "unassessed"
            ),
        })

    # ----------------------------------------------
    # GRAPH AND CORRELATION ANALYSIS
    # ----------------------------------------------

    graph = load_threat_graph()

    correlations = apply_correlations(graph)

    timeline = build_investigation_timeline(graph)

    # ----------------------------------------------
    # INVESTIGATION ACTIVITY
    # ----------------------------------------------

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

    # ----------------------------------------------
    # IOC TYPE DISTRIBUTION
    # ----------------------------------------------

    ioc_type_distribution = [
        {
            "type": indicator_type,
            "count": count,
        }
        for indicator_type, count in sorted(
            type_counts.items()
        )
    ]

    # ----------------------------------------------
    # FINAL DASHBOARD RESPONSE
    # ----------------------------------------------

    return {
        "summary": {
            "total_indicators": len(priority_rows),

            "high": risk_counts["high"],
            "medium": risk_counts["medium"],
            "low": risk_counts["low"],
            "unassessed": risk_counts["unassessed"],

            "total_nodes": len(graph.nodes),
            "total_edges": len(graph.edges),

            "correlations": len(correlations),
        },

        "indicators": indicators,

        "ioc_type_distribution": ioc_type_distribution,

        "activity": activity,
    }

# --------------------------------------------------
# IOC DEEP INVESTIGATION API
# --------------------------------------------------

@app.get("/api/investigation")
def investigate_ioc(indicator: str):

    indicator = indicator.strip()

    if not indicator:
        raise HTTPException(
            status_code=400,
            detail="IOC indicator cannot be empty.",
        )

    # Load actual project records
    priority_rows = read_csv_rows(PRIORITY_FILE)
    scored_rows = read_csv_rows_unique(SCORED_FILE)

    evidence_file = ROOT / "data" / "raw" / "threat_evidence.csv"
    evidence_rows = read_csv_rows(evidence_file)

    # Find priority record
    priority = next(
        (
            row for row in priority_rows
            if row.get("indicator", "").strip() == indicator
        ),
        None,
    )

    if priority is None:
        raise HTTPException(
            status_code=404,
            detail="IOC not found in threat priority records.",
        )

    # Find matching enrichment and validation records
    matching_scored = [
        row for row in scored_rows
        if row.get("indicator", "").strip() == indicator
    ]

    # Prefer a successfully enriched record
    enrichment = next(
        (
            row for row in matching_scored
            if row.get("enrichment_status", "").lower() == "success"
        ),
        matching_scored[0] if matching_scored else {},
    )

    # Find actual evidence records
    matching_evidence = [
        row for row in evidence_rows
        if row.get("indicator", "").strip() == indicator
    ]

    evidence = []

    for row in matching_evidence:

        evidence.append({
            "source": row.get("source", ""),
            "source_reliability": safe_float(
                row.get("source_reliability")
            ),
            "report_count": safe_int(
                row.get("report_count")
            ),
            "independently_confirmed": (
                row.get("independently_confirmed", "").lower()
                == "true"
            ),
        })

    # Enrichment information
    enrichment_details = {
        "collection_source": enrichment.get("source", ""),
        "provider": enrichment.get("source__2", ""),
        "status": enrichment.get("enrichment_status", "unavailable"),
        "ip_address": enrichment.get("ip_address", ""),
        "country_code": enrichment.get("country_code", ""),
        "is_public": enrichment.get("is_public", ""),
        "abuse_confidence_score": safe_float(
            enrichment.get("abuse_confidence_score")
        ),
        "total_reports": safe_int(
            enrichment.get("total_reports")
        ),
        "last_reported_at": enrichment.get("last_reported_at", ""),
    }

    # Risk assessment from priority records
    risk_assessment = {
        "risk_score": safe_float(
            priority.get("risk_score")
        ),
        "risk_level": priority.get("risk_level", "unassessed"),
        "priority_rank": safe_int(
            priority.get("priority_rank")
        ),
        "priority_status": priority.get("priority_status", ""),
        "priority_reasons": [
            reason.strip()
            for reason in priority.get(
                "priority_reasons", ""
            ).split(";")
            if reason.strip()
        ],
        "is_calibrated_probability": False,
    }

    return {
        "indicator": indicator,

        "classification": {
            "type": priority.get("indicator_type", "unknown"),
            "is_valid": (
                enrichment.get("is_valid", "").lower() == "true"
            ),
            "normalized_indicator": enrichment.get(
                "normalized_indicator", indicator
            ),
        },

        "risk_assessment": risk_assessment,

        "evidence": {
            "source_count": len(matching_evidence),
            "signal_count": safe_int(
                priority.get("evidence_signal_count")
            ),
            "records": evidence,
        },

        "enrichment": enrichment_details,

        "investigation": {
            "ioc_record_count": safe_int(
                priority.get("ioc_record_count")
            ),
            "ioc_sources": priority.get("ioc_sources", ""),
            "report_count": safe_float(
                priority.get("report_count")
            ),
            "source_reliability": safe_float(
                priority.get("source_reliability")
            ),
            "independently_confirmed": (
                priority.get(
                    "independently_confirmed", ""
                ).lower() == "true"
            ),
        },
    }

# --------------------------------------------------
# SYSTEM HEALTH
# --------------------------------------------------

@app.get("/health")
def health_check():

    return {
        "status": "online",
        "application": "AEGIS",
        "version": "2.0.0",
    }


# --------------------------------------------------
# INTERACTIVE THREAT GRAPH
# --------------------------------------------------

@app.get("/graph", response_class=HTMLResponse)
def threat_graph():

    graph = load_threat_graph()

    REPORT_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    output_file = (
        REPORT_DIR / "aegis_web_threat_graph.html"
    )

    visualize_threat_graph(
        graph,
        str(output_file),
    )

    if not output_file.exists():
        raise HTTPException(
            status_code=500,
            detail="Threat graph generation failed.",
        )

    return HTMLResponse(
        content=output_file.read_text(
            encoding="utf-8"
        )
    )


# --------------------------------------------------
# PDF INVESTIGATION REPORT
# --------------------------------------------------

@app.get("/report")
def investigation_report():

    graph = load_threat_graph()

    apply_correlations(graph)

    timeline = build_investigation_timeline(graph)

    REPORT_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    output_file = (
        REPORT_DIR / "aegis_web_investigation_report.pdf"
    )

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