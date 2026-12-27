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