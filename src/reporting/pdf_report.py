from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.graphics.shapes import Drawing, String
from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak,
)


# ==========================================================
# PDF REPORT CONFIGURATION
# ==========================================================

PAGE_WIDTH, PAGE_HEIGHT = A4

DARK_BLUE = colors.HexColor("#142D4E")
ACCENT_BLUE = colors.HexColor("#2878B5")
LIGHT_BLUE = colors.HexColor("#EAF2F8")
LIGHT_GREY = colors.HexColor("#F3F5F7")
DARK_GREY = colors.HexColor("#454545")

RISK_COLORS = {
    "critical": colors.HexColor("#8B0000"),
    "high": colors.HexColor("#D9534F"),
    "medium": colors.HexColor("#E6A23C"),
    "low": colors.HexColor("#4CAF50"),
    "unassessed": colors.HexColor("#777777"),
}


# ==========================================================
# HELPER FUNCTIONS
# ==========================================================

def safe_text(value, default="N/A"):
    """Convert values into safe printable text."""

    if value is None:
        return default

    text = str(value).strip()

    if not text or text.lower() in {"nan", "none"}:
        return default

    return text


def format_score(value):
    """Format risk scores without inventing missing values."""

    if value is None:
        return "Not assessed"

    try:
        import math

        score = float(value)

        if not math.isfinite(score):
            return "Not assessed"

        return f"{score:.1f}/100"

    except (TypeError, ValueError):
        return "Not assessed"


def format_list(value):
    """Format strings and lists consistently."""

    if isinstance(value, (list, tuple, set)):
        items = [str(item) for item in value if item]
        return "; ".join(items) if items else "None"

    return safe_text(value, "None")


def make_paragraph(text, style):
    """Create an escaped ReportLab paragraph."""

    return Paragraph(escape(str(text)), style)


def create_section(title, styles):
    """Create a report section heading."""

    return [
        Spacer(1, 8),
        Paragraph(title, styles["section"]),
        Spacer(1, 5),
    ]


def create_table(data, widths=None):
    """Create a consistently formatted report table."""

    table = Table(
        data,
        colWidths=widths,
        repeatRows=1,
        hAlign="LEFT",
    )

    table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), DARK_BLUE),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("LEADING", (0, 0), (-1, -1), 11),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#D0D7DE")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [
                colors.white,
                LIGHT_GREY,
            ]),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ])
    )

    return table
def create_risk_distribution_chart(
    high_count,
    medium_count,
    low_count,
    unassessed_count,
):
    """Create a visual chart of the investigation risk distribution."""

    drawing = Drawing(450, 230)

    chart = VerticalBarChart()
    chart.x = 55
    chart.y = 45
    chart.width = 340
    chart.height = 140

    chart.data = [[
        high_count,
        medium_count,
        low_count,
        unassessed_count,
    ]]

    chart.categoryAxis.categoryNames = [
        "High/Critical",
        "Medium",
        "Low",
        "Unassessed",
    ]

    chart.categoryAxis.labels.fontSize = 8
    chart.categoryAxis.labels.angle = 0

    chart.valueAxis.valueMin = 0
    chart.valueAxis.valueMax = max(
        1,
        high_count,
        medium_count,
        low_count,
        unassessed_count,
    ) * 1.2

    chart.valueAxis.valueStep = max(
        1,
        int(chart.valueAxis.valueMax / 5),
    )

    chart.bars[0].fillColor = colors.HexColor("#2878B5")

    risk_colors = [
        RISK_COLORS["high"],
        RISK_COLORS["medium"],
        RISK_COLORS["low"],
        RISK_COLORS["unassessed"],
    ]

    for index, color in enumerate(risk_colors):
        chart.bars[(0, index)].fillColor = color

    chart.barLabelFormat = "%d"
    chart.barLabels.fontSize = 9

    drawing.add(chart)

    drawing.add(
        String(
            225,
            210,
            "AEGIS Risk Distribution",
            fontSize=13,
            textAnchor="middle",
            fillColor=DARK_BLUE,
        )
    )

    return drawing

# ==========================================================
# PDF HEADER AND FOOTER
# ==========================================================

def draw_page(canvas, document):
    """Draw the header and footer on every PDF page."""

    canvas.saveState()

    canvas.setFillColor(DARK_BLUE)

    canvas.rect(
        0,
        PAGE_HEIGHT - 13 * mm,
        PAGE_WIDTH,
        13 * mm,
        fill=1,
        stroke=0,
    )

    canvas.setFillColor(colors.white)
    canvas.setFont("Helvetica-Bold", 10)

    canvas.drawString(
        18 * mm,
        PAGE_HEIGHT - 8.5 * mm,
        "AEGIS | THREAT INTELLIGENCE",
    )

    canvas.setStrokeColor(colors.HexColor("#D0D7DE"))

    canvas.line(
        18 * mm,
        15 * mm,
        PAGE_WIDTH - 18 * mm,
        15 * mm,
    )

    canvas.setFillColor(DARK_GREY)
    canvas.setFont("Helvetica", 8)

    canvas.drawString(
        18 * mm,
        10 * mm,
        "Confidential - Investigation Report",
    )

    canvas.drawRightString(
        PAGE_WIDTH - 18 * mm,
        10 * mm,
        f"Page {document.page}",
    )

    canvas.restoreState()


# ==========================================================
# REPORT STYLES
# ==========================================================

def build_styles():

    styles = getSampleStyleSheet()

    styles.add(
        ParagraphStyle(
            name="ReportTitle",
            parent=styles["Title"],
            fontName="Helvetica-Bold",
            fontSize=23,
            leading=29,
            textColor=DARK_BLUE,
            alignment=TA_CENTER,
            spaceAfter=12,
        )
    )

    styles.add(
        ParagraphStyle(
            name="ReportSubtitle",
            parent=styles["Normal"],
            fontSize=10,
            leading=15,
            textColor=DARK_GREY,
            alignment=TA_CENTER,
        )
    )

    styles.add(
        ParagraphStyle(
            name="SectionHeading",
            parent=styles["Heading2"],
            fontName="Helvetica-Bold",
            fontSize=13,
            leading=17,
            textColor=DARK_BLUE,
            spaceBefore=10,
            spaceAfter=5,
        )
    )

    styles.add(
        ParagraphStyle(
            name="ReportBody",
            parent=styles["BodyText"],
            fontSize=9,
            leading=14,
            textColor=DARK_GREY,
        )
    )

    styles.add(
        ParagraphStyle(
            name="SmallText",
            parent=styles["BodyText"],
            fontSize=8,
            leading=11,
            textColor=DARK_GREY,
        )
    )

    return {
        "title": styles["ReportTitle"],
        "subtitle": styles["ReportSubtitle"],
        "section": styles["SectionHeading"],
        "body": styles["ReportBody"],
        "small": styles["SmallText"],
    }


# ==========================================================
# MAIN REPORT GENERATOR
# ==========================================================

def generate_investigation_report(
    graph,
    timeline,
    output_file,
):
    """
    Generate a professional AEGIS investigation PDF.

    Parameters:
        graph:
            AEGIS ThreatGraph object.

        timeline:
            AEGIS InvestigationTimeline object.

        output_file:
            Destination PDF file path.

    Returns:
        Path to the generated PDF.
    """

    if graph is None:
        raise ValueError("Threat graph cannot be None.")

    if timeline is None:
        raise ValueError("Investigation timeline cannot be None.")

    output_path = Path(output_file)

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    styles = build_styles()

    generated_at = datetime.now(timezone.utc)

    indicator_nodes = [
        node
        for node in graph.nodes.values()
        if node.node_type != "source"
    ]

    valid_nodes = [
        node
        for node in indicator_nodes
        if node.properties.get("is_valid", True) is True
    ]

    invalid_nodes = [
        node
        for node in indicator_nodes
        if node.properties.get("is_valid", True) is False
    ]

    high_risk_nodes = [
        node
        for node in indicator_nodes
        if safe_text(
            node.properties.get("risk_level"),
            "unassessed",
        ).lower() in {"high", "critical"}
    ]
    medium_risk_nodes = [
        node
        for node in indicator_nodes
        if safe_text(
            node.properties.get("risk_level"),
            "unassessed",
        ).lower() == "medium"
    ]

    low_risk_nodes = [
        node
        for node in indicator_nodes
        if safe_text(
            node.properties.get("risk_level"),
            "unassessed",
        ).lower() == "low"
    ]
    unassessed_nodes = [
        node
        for node in indicator_nodes
        if safe_text(
            node.properties.get("risk_level"),
            "unassessed",
        ).lower() == "unassessed"
    ]

    correlated_edges = [
        edge
        for edge in graph.edges
        if edge.relationship == "CORRELATED"
    ]

    timeline_events = timeline.sort_events()

    # ------------------------------------------------------
    # DOCUMENT CONFIGURATION
    # ------------------------------------------------------

    document = SimpleDocTemplate(
        str(output_path),
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=23 * mm,
        bottomMargin=22 * mm,
        title="AEGIS Investigation Report",
        author="AEGIS Threat Intelligence Platform",
        subject="Cybersecurity Threat Investigation",
    )

    story = []

    # ------------------------------------------------------
    # 1. COVER / REPORT TITLE
    # ------------------------------------------------------

    story.append(Spacer(1, 35 * mm))

    story.append(
        Paragraph(
            "AEGIS",
            styles["title"],
        )
    )

    story.append(
        Paragraph(
            "THREAT INTELLIGENCE<br/>"
            "INVESTIGATION REPORT",
            styles["title"],
        )
    )

    story.append(
        Paragraph(
            "Evidence-Based Cyber Threat Analysis",
            styles["subtitle"],
        )
    )

    story.append(Spacer(1, 15 * mm))

    cover_data = [
        ["Report Information", "Details"],
        ["Generated At", generated_at.strftime("%Y-%m-%d %H:%M UTC")],
        ["Total Indicators", str(len(indicator_nodes))],
        ["Valid Indicators", str(len(valid_nodes))],
        ["Invalid Indicators", str(len(invalid_nodes))],
        ["Correlations", str(len(correlated_edges))],
        ["Timeline Events", str(len(timeline_events))],
    ]

    story.append(
        create_table(
            cover_data,
            widths=[55 * mm, 100 * mm],
        )
    )

    story.append(Spacer(1, 15 * mm))

    story.append(
        Paragraph(
            "This report presents an evidence-based analysis "
            "of indicators of compromise, associated threat "
            "intelligence, risk assessments, correlations, "
            "and investigation events.",
            styles["body"],
        )
    )

    story.append(PageBreak())

    # ------------------------------------------------------
    # 2. INVESTIGATION SUMMARY
    # ------------------------------------------------------

    story.extend(
        create_section(
            "1. INVESTIGATION SUMMARY",
            styles,
        )
    )

    summary_data = [
        ["Metric", "Result"],
        ["Total Indicators", str(len(indicator_nodes))],
        ["Valid Indicators", str(len(valid_nodes))],
        ["Invalid Indicators", str(len(invalid_nodes))], 
["High / Critical Risk", str(len(high_risk_nodes))],
["Medium Risk", str(len(medium_risk_nodes))],
["Low Risk", str(len(low_risk_nodes))],
["Unassessed Indicators", str(len(unassessed_nodes))], 
       ["Threat Correlations", str(len(correlated_edges))],
        ["Timeline Events", str(len(timeline_events))],
    ]

    story.append(
        create_table(
            summary_data,
            widths=[85 * mm, 65 * mm],
        )
    )
    story.append(Spacer(1, 15))

    story.append(
        create_risk_distribution_chart(
            high_count=len(high_risk_nodes),
            medium_count=len(medium_risk_nodes),
            low_count=len(low_risk_nodes),
            unassessed_count=len(unassessed_nodes),
        )
    )

    story.append(Spacer(1, 10))

    story.append(Spacer(1, 10))

    story.append(
        Paragraph(
            "The investigation summary provides an overview "
            "of the indicators processed by AEGIS. Risk "
            "classifications are based on the available "
            "evidence and scoring information.",
            styles["body"],
        )
    )

    # ------------------------------------------------------
    # 3. IOC INVESTIGATION DETAILS
    # ------------------------------------------------------

    story.extend(
        create_section(
            "2. IOC INVESTIGATION DETAILS",
            styles,
        )
    )

    ioc_data = [
        [
            "Indicator",
            "Type",
            "Validation",
            "Risk Score",
            "Risk Level",
        ]
    ]

    for node in indicator_nodes:

        properties = node.properties

        ioc_data.append([
            make_paragraph(node.label, styles["small"]),
            safe_text(node.node_type),
            safe_text(
                properties.get("validation_status"),
                "Unknown",
            ),
            format_score(
                properties.get("risk_score")
            ),
            safe_text(
                properties.get("risk_level"),
                "unassessed",
            ),
        ])

    if len(ioc_data) == 1:
        ioc_data.append(["No indicators", "-", "-", "-", "-"])

    story.append(
        create_table(
            ioc_data,
            widths=[
                52 * mm,
                20 * mm,
                25 * mm,
                25 * mm,
                28 * mm,
            ],
        )
    )

    # ------------------------------------------------------
    # 4. THREAT INTELLIGENCE EVIDENCE
    # ------------------------------------------------------

    story.extend(
        create_section(
            "3. THREAT INTELLIGENCE EVIDENCE",
            styles,
        )
    )

    for node in indicator_nodes:

        properties = node.properties

        story.append(
            Paragraph(
                escape(node.label),
                styles["section"],
            )
        )

        evidence_data = [
            ["Evidence Attribute", "Value"],

            [
                "Evidence Sources",
                format_list(
                    properties.get("evidence_sources")
                ),
            ],

            [
                "Evidence Source Count",
                safe_text(
                    properties.get("evidence_source_count"),
                    "0",
                ),
            ],

            [
                "Report Count",
                safe_text(
                    properties.get("report_count"),
                    "0",
                ),
            ],

            [
                "Source Reliability",
                safe_text(
                    properties.get("source_reliability"),
                    "N/A",
                ),
            ],

            [
                "Independent Confirmation",
                safe_text(
                    properties.get("independently_confirmed"),
                    "False",
                ),
            ],

            [
                "AbuseIPDB Confidence",
                safe_text(
                    properties.get("abuse_confidence_score"),
                ),
            ],

            [
                "AbuseIPDB Total Reports",
                safe_text(
                    properties.get("abuse_total_reports"),
                ),
            ],

            [
                "AbuseIPDB Last Reported",
                safe_text(
                    properties.get("abuse_last_reported_at"),
                ),
            ],
        ]

        story.append(
            create_table(
                evidence_data,
                widths=[60 * mm, 90 * mm],
            )
        )

        story.append(Spacer(1, 8))

    # ------------------------------------------------------
    # 5. RISK ASSESSMENT AND PRIORITIZATION
    # ------------------------------------------------------

    story.extend(
        create_section(
            "4. RISK ASSESSMENT AND PRIORITIZATION",
            styles,
        )
    )

    priority_data = [
        [
            "Indicator",
            "Priority",
            "Status",
            "Risk Score",
            "Risk Level",
        ]
    ]

    for node in indicator_nodes:

        properties = node.properties

        priority_data.append([
            make_paragraph(node.label, styles["small"]),

            safe_text(
                properties.get("priority_rank"),
            ),

            safe_text(
                properties.get("priority_status"),
                "unassessed",
            ),

            format_score(
                properties.get("priority_risk_score")
            ),

            safe_text(
                properties.get("priority_risk_level"),
                properties.get("risk_level", "unassessed"),
            ),
        ])

    if len(priority_data) == 1:
        priority_data.append(["No data", "-", "-", "-", "-"])

    story.append(
        create_table(
            priority_data,
            widths=[
                48 * mm,
                20 * mm,
                30 * mm,
                27 * mm,
                25 * mm,
            ],
        )
    )

    story.append(Spacer(1, 10))

    for node in indicator_nodes:

        properties = node.properties

        story.append(
            Paragraph(
                f"<b>{escape(node.label)}</b>",
                styles["body"],
            )
        )

        story.append(
            make_paragraph(
                "Scoring Reasons: "
                + safe_text(
                    properties.get("score_reasons"),
                    "No scoring reasons available.",
                ),
                styles["small"],
            )
        )

        story.append(
            make_paragraph(
                "Priority Reasons: "
                + safe_text(
                    properties.get("priority_reasons"),
                    "No priority reasons available.",
                ),
                styles["small"],
            )
        )

        story.append(Spacer(1, 5))

    # ------------------------------------------------------
    # 6. THREAT CORRELATIONS
    # ------------------------------------------------------

    story.extend(
        create_section(
            "5. THREAT CORRELATIONS",
            styles,
        )
    )

    correlation_data = [
        [
            "Source Indicator",
            "Related Indicator",
            "Strength",
            "Reasons",
        ]
    ]

    for edge in correlated_edges:

        source_node = graph.nodes.get(edge.source)
        target_node = graph.nodes.get(edge.target)

        if source_node is None or target_node is None:
            continue

        reasons = format_list(
            edge.properties.get("reasons", [])
        )

        correlation_data.append([
            make_paragraph(source_node.label, styles["small"]),
            make_paragraph(target_node.label, styles["small"]),
            safe_text(
                edge.properties.get("strength"),
                "N/A",
            ),
            make_paragraph(reasons, styles["small"]),
        ])

    if len(correlation_data) == 1:
        correlation_data.append([
            "No correlations",
            "-",
            "-",
            "-",
        ])

    story.append(
        create_table(
            correlation_data,
            widths=[
                42 * mm,
                42 * mm,
                20 * mm,
                46 * mm,
            ],
        )
    )

    # ------------------------------------------------------
    # 7. INVESTIGATION TIMELINE
    # ------------------------------------------------------

    story.extend(
        create_section(
            "6. INVESTIGATION TIMELINE",
            styles,
        )
    )

    timeline_data = [
        [
            "Timestamp",
            "Event Type",
            "Indicator",
            "Severity",
            "Description",
        ]
    ]

    for event in timeline_events:

        timeline_data.append([
            safe_text(event.timestamp),
            safe_text(event.event_type),
            make_paragraph(event.indicator, styles["small"]),
            safe_text(event.severity),
            make_paragraph(event.description, styles["small"]),
        ])

    if len(timeline_data) == 1:
        timeline_data.append([
            "-",
            "No events",
            "-",
            "-",
            "-",
        ])

    story.append(
        create_table(
            timeline_data,
            widths=[
                30 * mm,
                24 * mm,
                32 * mm,
                18 * mm,
                46 * mm,
            ],
        )
    )

    # ------------------------------------------------------
    # 8. INVESTIGATION CONCLUSION
    # ------------------------------------------------------

    story.extend(
        create_section(
            "7. INVESTIGATION CONCLUSION",
            styles,
        )
    )

    if not indicator_nodes:

        conclusion = (
            "No indicators were available for investigation. "
            "Additional threat intelligence data is required."
        )

    else:

        conclusion = (
            f"AEGIS processed {len(indicator_nodes)} indicators. "
            f"{len(valid_nodes)} indicators passed validation, "
            f"while {len(invalid_nodes)} indicators failed validation. "
            f"{len(high_risk_nodes)} indicators were classified "
            f"as high or critical risk, and "
            f"{len(unassessed_nodes)} indicators remain unassessed. "
            f"The investigation identified "
            f"{len(correlated_edges)} threat correlations."
        )

    story.append(
        Paragraph(
            escape(conclusion),
            styles["body"],
        )
    )

    story.append(Spacer(1, 10))

    story.append(
        Paragraph(
            "<b>Assessment Limitation:</b> Risk classifications "
            "represent explainable assessments based on available "
            "evidence. An unassessed indicator does not mean that "
            "the indicator is harmless. This report is a "
            "decision-support document and does not independently "
            "confirm malicious activity.",
            styles["small"],
        )
    )

    # ------------------------------------------------------
    # BUILD PDF
    # ------------------------------------------------------

    document.build(
        story,
        onFirstPage=draw_page,
        onLaterPages=draw_page,
    )

    return output_path