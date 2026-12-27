import json

from analysis.build_timeline import (
    build_investigation_timeline,
)


def build_intelligence_panel_script(graph) -> str:
    """
    Build the AEGIS Intelligence Panel with
    correlation intelligence and investigation timeline.
    """

    # -------------------------------------------------
    # BUILD TIMELINE
    # -------------------------------------------------

    timeline = build_investigation_timeline(graph)

    # -------------------------------------------------
    # BUILD NODE DATA
    # -------------------------------------------------

    node_data = {}

    for node in graph.nodes.values():

        correlations = []

        for edge in graph.edges:

            if edge.relationship != "CORRELATED":
                continue

            if (
                edge.source != node.node_id
                and edge.target != node.node_id
            ):
                continue

            other_id = (
                edge.target
                if edge.source == node.node_id
                else edge.source
            )

            other_node = graph.nodes.get(other_id)

            if other_node is None:
                continue

            if (
                node.properties.get("is_valid", True) is not True
                or other_node.properties.get("is_valid", True) is not True
            ):
                continue

            correlations.append(
                {
                    "node_id": other_node.node_id,
                    "label": other_node.label,
                    "type": other_node.node_type,
                    "risk_level": other_node.properties.get(
                        "risk_level",
                        "unscored",
                    ),
                    "risk_score": other_node.properties.get(
                        "risk_score",
                        0,
                    ),
                    "strength": edge.properties.get(
                        "strength",
                        1,
                    ),
                    "reasons": edge.properties.get(
                        "reasons",
                        [],
                    ),
                }
            )

        properties = dict(node.properties)
        is_valid = properties.get("is_valid", True) is True
        properties["is_valid"] = is_valid
        properties["validation_status"] = (
            "valid" if is_valid else "invalid"
        )

        node_data[node.node_id] = {
            "node_id": node.node_id,
            "label": node.label,
            "type": node.node_type,
            "properties": properties,
            "correlations": correlations if is_valid else [],
        }

    # -------------------------------------------------
    # TIMELINE DATA
    # -------------------------------------------------

    timeline_data = {}

    for event in timeline.events:

        indicator = event.indicator

        if indicator not in timeline_data:
            timeline_data[indicator] = []

        timeline_data[indicator].append(
            {
                "event_id": event.event_id,
                "timestamp": event.timestamp,
                "event_type": event.event_type,
                "title": event.title,
                "description": event.description,
                "severity": event.severity,
                "properties": event.properties,
            }
        )

    # Sort each indicator timeline
    for indicator in timeline_data:

        timeline_data[indicator].sort(
            key=lambda event: event["timestamp"]
        )

    node_data_json = json.dumps(
        node_data,
        ensure_ascii=False,
    ).replace("</", "<\\/")

    timeline_data_json = json.dumps(
        timeline_data,
        ensure_ascii=False,
    ).replace("</", "<\\/")

    return f"""
<style>

#aegis-intelligence-panel {{
    position: fixed;

    top: 105px;
    right: 20px;

    width: 360px;
    max-height: calc(100vh - 140px);

    overflow-y: auto;

    z-index: 9999;

    background: rgba(7, 11, 22, 0.97);

    border: 1px solid #334155;

    border-radius: 16px;

    padding: 20px;

    box-shadow:
        0 25px 60px rgba(0, 0, 0, 0.55);

    font-family: Arial, sans-serif;

    color: #e5e7eb;
}}

#aegis-intelligence-header {{
    display: flex;
    align-items: center;
    justify-content: space-between;

    margin-bottom: 16px;
}}

#aegis-intelligence-title {{
    color: #38bdf8;

    font-size: 19px;

    font-weight: bold;
}}

#aegis-intelligence-status {{
    color: #22c55e;

    font-size: 11px;

    font-weight: bold;
}}

.aegis-section {{
    margin-top: 18px;

    padding-top: 14px;

    border-top: 1px solid #1e293b;
}}

.aegis-section-title {{
    color: #94a3b8;

    font-size: 11px;

    font-weight: bold;

    letter-spacing: 1px;

    margin-bottom: 10px;
}}

.aegis-indicator {{
    color: #f8fafc;

    font-size: 17px;

    font-weight: bold;

    word-break: break-word;

    margin-bottom: 12px;
}}

.aegis-row {{
    display: flex;

    justify-content: space-between;

    padding: 7px 0;

    border-bottom: 1px solid #172033;

    font-size: 13px;
}}

.aegis-label {{
    color: #64748b;
}}

.aegis-value {{
    color: #e2e8f0;

    font-weight: bold;
}}

.aegis-risk {{
    text-transform: uppercase;

    font-weight: bold;
}}

.aegis-correlation {{
    background: #0f172a;

    border: 1px solid #334155;

    border-radius: 10px;

    padding: 12px;

    margin-bottom: 9px;
}}

.aegis-correlation-name {{
    color: #f8fafc;

    font-weight: bold;

    margin-bottom: 6px;

    word-break: break-word;
}}

.aegis-correlation-meta {{
    color: #94a3b8;

    font-size: 12px;

    margin-bottom: 7px;
}}

.aegis-correlation-reason {{
    color: #cbd5e1;

    font-size: 12px;

    line-height: 1.5;
}}

.aegis-status-card {{
    background: #0f172a;
    border: 1px solid #334155;
    border-radius: 10px;
    padding: 12px;
    margin-top: 10px;
}}

.aegis-status-valid {{
    color: #22c55e;
    font-weight: bold;
}}

.aegis-status-invalid {{
    color: #ef4444;
    font-weight: bold;
}}

.aegis-status-reason {{
    color: #cbd5e1;
    font-size: 12px;
    line-height: 1.5;
    margin-top: 7px;
}}

.aegis-evidence-item {{
    color: #cbd5e1;
    font-size: 12px;
    line-height: 1.5;
    padding: 5px 0;
}}

.aegis-timeline {{
    position: relative;

    margin-left: 5px;
}}

.aegis-timeline-event {{
    position: relative;

    padding-left: 25px;

    padding-bottom: 17px;

    border-left: 1px solid #334155;

    margin-left: 5px;
}}

.aegis-timeline-event:last-child {{
    border-left: none;

    padding-bottom: 5px;
}}

.aegis-timeline-dot {{
    position: absolute;

    left: -6px;

    top: 2px;

    width: 10px;

    height: 10px;

    border-radius: 50%;

    background: #38bdf8;

    box-shadow:
        0 0 10px rgba(56, 189, 248, 0.5);
}}

.aegis-timeline-time {{
    color: #64748b;

    font-size: 10px;

    margin-bottom: 4px;
}}

.aegis-timeline-title {{
    color: #f8fafc;

    font-size: 13px;

    font-weight: bold;

    margin-bottom: 4px;
}}

.aegis-timeline-description {{
    color: #94a3b8;

    font-size: 11px;

    line-height: 1.5;
}}

.aegis-timeline-type {{
    display: inline-block;

    margin-top: 6px;

    padding: 3px 7px;

    border-radius: 5px;

    background: #172033;

    color: #38bdf8;

    font-size: 9px;

    font-weight: bold;

    text-transform: uppercase;
}}

#aegis-clear-selection {{
    width: 100%;

    margin-top: 18px;

    padding: 10px;

    border: none;

    border-radius: 8px;

    background: #334155;

    color: #e2e8f0;

    cursor: pointer;

    font-weight: bold;
}}

#aegis-clear-selection:hover {{
    background: #475569;
}}

.aegis-empty {{
    color: #64748b;

    font-size: 12px;

    padding: 8px 0;
}}

</style>


<div id="aegis-intelligence-panel">

    <div id="aegis-intelligence-header">

        <div id="aegis-intelligence-title">
            🛡 AEGIS INTELLIGENCE
        </div>

        <div id="aegis-intelligence-status">
            ● ONLINE
        </div>

    </div>

    <div id="aegis-intelligence-content">

        <div class="aegis-empty">
            Select a threat node to begin investigation.
        </div>

    </div>

</div>


<script>

const aegisNodeData = {node_data_json};

const aegisTimelineData = {timeline_data_json};


function aegisRiskClass(level) {{

    const normalized =
        String(level || "unscored").toLowerCase();

    if (normalized === "critical") {{
        return "color:#f43f5e;";
    }}

    if (normalized === "high") {{
        return "color:#ef4444;";
    }}

    if (normalized === "medium") {{
        return "color:#f59e0b;";
    }}

    if (normalized === "low") {{
        return "color:#22c55e;";
    }}

    return "color:#94a3b8;";
}}


function aegisTimelineDotColor(severity) {{

    const normalized =
        String(severity || "info").toLowerCase();

    if (normalized === "critical") {{
        return "#ef4444";
    }}

    if (normalized === "high") {{
        return "#ef4444";
    }}

    if (normalized === "medium") {{
        return "#f59e0b";
    }}

    if (normalized === "low") {{
        return "#22c55e";
    }}

    return "#38bdf8";
}}
function aegisNavigateToRelatedIOC(nodeId) {{

    if (!aegisNodeData[nodeId]) {{
        console.warn(
            "Related IOC data not found:",
            nodeId
        );
        return;
    }}

    if (typeof aegisRestoreGraph === "function") {{
        aegisRestoreGraph();
    }}

    network.selectNodes([nodeId], true);

    if (typeof aegisActivateFocus === "function") {{
        aegisActivateFocus(nodeId);
    }}

    network.focus(nodeId, {{
        scale: 1.5,
        animation: {{
            duration: 700,
            easingFunction: "easeInOutQuad"
        }}
    }});

    showAegisNode(nodeId);
}}

function showAegisNode(nodeId) {{

    const content =
        document.getElementById(
            "aegis-intelligence-content"
        );

    const data = aegisNodeData[nodeId];

    if (!data) {{

        content.innerHTML =
            '<div class="aegis-empty">' +
            'No intelligence available.' +
            '</div>';

        return;
    }}

    let html = "";

    html +=
        '<div class="aegis-indicator">' +
        escapeAegisHtml(data.label) +
        '</div>';

    html +=
        '<div class="aegis-row">' +
        '<span class="aegis-label">Type</span>' +
        '<span class="aegis-value">' +
        escapeAegisHtml(data.type) +
        '</span>' +
        '</div>';

    const properties = data.properties || {{}};

    const riskLevel =
        properties.risk_level || "unscored";

  const riskScore =
    (String(riskLevel).toLowerCase() === "unassessed" ||
     properties.risk_score === null ||
     properties.risk_score === undefined)
        ? "N/A"
        : properties.risk_score;

    html +=
        '<div class="aegis-row">' +
        '<span class="aegis-label">Risk</span>' +
        '<span class="aegis-value aegis-risk" style="' +
        aegisRiskClass(riskLevel) +
        '">' +
        escapeAegisHtml(riskLevel) +
        '</span>' +
        '</div>';

    html +=
        '<div class="aegis-row">' +
        '<span class="aegis-label">Risk Score</span>' +
        '<span class="aegis-value">' +
        escapeAegisHtml(riskScore) +
        '</span>' +
        '</div>';

    // ---------------------------------------------
    // VALIDATION AND INVESTIGATION STATUS
    // ---------------------------------------------

    const isValid = properties.is_valid !== false;
    const validationStatus = isValid ? "VALID" : "INVALID";
    const investigationStatus = isValid ? "ACCEPTED" : "REJECTED";
    const validationColor = isValid
        ? "aegis-status-valid"
        : "aegis-status-invalid";

    html +=
        '<div class="aegis-section">' +
        '<div class="aegis-section-title">' +
        'VALIDATION STATUS' +
        '</div>' +
        '<div class="aegis-status-card">' +
        '<div class="' + validationColor + '">' +
        escapeAegisHtml(validationStatus) +
        '</div>';

    if (!isValid) {{
        html +=
            '<div class="aegis-status-reason">' +
            'Reason: This indicator failed format validation ' +
            'and was excluded from threat analysis.' +
            '</div>';
    }} else {{
        html +=
            '<div class="aegis-status-reason">' +
            'The indicator passed the configured format checks.' +
            '</div>';
    }}

    html +=
        '</div>' +
        '<div class="aegis-row">' +
        '<span class="aegis-label">Investigation Status</span>' +
        '<span class="aegis-value">' +
        escapeAegisHtml(investigationStatus) +
        '</span>' +
        '</div>' +
        '</div>';

    // ---------------------------------------------
    // EVIDENCE SECTION
    // ---------------------------------------------

    html +=
        '<div class="aegis-section">' +
        '<div class="aegis-section-title">' +
        'RISK EVIDENCE' +
        '</div>';

       const rawEvidence = properties.score_reasons || [];
    const evidence = Array.isArray(rawEvidence) ? rawEvidence : String(rawEvidence).split(";").map(function(item) {{ return item.trim(); }}).filter(function(item) {{ return item.length > 0; }});

    if (evidence.length > 0) {{
        evidence.forEach(function(reason) {{
            html +=
                '<div class="aegis-evidence-item">• ' +
                escapeAegisHtml(reason) +
                '</div>';
        }});
    }} else {{
        html +=
            '<div class="aegis-empty">' +
            'No scoring evidence recorded for this indicator.' +
            '</div>';
    }}

    html += '</div>';


    // ---------------------------------------------
    // CORRELATION SECTION
        // ---------------------------------------------
    // EVIDENCE AND PRIORITY SECTION
    // ---------------------------------------------

    if (properties.priority_status !== undefined) {{

        const esc = function(value) {{
            return String(value)
                .replace(/&/g, "&amp;")
                .replace(/</g, "&lt;")
                .replace(/>/g, "&gt;");
        }};

        const rankValue =
            (properties.priority_rank === null ||
             properties.priority_rank === undefined)
                ? "Not ranked"
                : "#" + properties.priority_rank;

        const confirmedValue =
            properties.independently_confirmed === true
                ? "Yes"
                : "Not established";

        const evidenceSources =
            properties.evidence_sources
                ? properties.evidence_sources
                : "None recorded";

        const priorityRows = [
            ["Priority Rank", rankValue],
            ["Priority Status", properties.priority_status],
            ["Evidence Sources", evidenceSources],
            ["Source Count", properties.evidence_source_count !== undefined ? properties.evidence_source_count : 0],
            ["Report Count", properties.report_count !== undefined ? properties.report_count : "N/A"],
            ["Source Reliability", properties.source_reliability !== undefined ? properties.source_reliability : "N/A"],
            ["Independently Confirmed", confirmedValue],
            ["Priority Reasons", properties.priority_reasons || "None recorded"]
        ];

        html +=
            '<div class="aegis-section">' +
            '<div class="aegis-section-title">' +
            'EVIDENCE AND PRIORITY' +
            '</div>';

        priorityRows.forEach(function(row) {{
            html +=
                '<div class="aegis-row">' +
                '<span class="aegis-label">' + esc(row[0]) + '</span>' +
                '<span class="aegis-value">' + esc(row[1]) + '</span>' +
                '</div>';
        }});

        html += '</div>';
    }}

    html +=
        '<div class="aegis-section">' +
        '<div class="aegis-section-title">' +
        'THREAT CORRELATIONS' +
        '</div>';
            // ---------------------------------------------
    // ABUSEIPDB INTELLIGENCE SECTION
    // ---------------------------------------------

    const abuseConfidence =
        properties.abuse_confidence_score;

    const abuseReports =
        properties.abuse_total_reports;

    const abuseLastReported =
        properties.abuse_last_reported_at;

    const hasAbuseData =
        abuseConfidence !== undefined &&
        abuseConfidence !== null;

    if (hasAbuseData) {{

        const abuseRows = [
            [
                "AbuseIPDB Confidence Score",
                abuseConfidence + "%"
            ],
            [
                "AbuseIPDB Total Reports",
                abuseReports !== null &&
                abuseReports !== undefined
                    ? abuseReports
                    : "N/A"
            ],
            [
                "Last Reported",
                abuseLastReported || "N/A"
            ],
            [
                "Enrichment Status",
                "Successfully enriched"
            ]
        ];

        html +=
            '<div class="aegis-section">' +
            '<div class="aegis-section-title">' +
            'ABUSEIPDB INTELLIGENCE' +
            '</div>';

        abuseRows.forEach(function(row) {{
            html +=
                '<div class="aegis-row">' +
                '<span class="aegis-label">' +
                escapeAegisHtml(row[0]) +
                '</span>' +
                '<span class="aegis-value">' +
                escapeAegisHtml(row[1]) +
                '</span>' +
                '</div>';
        }});

        html += '</div>';
    }}

    if (
        data.correlations &&
        data.correlations.length > 0
    ) {{

       data.correlations.forEach(
    function(correlation) {{

        const relatedNodeId = correlation.node_id;

        const riskLevel = (
            correlation.risk_level || "unscored"
        ).toUpperCase();

        html +=
            '<div class="aegis-correlation" ' +
            'style="cursor:pointer; transition:0.2s;" ' +
            'title="Click to investigate this related IOC" ' +
            'data-node-id="' + escapeAegisHtml(relatedNodeId) + '" ' +
            'onclick="aegisNavigateToRelatedIOC(this.dataset.nodeId)">';

        html +=
            '<div class="aegis-correlation-name">' +
            escapeAegisHtml(correlation.label) +
            '</div>';

        html +=
            '<div class="aegis-correlation-meta">' +
            'Type: ' +
            escapeAegisHtml(correlation.type) +
            ' · Risk: ' +
            escapeAegisHtml(riskLevel) +
            ' · Strength: ' +
            escapeAegisHtml(correlation.strength) +
            '</div>';

        if (
            correlation.reasons &&
            correlation.reasons.length > 0
        ) {{

            html +=
                '<div class="aegis-correlation-reason">';

            correlation.reasons.forEach(
                function(reason) {{

                    html +=
                        '• ' +
                        escapeAegisHtml(reason) +
                        '<br>';

                }}
            );

            html += '</div>';
        }}

        html +=
            '<div style="color:#38bdf8;' +
            'font-size:11px;margin-top:10px;">' +
            '↗ INVESTIGATE RELATED IOC' +
            '</div>';

        html += '</div>';

    }}
);

    }} else {{

        html +=
            '<div class="aegis-empty">' +
            'No correlations detected.' +
            '</div>';

    }}

    html += '</div>';


    // ---------------------------------------------
    // INVESTIGATION TIMELINE
    // ---------------------------------------------

    html +=
        '<div class="aegis-section">' +
        '<div class="aegis-section-title">' +
        '🕒 INVESTIGATION TIMELINE' +
        '</div>';

    const timeline =
        aegisTimelineData[data.label] || [];

    if (timeline.length > 0) {{

        html +=
            '<div class="aegis-timeline">';

        timeline.forEach(
            function(event) {{

                const dotColor =
                    aegisTimelineDotColor(
                        event.severity
                    );

                html +=
                    '<div class="aegis-timeline-event">';

                html +=
                    '<div ' +
                    'class="aegis-timeline-dot" ' +
                    'style="background:' +
                    dotColor +
                    ';"></div>';

                html +=
                    '<div class="aegis-timeline-time">' +
                    escapeAegisHtml(
                        event.timestamp
                    ) +
                    '</div>';

                html +=
                    '<div class="aegis-timeline-title">' +
                    escapeAegisHtml(
                        event.title
                    ) +
                    '</div>';

                html +=
                    '<div class="aegis-timeline-description">' +
                    escapeAegisHtml(
                        event.description
                    ) +
                    '</div>';

                html +=
                    '<span class="aegis-timeline-type">' +
                    escapeAegisHtml(
                        event.event_type
                    ) +
                    '</span>';

                html += '</div>';

            }}
        );

        html += '</div>';

    }} else {{

        html +=
            '<div class="aegis-empty">' +
            'No investigation events available.' +
            '</div>';

    }}

    html += '</div>';


    html +=
        '<button id="aegis-clear-selection">' +
        'CLEAR SELECTION' +
        '</button>';

    content.innerHTML = html;


    document.getElementById(
        "aegis-clear-selection"
    ).addEventListener(
        "click",
        function() {{

            network.unselectAll();

            content.innerHTML =
                '<div class="aegis-empty">' +
                'Select a threat node to begin investigation.' +
                '</div>';

        }}
    );

}}


function escapeAegisHtml(value) {{

    return String(value)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}}

</script>
"""