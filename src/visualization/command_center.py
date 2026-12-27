from collections import Counter


def build_command_center_data(graph) -> dict:
    """
    Build summary statistics for the AEGIS Command Center.
    """

    risk_levels = []

    for node in graph.nodes.values():

        if node.node_type == "source":
            continue

        risk = str(
            node.properties.get(
                "risk_level",
                "unscored",
            )
        ).lower()

        risk_levels.append(risk)

    counts = Counter(risk_levels)

    return {
        "total_nodes": len(graph.nodes),
        "total_edges": len(graph.edges),
        "total_indicators": len(risk_levels),
        "high": counts.get("high", 0),
        "medium": counts.get("medium", 0),
        "low": counts.get("low", 0),
        "unscored": counts.get("unscored", 0),
    }

def build_command_center_panel(graph) -> str:
    """
    Build the AEGIS Command Center dashboard UI.
    """

    data = build_command_center_data(graph)

    return f"""
<style>

#aegis-command-center {{
    position: fixed;
    top: 0;
    left: 0;
    width: 100%;
    height: 82px;

    background: rgba(7, 11, 22, 0.96);
    border-bottom: 1px solid #1e293b;

    color: #e5e7eb;

    font-family: Arial, sans-serif;

    z-index: 9998;

    display: flex;
    align-items: center;

    padding: 0 24px;
    box-sizing: border-box;

    backdrop-filter: blur(12px);
}}

#aegis-brand {{
    width: 250px;
}}

#aegis-brand .logo {{
    color: #38bdf8;
    font-size: 24px;
    font-weight: bold;
}}

#aegis-brand .subtitle {{
    color: #64748b;
    font-size: 10px;
    letter-spacing: 2px;
}}

#aegis-stat-container {{
    display: flex;
    gap: 12px;
    align-items: center;
}}

.aegis-stat {{
    min-width: 105px;
    padding: 9px 14px;

    background: #0f172a;

    border: 1px solid #1e293b;
    border-radius: 8px;

    text-align: center;
}}

.aegis-stat-label {{
    font-size: 10px;
    color: #94a3b8;
    letter-spacing: 1px;
}}

.aegis-stat-value {{
    font-size: 20px;
    font-weight: bold;
    margin-top: 3px;
}}

.high {{
    color: #ef4444;
}}

.medium {{
    color: #f59e0b;
}}

.low {{
    color: #22c55e;
}}

.total {{
    color: #38bdf8;
}}

#aegis-status {{
    margin-left: auto;

    color: #22c55e;

    font-size: 11px;
    font-weight: bold;
    letter-spacing: 1px;
}}

</style>

<div id="aegis-command-center">

    <div id="aegis-brand">

        <div class="logo">
            🛡 AEGIS
        </div>

        <div class="subtitle">
            CYBER THREAT INTELLIGENCE
        </div>

    </div>

    <div id="aegis-stat-container">

        <div class="aegis-stat">

            <div class="aegis-stat-label">
                THREATS
            </div>

            <div class="aegis-stat-value total">
                {data["total_indicators"]}
            </div>

        </div>

        <div class="aegis-stat">

            <div class="aegis-stat-label">
                HIGH
            </div>

            <div class="aegis-stat-value high">
                {data["high"]}
            </div>

        </div>

        <div class="aegis-stat">

            <div class="aegis-stat-label">
                MEDIUM
            </div>

            <div class="aegis-stat-value medium">
                {data["medium"]}
            </div>

        </div>

        <div class="aegis-stat">

            <div class="aegis-stat-label">
                LOW
            </div>

            <div class="aegis-stat-value low">
                {data["low"]}
            </div>

        </div>

        <div class="aegis-stat">

            <div class="aegis-stat-label">
                NODES
            </div>

            <div class="aegis-stat-value total">
                {data["total_nodes"]}
            </div>

        </div>

        <div class="aegis-stat">

            <div class="aegis-stat-label">
                EDGES
            </div>

            <div class="aegis-stat-value total">
                {data["total_edges"]}
            </div>

        </div>

    </div>

    <div id="aegis-status">
        ● SYSTEM ONLINE
    </div>

</div>
"""