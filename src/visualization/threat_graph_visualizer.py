from pathlib import Path

from pyvis.network import Network

from analysis.threat_graph import ThreatGraph
from analysis.apply_correlations import apply_correlations

from visualization.intelligence_panel import (
    build_intelligence_panel_script,
)

from visualization.command_center import (
    build_command_center_panel,
)

from visualization.search_panel import (
    build_search_panel_script,
)

from visualization.filter_panel import (
    build_filter_panel_script,
)


RISK_STYLES = {
    "critical": {"color": "#7f1d1d", "border": "#fecaca", "size": 34},
    "high": {"color": "#ef4444", "border": "#fecaca", "size": 30},
    "medium": {"color": "#f59e0b", "border": "#fde68a", "size": 26},
    "low": {"color": "#22c55e", "border": "#bbf7d0", "size": 23},
    "unscored": {"color": "#64748b", "border": "#cbd5e1", "size": 20},
    "invalid": {"color": "#64748b", "border": "#cbd5e1", "size": 20},
}

TYPE_SHAPES = {
    "ip": "dot",
    "domain": "diamond",
    "url": "diamond",
    "hash": "hexagon",
    "email": "triangle",
    "source": "box",
}


def _get_node_sources(graph: ThreatGraph, node_id: str) -> list[str]:
    """Return the labels of source nodes connected to an indicator."""
    sources = []

    for edge in graph.edges:
        if edge.target != node_id:
            continue

        source_node = graph.nodes.get(edge.source)

        if source_node and source_node.node_type == "source":
            sources.append(source_node.label)

    return sorted(set(sources))


def _node_visual_style(node) -> tuple[str, str, int, str]:
    """Choose node colour and size from validation and risk metadata."""
    if node.node_type == "source":
        return "#2563eb", "#93c5fd", 22, "box"

    is_valid = node.properties.get("is_valid", True) is True
    risk_level = str(
        node.properties.get("risk_level", "unscored")
    ).strip().lower()

    if not is_valid:
        style = RISK_STYLES["invalid"]
    else:
        style = RISK_STYLES.get(
            risk_level,
            RISK_STYLES["unscored"],
        )

    shape = TYPE_SHAPES.get(node.node_type, "dot")

    return (
        style["color"],
        style["border"],
        style["size"],
        shape,
    )


def visualize_threat_graph(
    graph: ThreatGraph,
    output_file: str,
) -> None:
    """Create an interactive AEGIS threat graph."""

    # ----------------------------------------
    # APPLY THREAT CORRELATIONS
    # ----------------------------------------

    correlations = apply_correlations(graph)

    print(
        f"Threat correlations applied: "
        f"{len(correlations)}"
    )

    # ----------------------------------------
    # CREATE NETWORK
    # ----------------------------------------

    network = Network(
        height="100vh",
        width="100%",
        bgcolor="#070b16",
        font_color="#e5e7eb",
        directed=True,
        cdn_resources="in_line",
    )

    network.set_options(
        """
        {
          "nodes": {
            "borderWidth": 2,
            "borderWidthSelected": 4,
            "shadow": {
              "enabled": true,
              "size": 12,
              "x": 2,
              "y": 2
            },
            "font": {
              "size": 16,
              "face": "Arial",
              "color": "#f8fafc",
              "strokeWidth": 3,
              "strokeColor": "#070b16"
            },
            "scaling": {
              "min": 16,
              "max": 38
            },
            "chosen": true
          },

          "edges": {
            "arrows": {
              "to": {
                "enabled": true,
                "scaleFactor": 0.7
              }
            },
            "color": {
              "color": "#475569",
              "highlight": "#cbd5e1",
              "hover": "#94a3b8"
            },
            "width": 1.5,
            "selectionWidth": 2,
            "hoverWidth": 2,
            "smooth": {
              "enabled": true,
              "type": "dynamic"
            },
            "font": {
              "size": 11,
              "face": "Arial",
              "background": "#070b16",
              "strokeWidth": 0
            }
          },

          "physics": {
            "enabled": true,
            "solver": "forceAtlas2Based",
            "forceAtlas2Based": {
              "gravitationalConstant": -35,
              "centralGravity": 0.01,
              "springLength": 180,
              "springConstant": 0.04,
              "damping": 0.6
            },
            "minVelocity": 0.75,
            "stabilization": {
              "enabled": true,
              "iterations": 300
            }
          },

          "interaction": {
            "hover": true,
            "selectConnectedEdges": true,
            "hideEdgesOnDrag": false,
            "hideNodesOnDrag": false,
            "dragNodes": true,
            "dragView": true,
            "zoomView": true,
            "navigationButtons": true,
            "keyboard": {
              "enabled": true,
              "speed": {
                "x": 10,
                "y": 10,
                "zoom": 0.02
              }
            },
            "multiselect": true
          }
        }
        """
    )

    # ----------------------------------------
    # ADD NODES
    # ----------------------------------------

    for node in graph.nodes.values():

        color, border_color, size, shape = (
            _node_visual_style(node)
        )

        is_valid = (
            node.properties.get("is_valid", True) is True
            if node.node_type != "source"
            else True
        )

        risk_level = str(
            node.properties.get(
                "risk_level",
                "unscored",
            )
        ).lower()

        raw_risk_score = node.properties.get("risk_score")

        risk_score = (
            int(raw_risk_score)
            if isinstance(raw_risk_score, (int, float))
            and not isinstance(raw_risk_score, bool)
            else None
        )
        validation_status = (
            "valid" if is_valid else "invalid"
        )

        sources = (
            _get_node_sources(graph, node.node_id)
            if node.node_type != "source"
            else []
        )

        title_lines = [
            "AEGIS NODE",
            f"Type: {node.node_type}",
            f"Indicator: {node.label}",
        ]

        if node.node_type != "source":
            title_lines.extend([
                f"Validation: {validation_status.upper()}",
                f"Risk: {risk_level.upper()}",
                f"Risk score: {risk_score}",
                (
                    "Sources: "
                    + (", ".join(sources) if sources else "Not recorded")
                ),
            ])

        for key, value in node.properties.items():
            title_lines.append(f"{key}: {value}")

        title = "\n".join(title_lines)

        network.add_node(
            node.node_id,
            label=node.label,
            title=title,
            color={
                "background": color,
                "border": border_color,
                "highlight": {
                    "background": color,
                    "border": "#ffffff",
                },
                "hover": {
                    "background": color,
                    "border": "#ffffff",
                },
            },
            shape=shape,
            size=size,
            node_type=node.node_type,
            risk_level=risk_level,
            risk_score=risk_score,
            is_valid=is_valid,
            validation_status=validation_status,
            source_names=sources,
        )

    # ----------------------------------------
    # ADD EDGES
    # ----------------------------------------

    for edge in graph.edges:

        if edge.relationship == "CORRELATED":

            strength = edge.properties.get(
                "strength",
                1,
            )

            reasons = edge.properties.get(
                "reasons",
                [],
            )

            reason_text = "\n".join(
                f"• {reason}"
                for reason in reasons
            )

            correlation_title = (
                "AEGIS THREAT CORRELATION\n"
                f"Strength: {strength}\n\n"
                "Why correlated:\n"
                f"{reason_text}"
            )

            network.add_edge(
                edge.source,
                edge.target,
                title=correlation_title,
                label="CORRELATED",
                color={
                    "color": "#f43f5e",
                    "highlight": "#fb7185",
                    "hover": "#fda4af",
                },
                width=3,
                dashes=True,
                arrows={
                    "to": {
                        "enabled": True,
                        "scaleFactor": 0.7,
                    }
                },
                font={
                    "color": "#fb7185",
                    "size": 12,
                    "strokeWidth": 0,
                    "align": "middle",
                },
            )

        else:

            network.add_edge(
                edge.source,
                edge.target,
                title=(
                    f"Relationship: "
                    f"{edge.relationship}"
                ),
                label="",
                color={
                    "color": "#64748b",
                    "highlight": "#cbd5e1",
                },
                width=1.5,
            )

    # ----------------------------------------
    # OUTPUT FILE
    # ----------------------------------------

    output_path = Path(output_file)

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    html = network.generate_html(notebook=False)

    # Inline local utils.js if PyVis emitted a relative script reference.
    utils_path = (
        Path(__file__).resolve().parents[2]
        / "lib"
        / "bindings"
        / "utils.js"
    )
    if (
        '<script src="lib/bindings/utils.js"></script>' in html
        and utils_path.exists()
    ):
        utils_js = utils_path.read_text(encoding="utf-8")
        html = html.replace(
            '<script src="lib/bindings/utils.js"></script>',
            f"<script>\n{utils_js}\n</script>",
        )

    # ----------------------------------------
    # AEGIS UI COMPONENTS
    # ----------------------------------------

    command_center = (
        build_command_center_panel(graph)
    )

    intelligence_panel = (
        build_intelligence_panel_script(graph)
    )

    search_panel = (
        build_search_panel_script()
    )

    filter_panel = (
        build_filter_panel_script()
    )

    legend_panel = """
<div id="aegis-graph-legend">
    <div class="aegis-legend-title">GRAPH LEGEND</div>
    <div><span class="aegis-legend-dot" style="background:#7f1d1d"></span> Critical risk</div>
    <div><span class="aegis-legend-dot" style="background:#ef4444"></span> High risk</div>
    <div><span class="aegis-legend-dot" style="background:#f59e0b"></span> Medium risk</div>
    <div><span class="aegis-legend-dot" style="background:#22c55e"></span> Low risk</div>
    <div><span class="aegis-legend-dot" style="background:#64748b"></span> Invalid / unscored</div>
    <div><span class="aegis-legend-box"></span> Intelligence source</div>
    <div><span class="aegis-legend-line"></span> Correlation relationship</div>
</div>
<style>
#aegis-graph-legend {
    position: fixed;
    left: 20px;
    bottom: 20px;
    z-index: 9998;
    padding: 12px 15px;
    border: 1px solid #334155;
    border-radius: 10px;
    background: rgba(7, 11, 22, 0.94);
    color: #cbd5e1;
    font: 11px Arial, sans-serif;
    line-height: 1.8;
    box-shadow: 0 8px 24px rgba(0,0,0,.35);
}
.aegis-legend-title {
    color: #38bdf8;
    font-weight: bold;
    letter-spacing: 1px;
    margin-bottom: 5px;
}
.aegis-legend-dot {
    display: inline-block;
    width: 9px;
    height: 9px;
    border-radius: 50%;
    margin-right: 7px;
}
.aegis-legend-box {
    display: inline-block;
    width: 10px;
    height: 8px;
    border-radius: 2px;
    background: #2563eb;
    margin-right: 7px;
}
.aegis-legend-line {
    display: inline-block;
    width: 16px;
    border-top: 3px dashed #f43f5e;
    margin-right: 7px;
    vertical-align: middle;
}
@media (max-width: 700px) {
    #aegis-graph-legend {
        left: 8px;
        bottom: 8px;
        font-size: 9px;
        padding: 8px 10px;
    }
}
</style>
"""

    # (HTML already generated in memory with UTF-8 safety)
        # ----------------------------------------
    # AEGIS ADVANCED GRAPH CONTROLS
    # ----------------------------------------

    graph_controls = """
<div id="aegis-graph-controls">

    <div class="graph-controls-title">
        GRAPH CONTROLS
    </div>

    <button onclick="aegisZoomIn()">＋ Zoom In</button>

    <button onclick="aegisZoomOut()">－ Zoom Out</button>

    <button onclick="aegisFitGraph()">⊞ Fit Graph</button>

    <button onclick="aegisResetView()">↺ Reset View</button>

    <button onclick="aegisFocusSelected()">◎ Focus IOC</button>

    <button onclick="aegisClearSelection()">✕ Clear Selection</button>

</div>

<style>
#aegis-graph-controls {
    position: fixed;
    top: 100px;
    right: 396px;
    z-index: 10000;
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 12px;
    width: 150px;
    background: rgba(11, 18, 32, 0.96);
    border: 1px solid rgba(56, 189, 248, 0.2);
    border-radius: 12px;
    box-shadow: 0 8px 25px rgba(0,0,0,.45);
}

.graph-controls-title {
    color: #38bdf8;
    font-size: 11px;
    font-weight: bold;
    letter-spacing: 1px;
    margin-bottom: 5px;
}

#aegis-graph-controls button {
    padding: 9px;
    color: #e2e8f0;
    background: #172033;
    border: 1px solid #334155;
    border-radius: 6px;
    cursor: pointer;
    text-align: left;
    font-size: 11px;
}

#aegis-graph-controls button:hover {
    background: #1e40af;
    border-color: #38bdf8;
}

@media (max-width: 700px) {
    #aegis-graph-controls {
        top: 8px;
        right: 8px;
        width: 125px;
        padding: 8px;
    }
}
</style>

<script>

function aegisZoomIn() {
    network.moveTo({
        scale: Math.min(network.getScale() * 1.2, 3),
        animation: true
    });
}

function aegisZoomOut() {
    network.moveTo({
        scale: Math.max(network.getScale() / 1.2, 0.2),
        animation: true
    });
}

function aegisFitGraph() {
    network.fit({
        animation: {
            duration: 700,
            easingFunction: "easeInOutQuad"
        }
    });
}

function aegisResetView() {
    network.moveTo({
        position: {x: 0, y: 0},
        scale: 1,
        animation: true
    });
}

function aegisFocusSelected() {

    const selected = network.getSelectedNodes();

    if (selected.length === 0) {
        alert("Please select an IOC first.");
        return;
    }

    network.focus(selected[0], {
        scale: 1.5,
        animation: true
    });
}

function aegisClearSelection() {
    network.unselectAll();
}

</script>
"""
        # ----------------------------------------
    # AEGIS FULL-SCREEN GRAPH LAYOUT
    # ----------------------------------------

    responsive_css = """
<style>
html,
body {
    width: 100%;
    height: 100%;
    min-height: 100%;
    margin: 0;
    padding: 0;
    overflow: hidden;
    background: #070b16 !important;
}

#mynetwork {
    width: 100% !important;
    height: calc(100vh - 82px) !important;
    min-height: calc(100vh - 82px);
    margin-top: 82px;
    background: #05070c !important;
    border: none !important;
}

.vis-network {
    outline: none;
}

@media (max-width: 700px) {
    #mynetwork {
        height: 100vh !important;
    }
}
</style>
"""

    html = html.replace(
        "</head>",
        responsive_css + "</head>",
    )

    # ----------------------------------------
    # NODE CLICK HANDLER
    # ----------------------------------------

    click_script = """
<script>

// INVESTIGATION FOCUS MODE

let aegisFocusActive = false;

let aegisOriginalNodes = null;
let aegisOriginalEdges = null;


// Activate focus mode
function aegisActivateFocus(nodeId) {

    const connectedNodes = network.getConnectedNodes(nodeId);

    const focusNodes = new Set([
        nodeId,
        ...connectedNodes
    ]);

    const allNodes = nodes.get();
    const allEdges = edges.get();

    // Save original appearance
    aegisOriginalNodes = allNodes.map(node => ({
        id: node.id,
        opacity: node.opacity
    }));

    aegisOriginalEdges = allEdges.map(edge => ({
        id: edge.id,
        color: edge.color,
        width: edge.width
    }));

    // Dim unrelated nodes
    nodes.update(
        allNodes.map(node => ({
            id: node.id,
            opacity: focusNodes.has(node.id) ? 1 : 0.12
        }))
    );

    // Highlight connected edges
    edges.update(
        allEdges.map(edge => {

            const connected =
                focusNodes.has(edge.from) &&
                focusNodes.has(edge.to);

            return {
                id: edge.id,
                color: connected ? "#38bdf8" : "#334155",
                width: connected ? 3 : 0.5
            };

        })
    );

    aegisFocusActive = true;

}


// Restore original graph
function aegisRestoreGraph() {

    if (!aegisFocusActive) return;

    nodes.update(aegisOriginalNodes);
    edges.update(aegisOriginalEdges);

    aegisFocusActive = false;

}


function aegisAttachNetworkHandlers() {
    if (typeof network === "undefined" || !network) {
        setTimeout(aegisAttachNetworkHandlers, 50);
        return;
    }

    // NODE CLICK
    network.on("click", function(params) {

        if (params.nodes && params.nodes.length > 0) {

            const nodeId = params.nodes[0];

            aegisRestoreGraph();

            const connectedNodes =
                network.getConnectedNodes(nodeId);

            network.selectNodes(
                [nodeId, ...connectedNodes],
                true
            );

            aegisActivateFocus(nodeId);

            if (typeof showAegisNode === "function") {
                showAegisNode(nodeId);
            }

        } else {

            aegisRestoreGraph();
            network.unselectAll();

        }

    });

    // DOUBLE CLICK
    network.on("doubleClick", function(params) {

        if (params.nodes && params.nodes.length > 0) {

            const nodeId = params.nodes[0];

            network.focus(nodeId, {
                scale: 1.5,
                animation: {
                    duration: 700,
                    easingFunction: "easeInOutQuad"
                }
            });

        }

    });
}

if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", aegisAttachNetworkHandlers);
} else {
    aegisAttachNetworkHandlers();
}

</script>
"""

     # ----------------------------------------
    # INJECT AEGIS INTERFACE
    # ----------------------------------------

    html = html.replace(
        "</body>",
        command_center
        + search_panel
        + filter_panel
        + intelligence_panel
        + legend_panel
        + graph_controls
        + click_script
        + "</body>",
    )

    output_path.write_text(
        html,
        encoding="utf-8",
    )

if __name__ == "__main__":

    from analysis.build_threat_graph import (
        build_threat_graph,
    )

    root = Path(__file__).resolve().parents[2]

    input_file = (
        root
        / "data"
        / "processed"
        / "scored_iocs.csv"
    )

    output_file = (
        root
        / "reports"
        / "aegis_threat_graph.html"
    )
    priority_file = (
        root
        / "data"
        / "processed"
        / "threat_priorities.csv"
    )

    graph = build_threat_graph(
        str(input_file),
        str(priority_file),
    )

    visualize_threat_graph(
        graph,
        str(output_file),
    )

    print(
        "Interactive graph saved to:"
    )

    print(output_file)
