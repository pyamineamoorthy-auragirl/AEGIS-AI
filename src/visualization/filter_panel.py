def build_filter_panel_script() -> str:
    """
    Build the AEGIS advanced dynamic threat filter console.
    """

    return """
<style>

#aegis-filter-panel {
    position: fixed;
    top: 290px;
    left: 20px;
    width: 280px;
    max-height: calc(100vh - 480px);
    overflow-y: auto;
    z-index: 9999;
    background: rgba(11, 18, 32, 0.97);
    border: 1px solid rgba(56, 189, 248, 0.2);
    border-radius: 14px;
    padding: 16px;
    box-sizing: border-box;
    box-shadow: 0 20px 50px rgba(0, 0, 0, 0.45);
    font-family: Arial, sans-serif;
    color: #e2e8f0;
}

#aegis-filter-title {
    color: #38bdf8;
    font-size: 18px;
    font-weight: bold;
    margin-bottom: 16px;
}

.aegis-filter-label {
    display: block;
    color: #94a3b8;
    font-size: 11px;
    margin-top: 12px;
    margin-bottom: 6px;
    text-transform: uppercase;
}

.aegis-filter-input,
.aegis-filter-select {
    width: 100%;
    box-sizing: border-box;
    background: #0f172a;
    color: #f8fafc;
    border: 1px solid #475569;
    border-radius: 7px;
    padding: 10px;
    outline: none;
    font-size: 13px;
}

.aegis-filter-input:focus,
.aegis-filter-select:focus {
    border-color: #38bdf8;
}

#aegis-filter-buttons {
    display: flex;
    gap: 8px;
    margin-top: 16px;
}

.aegis-filter-button {
    flex: 1;
    border: none;
    border-radius: 7px;
    padding: 10px;
    cursor: pointer;
    font-weight: bold;
}

#aegis-apply-filter {
    background: #0284c7;
    color: white;
}

#aegis-reset-filter {
    background: #334155;
    color: #e2e8f0;
}

#aegis-filter-status {
    margin-top: 14px;
    padding-top: 10px;
    border-top: 1px solid rgba(51, 65, 85, 0.7);
    color: #94a3b8;
    font-size: 12px;
    line-height: 1.5;
}

</style>

<div id="aegis-filter-panel">

    <div id="aegis-filter-title">
        🛡 AEGIS FILTER CONSOLE
    </div>

    <label class="aegis-filter-label">Search</label>

    <input
        id="aegis-filter-search"
        class="aegis-filter-input"
        type="text"
        placeholder="IOC, IP, domain, evidence..."
    />

    <label class="aegis-filter-label">Risk Level</label>

    <select id="aegis-filter-risk" class="aegis-filter-select">
        <option value="all">ALL</option>
        <option value="high">HIGH</option>
        <option value="medium">MEDIUM</option>
        <option value="low">LOW</option>
        <option value="unassessed">UNASSESSED</option>
    </select>

    <label class="aegis-filter-label">IOC Type</label>

    <select id="aegis-filter-type" class="aegis-filter-select">
        <option value="all">ALL</option>
        <option value="ip">IP</option>
        <option value="domain">DOMAIN</option>
        <option value="url">URL</option>
        <option value="sha256">SHA256</option>
    </select>

    <label class="aegis-filter-label">Source</label>

    <input
        id="aegis-filter-source"
        class="aegis-filter-input"
        type="text"
        placeholder="Threat source..."
    />

    <label class="aegis-filter-label">Validation Status</label>

    <select
        id="aegis-filter-validation"
        class="aegis-filter-select"
    >
        <option value="all">ALL</option>
        <option value="valid">VALID</option>
        <option value="invalid">INVALID</option>
    </select>

    <label class="aegis-filter-label">
        Independent Confirmation
    </label>

    <select
        id="aegis-filter-confirmation"
        class="aegis-filter-select"
    >
        <option value="all">ALL</option>
        <option value="true">CONFIRMED</option>
        <option value="false">NOT CONFIRMED</option>
    </select>

    <div id="aegis-filter-buttons">

        <button
            id="aegis-apply-filter"
            class="aegis-filter-button"
        >
            APPLY
        </button>

        <button
            id="aegis-reset-filter"
            class="aegis-filter-button"
        >
            RESET
        </button>

    </div>

    <div id="aegis-filter-status">
        Ready for investigation.
    </div>

</div>

<script>

function aegisGetNodeType(node) {
    return String(node.node_type || "").toLowerCase();
}

function aegisGetNodeRisk(node) {

    const properties = node.properties || {};

    const risk = (
        properties.risk_level !== undefined
    )
        ? properties.risk_level
        : node.risk_level;

    if (risk === null || risk === undefined || risk === "") {
        return "unassessed";
    }

    const normalized = String(risk).trim().toLowerCase();

    return normalized === "unscored"
        ? "unassessed"
        : normalized;
}


function aegisGetNodeSources(nodeId) {

    const sources = [];
    const edges = network.body.data.edges.get();

    edges.forEach(function(edge) {

        // Source nodes connect TO indicator nodes.
        if (String(edge.to) !== String(nodeId)) {
            return;
        }

        const sourceNode =
            network.body.data.nodes.get(edge.from);

        if (!sourceNode) {
            return;
        }

        if (aegisGetNodeType(sourceNode) === "source") {

            const sourceName =
                sourceNode.properties &&
                sourceNode.properties.source_name
                    ? sourceNode.properties.source_name
                    : sourceNode.label || "";

            sources.push(String(sourceName).toLowerCase());
        }
    });

    return sources;
}


function aegisNodeMatches(
    node,
    query,
    risk,
    type,
    source,
    validation,
    confirmation
) {

    const nodeType = aegisGetNodeType(node);

    if (nodeType === "source") {
        return false;
    }

    const properties = node.properties || {};

    // SEARCH NODE ID, LABEL, TYPE AND PROPERTIES.

    if (query) {

        const searchableValues = [
            node.id,
            node.label,
            nodeType
        ];

        Object.keys(properties).forEach(function(key) {
            searchableValues.push(key);
            searchableValues.push(properties[key]);
        });

        const queryMatches = searchableValues.some(
            function(value) {

                if (value === null || value === undefined) {
                    return false;
                }

                return String(value)
                    .toLowerCase()
                    .includes(query);
            }
        );

        if (!queryMatches) {
            return false;
        }
    }

    // RISK FILTER.

    if (
        risk !== "all" &&
        aegisGetNodeRisk(node) !== risk
    ) {
        return false;
    }

    // IOC TYPE FILTER.

    if (type !== "all" && nodeType !== type) {
        return false;
    }

    // SOURCE FILTER.

    if (source) {

        const nodeSources = aegisGetNodeSources(node.id);

        const sourceMatches = nodeSources.some(
            function(value) {
                return value.includes(source);
            }
        );

        if (!sourceMatches) {
            return false;
        }
    }

    // VALIDATION FILTER.

    if (validation !== "all") {

        const nodeValidation = String(
            properties.validation_status ||
            (
                properties.is_valid === true
                    ? "valid"
                    : properties.is_valid === false
                        ? "invalid"
                        : "unknown"
            )
        ).toLowerCase();

        if (nodeValidation !== validation) {
            return false;
        }
    }

    // INDEPENDENT CONFIRMATION FILTER.

    if (confirmation !== "all") {

        const confirmed =
            properties.independently_confirmed === true;

        if (
            confirmation === "true" &&
            !confirmed
        ) {
            return false;
        }

        if (
            confirmation === "false" &&
            confirmed
        ) {
            return false;
        }
    }

    return true;
}


function aegisApplyFilter() {

    const query = document.getElementById(
        "aegis-filter-search"
    ).value.trim().toLowerCase();

    const risk = document.getElementById(
        "aegis-filter-risk"
    ).value.toLowerCase();

    const type = document.getElementById(
        "aegis-filter-type"
    ).value.toLowerCase();

    const source = document.getElementById(
        "aegis-filter-source"
    ).value.trim().toLowerCase();

    const validation = document.getElementById(
        "aegis-filter-validation"
    ).value.toLowerCase();

    const confirmation = document.getElementById(
        "aegis-filter-confirmation"
    ).value.toLowerCase();

    const status = document.getElementById(
        "aegis-filter-status"
    );

    const allNodes = network.body.data.nodes.get();
    const matches = [];

    allNodes.forEach(function(node) {

        if (
            aegisNodeMatches(
                node,
                query,
                risk,
                type,
                source,
                validation,
                confirmation
            )
        ) {
            matches.push(String(node.id));
        }
    });

    network.unselectAll();

    // HIGHLIGHT MATCHING NODES.

    allNodes.forEach(function(node) {

        const matched = matches.includes(String(node.id));

        network.body.data.nodes.update({
            id: node.id,
            opacity: matched ? 1 : 0.18
        });
    });

    // HIGHLIGHT CONNECTED EDGES.

    const allEdges = network.body.data.edges.get();

    allEdges.forEach(function(edge) {

        const matched =
            matches.includes(String(edge.from)) ||
            matches.includes(String(edge.to));

        network.body.data.edges.update({
            id: edge.id,
            width: matched ? 3 : 1
        });
    });

    if (matches.length > 0) {

        network.selectNodes(matches);

        network.focus(matches[0], {
            scale: 1.25,
            animation: {
                duration: 700,
                easingFunction: "easeInOutQuad"
            }
        });

        status.innerText =
            matches.length + " matching threat(s) found.";

    } else {

        status.innerText = "No matching threats found.";
    }
}


function aegisResetFilter() {

    document.getElementById(
        "aegis-filter-search"
    ).value = "";

    document.getElementById(
        "aegis-filter-risk"
    ).value = "all";

    document.getElementById(
        "aegis-filter-type"
    ).value = "all";

    document.getElementById(
        "aegis-filter-source"
    ).value = "";

    document.getElementById(
        "aegis-filter-validation"
    ).value = "all";

    document.getElementById(
        "aegis-filter-confirmation"
    ).value = "all";

    const allNodes = network.body.data.nodes.get();

    allNodes.forEach(function(node) {

        network.body.data.nodes.update({
            id: node.id,
            opacity: 1
        });
    });

    const allEdges = network.body.data.edges.get();

    allEdges.forEach(function(edge) {

        network.body.data.edges.update({
            id: edge.id,
            width: 1
        });
    });

    network.unselectAll();

    document.getElementById(
        "aegis-filter-status"
    ).innerText = "Filters reset. Ready for investigation.";
}


function aegisInitFilterPanel() {
    const applyBtn = document.getElementById("aegis-apply-filter");
    const resetBtn = document.getElementById("aegis-reset-filter");
    const filterSearch = document.getElementById("aegis-filter-search");

    if (applyBtn) applyBtn.addEventListener("click", aegisApplyFilter);
    if (resetBtn) resetBtn.addEventListener("click", aegisResetFilter);
    if (filterSearch) {
        filterSearch.addEventListener("keydown", function(event) {
            if (event.key === "Enter") {
                aegisApplyFilter();
            }
        });
    }
}

if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", aegisInitFilterPanel);
} else {
    aegisInitFilterPanel();
}

</script>
"""