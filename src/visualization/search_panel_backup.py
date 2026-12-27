def build_search_panel_script() -> str:
    """
    Build the AEGIS threat search interface.
    """

    return """
<style>

#aegis-search-panel {
    position: fixed;
    top: 105px;
    left: 20px;
    width: 300px;
    z-index: 9999;

    background: rgba(7, 11, 22, 0.96);
    border: 1px solid #334155;
    border-radius: 14px;

    padding: 18px;

    box-shadow:
        0 20px 50px rgba(0, 0, 0, 0.45);

    font-family: Arial, sans-serif;
}

#aegis-search-title {
    color: #38bdf8;
    font-size: 18px;
    font-weight: bold;
    margin-bottom: 12px;
}

#aegis-search-input {
    width: 100%;
    box-sizing: border-box;

    background: #0f172a;
    color: #f8fafc;

    border: 1px solid #475569;
    border-radius: 8px;

    padding: 10px 12px;

    outline: none;
    font-size: 14px;
}

#aegis-search-input:focus {
    border-color: #38bdf8;
}

#aegis-search-buttons {
    display: flex;
    gap: 8px;
    margin-top: 10px;
}

.aegis-search-button {
    flex: 1;

    border: none;
    border-radius: 7px;

    padding: 9px;

    cursor: pointer;

    font-weight: bold;
}

#aegis-search-button {
    background: #0284c7;
    color: white;
}

#aegis-clear-button {
    background: #334155;
    color: #e2e8f0;
}

#aegis-search-status {
    margin-top: 12px;

    color: #94a3b8;

    font-size: 13px;
    line-height: 1.5;
}

</style>

<div id="aegis-search-panel">

    <div id="aegis-search-title">
        🔎 AEGIS SEARCH
    </div>

    <input
        id="aegis-search-input"
        type="text"
        placeholder="Search IOC, domain, IP..."
    />

    <div id="aegis-search-buttons">

        <button
            id="aegis-search-button"
            class="aegis-search-button"
        >
            SEARCH
        </button>

        <button
            id="aegis-clear-button"
            class="aegis-search-button"
        >
            CLEAR
        </button>

    </div>

    <div id="aegis-search-status">
        Ready for investigation.
    </div>

</div>

<script>

function aegisSearch() {

    const input =
        document.getElementById(
            "aegis-search-input"
        );

    const status =
        document.getElementById(
            "aegis-search-status"
        );

    const query =
        input.value.trim().toLowerCase();

    if (!query) {

        status.innerText =
            "Enter an IOC, domain, IP or node type.";

        return;
    }

    let matches = [];

    network.body.data.nodes.forEach(function(node) {

        const label =
            String(node.label || "").toLowerCase();

        const nodeId =
            String(node.id || "").toLowerCase();

        if (
            label.includes(query) ||
            nodeId.includes(query)
        ) {

            matches.push(node.id);
        }

    });

    if (matches.length === 0) {

        status.innerText =
            "No matching threats found.";

        network.unselectAll();

        return;
    }

    network.unselectAll();

    network.selectNodes(matches);

    network.focus(
        matches[0],
        {
            scale: 1.25,
            animation: {
                duration: 700,
                easingFunction: "easeInOutQuad"
            }
        }
    );

    status.innerText =
        matches.length
        + " matching node(s) found.";

}

function aegisClearSearch() {

    document.getElementById(
        "aegis-search-input"
    ).value = "";

    document.getElementById(
        "aegis-search-status"
    ).innerText =
        "Ready for investigation.";

    network.unselectAll();

}

document.getElementById(
    "aegis-search-button"
).addEventListener(
    "click",
    aegisSearch
);

document.getElementById(
    "aegis-clear-button"
).addEventListener(
    "click",
    aegisClearSearch
);

document.getElementById(
    "aegis-search-input"
).addEventListener(
    "keydown",
    function(event) {

        if (event.key === "Enter") {

            aegisSearch();

        }

    }
);

</script>
"""