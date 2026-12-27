from analysis.threat_graph import ThreatGraph


def filter_threat_graph(
    graph: ThreatGraph,
    query: str = "",
    risk_level: str = "all",
    node_type: str = "all",
    source: str = "all",
    validation_status: str = "all",
    independently_confirmed: bool | None = None,
) -> list[str]:
    """
    Filter AEGIS threat graph nodes using multiple criteria.

    Supported filters:
    - query: Searches node ID, label, type and properties.
    - risk_level: high, medium, low, unassessed, unscored or all.
    - node_type: IOC/node type or all.
    - source: Intelligence source or all.
    - validation_status: valid, invalid or all.
    - independently_confirmed: True, False or None.

    All active filters must match.
    """

    # --------------------------------------------------
    # INPUT VALIDATION
    # --------------------------------------------------

    if not isinstance(query, str):
        raise TypeError("query must be a string")

    if not isinstance(risk_level, str):
        raise TypeError("risk_level must be a string")

    if not isinstance(node_type, str):
        raise TypeError("node_type must be a string")

    if not isinstance(source, str):
        raise TypeError("source must be a string")

    if not isinstance(validation_status, str):
        raise TypeError(
            "validation_status must be a string"
        )

    if independently_confirmed is not None:
        if not isinstance(independently_confirmed, bool):
            raise TypeError(
                "independently_confirmed must be "
                "True, False or None"
            )

    # --------------------------------------------------
    # NORMALIZE FILTER VALUES
    # --------------------------------------------------

    normalized_query = query.strip().lower()
    normalized_risk = risk_level.strip().lower()
    normalized_type = node_type.strip().lower()
    normalized_source = source.strip().lower()
    normalized_validation = (
        validation_status.strip().lower()
    )

    valid_risks = {
        "all",
        "high",
        "medium",
        "low",
        "unassessed",
        "unscored",
    }

    if normalized_risk not in valid_risks:
        raise ValueError(
            f"Invalid risk level: {risk_level}"
        )

    valid_validation_statuses = {
        "all",
        "valid",
        "invalid",
    }

    if normalized_validation not in valid_validation_statuses:
        raise ValueError(
            f"Invalid validation status: {validation_status}"
        )

    # Treat unscored as a compatibility alias.
    if normalized_risk == "unscored":
        normalized_risk = "unassessed"

    matches = []

    # --------------------------------------------------
    # FILTER GRAPH NODES
    # --------------------------------------------------

    for node_id, node in graph.nodes.items():

        # Source nodes are not IOC investigation targets.
        if node.node_type.lower() == "source":
            continue

        properties = node.properties

        # --------------------------------------------------
        # QUERY FILTER
        # --------------------------------------------------

        if normalized_query:

            searchable_values = [
                node_id,
                node.label,
                node.node_type,
            ]

            for key, value in properties.items():

                searchable_values.append(str(key))
                searchable_values.append(str(value))

            query_found = any(
                normalized_query in str(value).lower()
                for value in searchable_values
            )

            if not query_found:
                continue

        # --------------------------------------------------
        # RISK LEVEL FILTER
        # --------------------------------------------------

        if normalized_risk != "all":

            node_risk = str(
                properties.get(
                    "risk_level",
                    "unassessed",
                )
            ).strip().lower()

            if node_risk == "unscored":
                node_risk = "unassessed"

            if node_risk != normalized_risk:
                continue

        # --------------------------------------------------
        # NODE TYPE FILTER
        # --------------------------------------------------

        if normalized_type != "all":

            node_type_value = str(
                node.node_type
            ).lower()

            if node_type_value != normalized_type:
                continue

        # --------------------------------------------------
        # SOURCE FILTER
        # --------------------------------------------------

        if normalized_source != "all":

            source_found = False

            for edge in graph.edges:

                if edge.target != node_id:
                    continue

                source_node = graph.nodes.get(
                    edge.source
                )

                if source_node is None:
                    continue

                source_name = str(
                    source_node.properties.get(
                        "source_name",
                        source_node.label,
                    )
                ).strip().lower()

                if source_name == normalized_source:
                    source_found = True
                    break

            if not source_found:
                continue

        # --------------------------------------------------
        # VALIDATION STATUS FILTER
        # --------------------------------------------------

        if normalized_validation != "all":

            node_validation = str(
                properties.get(
                    "validation_status",
                    "unknown",
                )
            ).strip().lower()

            if node_validation != normalized_validation:
                continue

        # --------------------------------------------------
        # INDEPENDENT CONFIRMATION FILTER
        # --------------------------------------------------

        if independently_confirmed is not None:

            node_confirmation = properties.get(
                "independently_confirmed",
                False,
            )

            if node_confirmation is not independently_confirmed:
                continue

        # --------------------------------------------------
        # MATCH FOUND
        # --------------------------------------------------

        matches.append(node_id)

    return matches