from analysis.threat_graph import ThreatGraph


def search_threat_graph(
    graph: ThreatGraph,
    query: str,
) -> list[str]:
    """
    Search AEGIS threat graph nodes.

    Supports case-insensitive partial matching across:
    - Node label
    - Node type
    - Node ID
    - Node properties
    """

    if not isinstance(query, str):
        raise TypeError("query must be a string")

    normalized_query = query.strip().lower()

    if not normalized_query:
        return []

    matches = []

    for node_id, node in graph.nodes.items():

        searchable_values = [
            node_id,
            node.label,
            node.node_type,
        ]

        # Include node properties in the search.
        for key, value in node.properties.items():

            searchable_values.append(str(key))
            searchable_values.append(str(value))

        if any(
            normalized_query in str(value).lower()
            for value in searchable_values
        ):
            matches.append(node_id)

    return matches