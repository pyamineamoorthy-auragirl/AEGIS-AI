from dataclasses import dataclass, asdict
from typing import Any


@dataclass(frozen=True)
class GraphNode:
    node_id: str
    node_type: str
    label: str
    properties: dict[str, Any]


@dataclass(frozen=True)
class GraphEdge:
    source: str
    target: str
    relationship: str
    properties: dict[str, Any]


class ThreatGraph:
    """In-memory graph representation for AEGIS threat intelligence."""

    def __init__(self):
        self.nodes: dict[str, GraphNode] = {}
        self.edges: list[GraphEdge] = []

    def add_node(
        self,
        node_id: str,
        node_type: str,
        label: str,
        properties: dict[str, Any] | None = None,
    ) -> GraphNode:
        if not node_id.strip():
            raise ValueError("node_id cannot be empty")

        if not node_type.strip():
            raise ValueError("node_type cannot be empty")

        if not label.strip():
            raise ValueError("label cannot be empty")

        node = GraphNode(
            node_id=node_id,
            node_type=node_type,
            label=label,
            properties=properties or {},
        )

        self.nodes[node_id] = node

        return node

    def add_edge(
        self,
        source: str,
        target: str,
        relationship: str,
        properties: dict[str, Any] | None = None,
    ) -> GraphEdge:
        if source not in self.nodes:
            raise ValueError(f"Unknown source node: {source}")

        if target not in self.nodes:
            raise ValueError(f"Unknown target node: {target}")

        if not relationship.strip():
            raise ValueError("relationship cannot be empty")

        edge = GraphEdge(
            source=source,
            target=target,
            relationship=relationship,
            properties=properties or {},
        )

        self.edges.append(edge)

        return edge

    def get_node(self, node_id: str) -> GraphNode | None:
        return self.nodes.get(node_id)

    def get_neighbors(self, node_id: str) -> list[GraphNode]:
        if node_id not in self.nodes:
            raise ValueError(f"Unknown node: {node_id}")

        neighbor_ids = set()

        for edge in self.edges:
            if edge.source == node_id:
                neighbor_ids.add(edge.target)

            if edge.target == node_id:
                neighbor_ids.add(edge.source)

        return [
            self.nodes[neighbor_id]
            for neighbor_id in neighbor_ids
        ]

    def to_dict(self) -> dict[str, list[dict]]:
        return {
            "nodes": [
                asdict(node)
                for node in self.nodes.values()
            ],
            "edges": [
                asdict(edge)
                for edge in self.edges
            ],
        }

    def summary(self) -> dict[str, int]:
        return {
            "node_count": len(self.nodes),
            "edge_count": len(self.edges),
        }