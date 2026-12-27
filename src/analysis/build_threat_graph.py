import pandas as pd

from analysis.threat_graph import ThreatGraph


def parse_validation(value, default=None):
    """Convert validation values safely into booleans."""

    if pd.isna(value):
        if default is not None:
            return default

        raise ValueError("Validation value is missing.")

    if isinstance(value, bool):
        return value

    normalized = str(value).strip().lower()

    if normalized in {"true", "1", "yes"}:
        return True

    if normalized in {"false", "0", "no"}:
        return False

    raise ValueError(f"Invalid validation value: {value!r}")


def safe_int(value, default=None):
    """Convert a value to integer while handling missing values."""

    if pd.isna(value):
        return default

    return int(value)


def safe_float(value, default=None):
    """Convert a value to float while handling missing values."""

    if pd.isna(value):
        return default

    return float(value)


def safe_text(value, default=""):
    """Convert a value to text while handling missing values."""

    if pd.isna(value):
        return default

    return str(value).strip()


def load_priority_data(priority_file):
    """Load evidence-based prioritization results."""

    df = pd.read_csv(priority_file, encoding="utf-8-sig")

    required_columns = {
        "indicator",
        "indicator_type",
        "priority_rank",
        "risk_score",
        "risk_level",
        "priority_status",
        "priority_reasons",
    }

    missing = required_columns - set(df.columns)

    if missing:
        raise ValueError(
            f"Priority CSV is missing columns: {sorted(missing)}"
        )

    if df.duplicated(
        subset=["indicator", "indicator_type"]
    ).any():
        raise ValueError(
            "Duplicate indicator records found in priority CSV"
        )

    priority_map = {}

    for _, row in df.iterrows():

        key = (
            safe_text(row["indicator_type"]),
            safe_text(row["indicator"]),
        )

        priority_map[key] = {

            # Priority information.
            "priority_rank": safe_int(
                row["priority_rank"]
            ),

            "priority_risk_score": safe_int(
                row["risk_score"]
            ),

            "priority_risk_level": safe_text(
                row["risk_level"],
                "unassessed",
            ),

            "priority_status": safe_text(
                row["priority_status"],
                "unassessed",
            ),

            "priority_reasons": safe_text(
                row["priority_reasons"]
            ),

            # Evidence information.
            "evidence_sources": safe_text(
                row.get("evidence_sources", "")
            ),

            "evidence_source_count": safe_int(
                row.get("evidence_source_count"),
                0,
            ),

            "report_count": safe_int(
                row.get("report_count"),
                0,
            ),

            "source_reliability": safe_float(
                row.get("source_reliability"),
                0.0,
            ),

            "independently_confirmed": parse_validation(
                row.get("independently_confirmed", False),
                default=False,
            ),

            # AbuseIPDB intelligence details.
            "abuse_confidence_score": safe_float(
                row.get("abuse_confidence_score")
            ),

            "abuse_total_reports": safe_int(
                row.get("abuse_total_reports")
            ),

            "abuse_last_reported_at": (
                None
                if pd.isna(row.get("abuse_last_reported_at"))
                else safe_text(row.get("abuse_last_reported_at"))
            ),
        }

    return priority_map


def build_threat_graph(
    input_file: str,
    priority_file: str = None,
) -> ThreatGraph:
    """Build an evidence-aware, prioritized threat graph."""

    df = pd.read_csv(input_file, encoding="utf-8-sig")

    required_columns = {
        "normalized_indicator",
        "indicator_type",
        "source",
        "risk_score",
        "risk_level",
    }

    missing = required_columns - set(df.columns)

    if missing:
        raise ValueError(
            f"CSV is missing required columns: {sorted(missing)}"
        )

    priority_map = {}

    if priority_file is not None:
        priority_map = load_priority_data(priority_file)

    graph = ThreatGraph()

    for _, row in df.iterrows():

        indicator = safe_text(row["normalized_indicator"])
        indicator_type = safe_text(row["indicator_type"])
        source = safe_text(row["source"])

        if not indicator or not indicator_type or not source:
            continue

        is_valid = (
            parse_validation(row["is_valid"])
            if "is_valid" in df.columns
            else True
        )

        indicator_id = f"{indicator_type}:{indicator}"
        source_id = f"source:{source}"

        properties = {

            # Original scoring information.
            "risk_score": safe_int(row["risk_score"]),

            "risk_level": safe_text(
                row["risk_level"],
                "unassessed",
            ),

            # Validation information.
            "is_valid": is_valid,

            "validation_status": (
                "valid" if is_valid else "invalid"
            ),

            # Risk evidence.
            "score_reasons": safe_text(
                row.get("score_reasons", "")
            ),
        }

        # --------------------------------------------------
        # EVIDENCE-BASED PRIORITIZATION
        # --------------------------------------------------

        priority_key = (indicator_type, indicator)

        if is_valid and priority_key in priority_map:

            priority = priority_map[priority_key]

            properties.update(priority)

            # Use the evidence-based priority score
            # as the primary graph risk score.

            properties["risk_score"] = (
                priority["priority_risk_score"]
            )

            properties["risk_level"] = (
                priority["priority_risk_level"]
            )

        else:

            properties.update({

                "priority_rank": None,

                "priority_risk_score": None,

                "priority_status": "unassessed",

                "priority_reasons": (
                    "No matching evidence-based priority record"
                ),

                "evidence_sources": "",

                "evidence_source_count": 0,

                "report_count": 0,

                "source_reliability": 0.0,

                "independently_confirmed": False,

                # No AbuseIPDB information available.
                "abuse_confidence_score": None,

                "abuse_total_reports": None,

                "abuse_last_reported_at": None,
            })

        # --------------------------------------------------
        # ADD INDICATOR NODE
        # --------------------------------------------------

        graph.add_node(
            node_id=indicator_id,
            node_type=indicator_type,
            label=indicator,
            properties=properties,
        )

        # --------------------------------------------------
        # ADD SOURCE NODE
        # --------------------------------------------------

        graph.add_node(
            node_id=source_id,
            node_type="source",
            label=source,
            properties={
                "source_name": source,
                "source_type": "intelligence_feed",
            },
        )

        # --------------------------------------------------
        # ADD SOURCE-TO-INDICATOR RELATIONSHIP
        # --------------------------------------------------

        graph.add_edge(
            source=source_id,
            target=indicator_id,
            relationship="PROVIDED",
            properties={

                "evidence_type": "source_attribution",

                "evidence_class": "observed_metadata",

                "evidence_description": (
                    f"Indicator {indicator} was provided "
                    f"by intelligence source {source}."
                ),

                "source_name": source,

                "is_direct_evidence": True,
            },
        )

    return graph


# ==========================================================
# MAIN EXECUTION
# ==========================================================

if __name__ == "__main__":

    from pathlib import Path

    root = Path(__file__).resolve().parents[2]

    input_file = (
        root
        / "data"
        / "processed"
        / "scored_iocs.csv"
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

    print("\nAEGIS THREAT GRAPH SUMMARY")
    print("-" * 45)

    print(graph.summary())

    print("\nINDICATOR INVESTIGATION STATUS")
    print("-" * 45)

    for node in graph.nodes.values():

        if node.node_type == "source":
            continue

        print(
            f"{node.label:30} | "
            f"Valid: {node.properties['is_valid']} | "
            f"Risk: {node.properties['risk_score']} | "
            f"Level: {node.properties['risk_level']} | "
            f"Priority: {node.properties['priority_rank']}"
        )

    print("\nRELATIONSHIP EVIDENCE")
    print("-" * 45)

    for edge in graph.edges:

        print(
            f"{edge.source} -> {edge.target} | "
            f"Relationship: {edge.relationship} | "
            f"Evidence: {edge.properties['evidence_description']}"
        )