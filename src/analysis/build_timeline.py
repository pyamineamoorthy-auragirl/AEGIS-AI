from datetime import datetime, timezone
import math

from analysis.threat_graph import ThreatGraph
from analysis.timeline import InvestigationTimeline


def safe_int(value, default=0):
    """Safely convert a value into an integer."""

    if value is None:
        return default

    try:
        numeric_value = float(value)

        if not math.isfinite(numeric_value):
            return default

        return int(numeric_value)

    except (TypeError, ValueError, OverflowError):
        return default


def build_investigation_timeline(
    graph: ThreatGraph,
) -> InvestigationTimeline:
    """
    Build an explainable investigation timeline from
    evidence-aware and prioritized threat graph data.
    """

    timeline = InvestigationTimeline()
    event_counter = 1

    # Timeline generation time, not original IOC discovery time.
    generated_at = datetime.now(timezone.utc).replace(
        microsecond=0
    ).isoformat()

    valid_levels = {
        "low", "medium", "high", "critical"
    }

    for node in graph.nodes.values():

        if node.node_type == "source":
            continue

        indicator = node.label
        properties = node.properties

        is_valid = properties.get("is_valid", True)

        risk_level = str(
            properties.get("risk_level", "unscored")
        ).lower()

        # Safely handle missing or unassessed risk scores.
        raw_risk_score = properties.get("risk_score")

        risk_score = (
            safe_int(raw_risk_score, default=None)
            if raw_risk_score is not None
            else None
        )

        # ------------------------------------------------
        # 1. VALIDATION EVENT
        # ------------------------------------------------

        if is_valid is not True:

            timeline.add_event(
                event_id=f"event-{event_counter:04d}",
                timestamp=generated_at,
                event_type="validation",
                title="Indicator rejected",
                description=(
                    f"{indicator} failed validation and "
                    "was excluded from threat analysis."
                ),
                indicator=indicator,
                severity="info",
                properties={
                    "is_valid": False,
                    "validation_status": "invalid",
                },
            )

            event_counter += 1
            continue

        # ------------------------------------------------
        # 2. IOC OBSERVATION EVENT
        # ------------------------------------------------

        timeline.add_event(
            event_id=f"event-{event_counter:04d}",
            timestamp=generated_at,
            event_type="observation",
            title="IOC observed",
            description=(
                f"Validated indicator {indicator} "
                "was processed by AEGIS."
            ),
            indicator=indicator,
            severity=(
                risk_level
                if risk_level in valid_levels
                else "info"
            ),
            properties={
                "is_valid": True,
                "indicator_type": node.node_type,
            },
        )

        event_counter += 1

        # ------------------------------------------------
        # 3. EVIDENCE ASSESSMENT EVENT
        # ------------------------------------------------

        evidence_count = safe_int(
            properties.get("evidence_source_count", 0)
        )

        report_count = safe_int(
            properties.get("report_count", 0)
        )

        evidence_sources = properties.get(
            "evidence_sources", ""
        )

        priority_status = properties.get(
            "priority_status", "unassessed"
        )

        if priority_status == "evidence_available":

            timeline.add_event(
                event_id=f"event-{event_counter:04d}",
                timestamp=generated_at,
                event_type="evidence",
                title="Evidence assessed",
                description=(
                    f"Evidence assessment for {indicator}: "
                    f"{evidence_count} evidence source(s) "
                    f"and {report_count} report(s) recorded."
                ),
                indicator=indicator,
                severity="info",
                properties={
                    "evidence_source_count": evidence_count,
                    "evidence_sources": evidence_sources,
                    "report_count": report_count,
                    "source_reliability": properties.get(
                        "source_reliability"
                    ),
                    "independently_confirmed": properties.get(
                        "independently_confirmed", False
                    ),
                    "source_claimed_independent_confirmation": (
                        properties.get(
                            "source_claimed_independent_confirmation"
                        )
                    ),
                },
            )

            event_counter += 1

        # ------------------------------------------------
        # 4. RISK ASSESSMENT EVENT
        # ------------------------------------------------

        # Do not create a risk event for unassessed indicators.
        if risk_level in valid_levels and risk_score is not None:

            score_reasons = properties.get(
                "score_reasons",
                properties.get("priority_reasons", ""),
            )

            timeline.add_event(
                event_id=f"event-{event_counter:04d}",
                timestamp=generated_at,
                event_type="risk",
                title="Risk assessed",
                description=(
                    f"AEGIS assigned {risk_level} risk "
                    f"with score {risk_score}."
                ),
                indicator=indicator,
                severity=risk_level,
                properties={
                    "risk_score": risk_score,
                    "risk_level": risk_level,
                    "score_reasons": score_reasons,
                    "is_calibrated_probability": False,
                },
            )

            event_counter += 1

        # ------------------------------------------------
        # 5. INVESTIGATION PRIORITIZATION EVENT
        # ------------------------------------------------

        priority_rank = properties.get("priority_rank")

        if priority_rank is not None:

            priority_reasons = properties.get(
                "priority_reasons", ""
            )

            timeline.add_event(
                event_id=f"event-{event_counter:04d}",
                timestamp=generated_at,
                event_type="prioritization",
                title="Investigation priority assigned",
                description=(
                    f"{indicator} received investigation "
                    f"priority rank {priority_rank}. "
                    f"Reason: {priority_reasons}"
                ),
                indicator=indicator,
                severity=(
                    risk_level
                    if risk_level in valid_levels
                    else "info"
                ),
                properties={
                    "priority_rank": priority_rank,
                    "priority_status": priority_status,
                    "priority_reasons": priority_reasons,
                    "risk_score": risk_score,
                    "risk_level": risk_level,
                },
            )

            event_counter += 1

    # ----------------------------------------------------
    # 6. CORRELATION EVENTS
    # ----------------------------------------------------

    for edge in graph.edges:

        if edge.relationship != "CORRELATED":
            continue

        source_node = graph.nodes.get(edge.source)
        target_node = graph.nodes.get(edge.target)

        if source_node is None or target_node is None:
            continue

        if (
            source_node.properties.get("is_valid", True) is not True
            or target_node.properties.get("is_valid", True) is not True
        ):
            continue

        reasons = edge.properties.get("reasons", [])

        if not isinstance(reasons, list):
            reasons = [str(reasons)] if reasons else []

        timeline.add_event(
            event_id=f"event-{event_counter:04d}",
            timestamp=generated_at,
            event_type="correlation",
            title="Indicator correlation identified",
            description=(
                f"{source_node.label} is contextually "
                f"correlated with {target_node.label}. "
                f"Reasons: {'; '.join(reasons)}"
            ),
            indicator=source_node.label,
            severity="medium",
            properties={
                "related_indicator": target_node.label,
                "correlation_strength": edge.properties.get(
                    "strength", 1
                ),
                "relationship_class": edge.properties.get(
                    "relationship_class",
                    "contextual_similarity",
                ),
                "reasons": reasons,
            },
        )

        event_counter += 1

    return timeline


if __name__ == "__main__":

    from pathlib import Path

    from analysis.build_threat_graph import build_threat_graph
    from analysis.apply_correlations import apply_correlations

    root = Path(__file__).resolve().parents[2]

    input_file = (
        root / "data" / "processed" / "scored_iocs.csv"
    )

    priority_file = (
        root / "data" / "processed" / "threat_priorities.csv"
    )

    # Build graph with evidence-based prioritization.
    graph = build_threat_graph(
        str(input_file),
        str(priority_file),
    )

    correlations = apply_correlations(graph)

    print(
        f"Threat correlations applied: {len(correlations)}"
    )

    timeline = build_investigation_timeline(graph)

    print("\nAEGIS INVESTIGATION TIMELINE")
    print("=" * 100)

    for event in timeline.sort_events():

        print(
            f"{event.timestamp} | "
            f"{event.event_type.upper():15} | "
            f"{event.indicator:25} | "
            f"{event.title}"
        )

    print("\nTIMELINE SUMMARY")
    print("=" * 45)

    print(timeline.summary())