from pathlib import Path

from analysis.build_threat_graph import build_threat_graph
from analysis.apply_correlations import apply_correlations
from analysis.build_timeline import build_investigation_timeline

from reporting.pdf_report import generate_investigation_report


def main():

    root = Path(__file__).resolve().parents[2]

    input_file = (
        root / "data" / "processed" / "scored_iocs.csv"
    )

    priority_file = (
        root / "data" / "processed" / "threat_priorities.csv"
    )

    output_file = (
        root / "reports" / "aegis_investigation_report_v4.pdf"
    )

    # 1. Build threat graph.
    graph = build_threat_graph(
        str(input_file),
        str(priority_file),
    )

    print("Threat graph created.")

    # 2. Apply threat correlations.
    correlations = apply_correlations(graph)

    print(
        f"Threat correlations applied: {len(correlations)}"
    )

    # 3. Build investigation timeline.
    timeline = build_investigation_timeline(graph)

    print(
        f"Timeline events generated: "
        f"{len(timeline.events)}"
    )

    # 4. Generate PDF investigation report.
    report_path = generate_investigation_report(
        graph=graph,
        timeline=timeline,
        output_file=output_file,
    )

    print("\nAEGIS INVESTIGATION REPORT")
    print("-" * 45)

    print("PDF report generated successfully:")
    print(report_path)


if __name__ == "__main__":
    main()