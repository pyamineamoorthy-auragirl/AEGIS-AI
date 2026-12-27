from pathlib import Path

import pandas as pd

from scoring.risk_scorer import calculate_risk_score
from scoring.evidence_fusion import fuse_evidence


PROJECT_ROOT = Path(__file__).resolve().parents[2]

IOC_FILE = (
    PROJECT_ROOT
    / "data"
    / "processed"
    / "scored_iocs.csv"
)

EVIDENCE_FILE = (
    PROJECT_ROOT
    / "data"
    / "processed"
    / "evidence_scores.csv"
)

OUTPUT_FILE = (
    PROJECT_ROOT
    / "data"
    / "processed"
    / "threat_priorities.csv"
)


def parse_bool(value):
    """Safely convert CSV boolean values."""

    if isinstance(value, bool):
        return value

    normalized = str(value).strip().lower()

    if normalized in {"true", "1", "yes"}:
        return True

    if normalized in {"false", "0", "no"}:
        return False

    raise ValueError(f"Invalid boolean value: {value!r}")


def build_threat_priorities(
    ioc_df: pd.DataFrame,
    evidence_df: pd.DataFrame,
) -> pd.DataFrame:
    """
    Build an explainable priority list.

    Each unique valid IOC appears once. All original IOC sources
    are preserved. Duplicate evidence rows from the same source
    are not counted repeatedly.

    A source-provided confirmation flag is retained as metadata,
    but it is not treated as verified independent confirmation.
    """

    required_ioc_columns = {
        "normalized_indicator",
        "indicator_type",
        "is_valid",
        "source",
    }

    required_evidence_columns = {
        "indicator",
        "source",
        "source_reliability",
        "report_count",
        "independently_confirmed",
    }

    if not required_ioc_columns.issubset(ioc_df.columns):
        raise ValueError("IOC dataset is missing required columns")

    if not required_evidence_columns.issubset(evidence_df.columns):
        raise ValueError(
            "Evidence dataset is missing required columns"
        )

    ioc_df = ioc_df.copy()
    evidence_df = evidence_df.copy()

    ioc_df["normalized_indicator"] = (
        ioc_df["normalized_indicator"]
        .fillna("")
        .astype(str)
        .str.strip()
    )

    evidence_df["indicator"] = (
        evidence_df["indicator"]
        .fillna("")
        .astype(str)
        .str.strip()
    )

    evidence_df["source"] = (
        evidence_df["source"]
        .fillna("")
        .astype(str)
        .str.strip()
    )

    evidence_df["report_count"] = pd.to_numeric(
        evidence_df["report_count"],
        errors="raise",
    )

    evidence_df["source_reliability"] = pd.to_numeric(
        evidence_df["source_reliability"],
        errors="raise",
    )

    if (evidence_df["report_count"] < 0).any():
        raise ValueError("report_count cannot be negative")

    if not evidence_df["source_reliability"].between(0, 1).all():
        raise ValueError(
            "source_reliability must be between 0 and 1"
        )

    # Validate boolean fields before processing.
    ioc_df["is_valid"] = ioc_df["is_valid"].apply(parse_bool)

    evidence_df["independently_confirmed"] = (
        evidence_df["independently_confirmed"].apply(parse_bool)
    )

    # Exclude invalid indicators from the actionable priority list.
    valid_iocs = ioc_df[
        ioc_df["is_valid"]
        & (ioc_df["normalized_indicator"] != "")
    ].copy()

    priorities = []

    # Group duplicate IOC records into one unique indicator.
    for indicator, group in valid_iocs.groupby(
        "normalized_indicator",
        sort=False,
    ):

        indicator_type = group["indicator_type"].iloc[0]

        # Check whether external enrichment succeeded.
        enrichment_available = False

        if "enrichment_status" in group.columns:
            enrichment_available = (
                group["enrichment_status"]
                .fillna("")
                .astype(str)
                .str.lower()
                .eq("success")
                .any()
            )

        # Extract AbuseIPDB intelligence details.
        abuse_confidence_score = None
        abuse_total_reports = None
        abuse_last_reported_at = None

        if enrichment_available:

            enriched_rows = group[
                group["enrichment_status"]
                .fillna("")
                .astype(str)
                .str.lower()
                .eq("success")
            ]

            if "abuse_confidence_score" in enriched_rows.columns:
                values = pd.to_numeric(
                    enriched_rows["abuse_confidence_score"],
                    errors="coerce",
                ).dropna()

                if not values.empty:
                    abuse_confidence_score = float(values.iloc[0])

            if "total_reports" in enriched_rows.columns:
                values = pd.to_numeric(
                    enriched_rows["total_reports"],
                    errors="coerce",
                ).dropna()

                if not values.empty:
                    abuse_total_reports = int(values.iloc[0])

            if "last_reported_at" in enriched_rows.columns:
                values = (
                    enriched_rows["last_reported_at"]
                    .dropna()
                    .astype(str)
                )

                if not values.empty:
                    abuse_last_reported_at = values.iloc[0]

        # Preserve all original IOC sources.
        ioc_sources = sorted(
            set(
                group["source"]
                .fillna("")
                .astype(str)
                .str.strip()
            ) - {""}
        )

        matched = evidence_df[
            evidence_df["indicator"] == indicator
        ].copy()

        # Avoid counting duplicate records from the same source twice.
        matched = matched.drop_duplicates(
            subset=["indicator", "source"],
            keep="first",
        )

        # Handle indicators without matching evidence.
        if matched.empty:

            evidence_profile = fuse_evidence(
                report_count=0,
                source_reliability=0.0,
                independently_confirmed=False,
                enrichment_confidence=0.0,
                enrichment_available=enrichment_available,
            )

            priorities.append({
                "indicator": indicator,
                "indicator_type": indicator_type,
                "ioc_record_count": len(group),
                "ioc_sources": "; ".join(ioc_sources),
                "evidence_source_count": 0,
                "evidence_signal_count": (
                    evidence_profile["evidence_signal_count"]
                ),
                "evidence_signals": "; ".join(
                    evidence_profile["evidence_signals"]
                ),
                "abuse_confidence_score": abuse_confidence_score,
                "abuse_total_reports": abuse_total_reports,
                "abuse_last_reported_at": abuse_last_reported_at,
                "evidence_sources": "",
                "report_count": None,
                "source_reliability": None,
                "source_claimed_independent_confirmation": False,
                "independently_confirmed": False,
                "risk_score": None,
                "risk_level": "unassessed",
                "priority_status": "insufficient_evidence",
                "priority_reasons": (
                    "No matching evidence records available"
                ),
            })

            continue

        report_counts = matched["report_count"].astype(int)

        # Use the highest individual source report count rather than
        # adding counts that may overlap between different feeds.
        report_count = int(report_counts.max())

        source_reliability = float(
            matched["source_reliability"].max()
        )

        evidence_sources = sorted(
            set(matched["source"].astype(str)) - {""}
        )

        # Preserve the source's assertion for transparency.
        source_claimed_confirmation = bool(
            matched["independently_confirmed"].any()
        )

        # Do not award the independent-confirmation score bonus
        # without verified evidence of source independence.
        independently_confirmed = False

        # Combine available evidence signals.
        evidence_profile = fuse_evidence(
            report_count=report_count,
            source_reliability=source_reliability,
            independently_confirmed=independently_confirmed,
            enrichment_confidence=0.0,
            enrichment_available=enrichment_available,
        )

        result = calculate_risk_score(
            feed_reports=report_count,
            source_reliability=source_reliability,
            independently_confirmed=independently_confirmed,
        )

        priorities.append({
            "indicator": indicator,
            "indicator_type": indicator_type,
            "ioc_record_count": len(group),
            "ioc_sources": "; ".join(ioc_sources),
            "evidence_source_count": len(evidence_sources),
            "evidence_signal_count": (
                evidence_profile["evidence_signal_count"]
            ),
            "evidence_signals": "; ".join(
                evidence_profile["evidence_signals"]
            ),
            "abuse_confidence_score": abuse_confidence_score,
            "abuse_total_reports": abuse_total_reports,
            "abuse_last_reported_at": abuse_last_reported_at,
            "evidence_sources": "; ".join(evidence_sources),
            "report_count": report_count,
            "source_reliability": source_reliability,
            "source_claimed_independent_confirmation": (
                source_claimed_confirmation
            ),
            "independently_confirmed": independently_confirmed,
            "risk_score": result["risk_score"],
            "risk_level": result["risk_level"],
            "priority_status": "evidence_available",
            "priority_reasons": "; ".join(result["reasons"]),
        })

    output = pd.DataFrame(priorities)

    if not output.empty:

        # Assessed indicators first, unassessed indicators last.
        output["_assessed"] = (
            output["priority_status"] == "evidence_available"
        )

        output = output.sort_values(
            by=["_assessed", "risk_score"],
            ascending=[False, False],
            na_position="last",
            kind="stable",
        ).reset_index(drop=True)

        output = output.drop(columns=["_assessed"])

        output.insert(
            0,
            "priority_rank",
            range(1, len(output) + 1),
        )

    return output

def main():

    ioc_df = pd.read_csv(IOC_FILE, encoding="utf-8-sig")
    evidence_df = pd.read_csv(EVIDENCE_FILE, encoding="utf-8-sig")

    output = build_threat_priorities(
        ioc_df,
        evidence_df,
    )

    OUTPUT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    output.to_csv(
        OUTPUT_FILE,
        index=False,
        encoding="utf-8",
    )

    print(f"Unique indicators prioritized: {len(output)}")
    print(f"Priority output saved to: {OUTPUT_FILE}")

    if not output.empty:
        print(
            output[
                [
                    "priority_rank",
                    "indicator",
                    "risk_score",
                    "risk_level",
                    "priority_status",
                ]
            ].to_string(index=False)
        )

if __name__ == "__main__":
    main()
