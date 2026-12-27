import os
import sys
from pathlib import Path

import pandas as pd
from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[2]

# Load environment variables before reading settings.
load_dotenv(PROJECT_ROOT / ".env", override=True)

SRC_DIR = PROJECT_ROOT / "src"

sys.path.insert(0, str(SRC_DIR))
sys.path.insert(0, str(SRC_DIR / "scoring"))
sys.path.insert(0, str(SRC_DIR / "ingestion"))

from risk_scorer import calculate_risk_score
from scoring.abuseipdb_scorer import (
    calculate_abuseipdb_risk_score,
)
from enrichment.enrich_iocs import enrich_iocs


INPUT_FILE = PROJECT_ROOT / "data" / "raw" / "sample_iocs.csv"

VALIDATED_FILE = (
    PROJECT_ROOT / "data" / "processed" / "validated_iocs.csv"
)

ENRICHED_FILE = (
    PROJECT_ROOT / "data" / "processed" / "enriched_iocs.csv"
)

OUTPUT_FILE = (
    PROJECT_ROOT / "data" / "processed" / "scored_iocs.csv"
)

ENABLE_ENRICHMENT = (
    os.getenv("ENABLE_ABUSEIPDB_ENRICHMENT", "false").lower()
    in {"true", "1", "yes"}
)


def main():

    df = pd.read_csv(INPUT_FILE, encoding="utf-8-sig")

    required_columns = {"indicator", "source"}

    if not required_columns.issubset(df.columns):
        raise ValueError(
            "CSV must contain indicator and source columns"
        )

    # Generate fresh validation results.
    from ingest_csv import main as ingest_main

    ingest_main()

    validated = pd.read_csv(VALIDATED_FILE, encoding="utf-8-sig")

    # Optional AbuseIPDB enrichment.
    if ENABLE_ENRICHMENT:

        print("AbuseIPDB enrichment is enabled.")

        validated = enrich_iocs(
            str(VALIDATED_FILE),
            str(ENRICHED_FILE),
        )

        print(
            f"Enrichment output saved to: {ENRICHED_FILE}"
        )

    else:

        print(
            "AbuseIPDB enrichment is disabled; "
            "no API calls requested."
        )

        validated["enrichment_status"] = "not_run"

    scores = []

    for _, row in validated.iterrows():

        if not bool(row["is_valid"]):

            scores.append({
                "risk_score": 0,
                "risk_level": "unscored",
                "score_reasons": (
                    "Invalid indicator format; not scored"
                ),
            })

            continue

        # Use the dedicated AbuseIPDB scoring model
        # when live enrichment succeeds.
        if row.get("enrichment_status") == "success":

            result = calculate_abuseipdb_risk_score(
                abuse_confidence_score=row[
                    "abuse_confidence_score"
                ],
                total_reports=row["total_reports"],
                last_reported_at=row.get("last_reported_at"),
            )

        else:

            # Preserve the existing general scoring engine
            # for indicators without successful enrichment.
            result = calculate_risk_score()

        scores.append({
            "risk_score": result["risk_score"],
            "risk_level": result["risk_level"],
            "score_reasons": "; ".join(
                result["reasons"]
            ),
        })

    score_df = pd.DataFrame(scores)

    output = pd.concat(
        [
            validated.reset_index(drop=True),
            score_df,
        ],
        axis=1,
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

    print(
        f"Indicators processed: {len(output)}"
    )

    print(
        f"Scored output saved to: {OUTPUT_FILE}"
    )

    print(
        output[
            [
                "normalized_indicator",
                "indicator_type",
                "is_valid",
                "risk_score",
                "risk_level",
                "enrichment_status",
            ]
        ].to_string(index=False)
    )


if __name__ == "__main__":
    main()