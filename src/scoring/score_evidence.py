from pathlib import Path
import pandas as pd

from risk_scorer import calculate_risk_score


ROOT = Path(__file__).resolve().parents[2]

INPUT = ROOT / "data" / "raw" / "threat_evidence.csv"
OUTPUT = ROOT / "data" / "processed" / "evidence_scores.csv"


def parse_bool(value):
    if isinstance(value, bool):
        return value

    normalized = str(value).strip().lower()

    if normalized in {"true", "1", "yes"}:
        return True

    if normalized in {"false", "0", "no"}:
        return False

    raise ValueError(f"Invalid boolean value: {value!r}")


def main():

    df = pd.read_csv(INPUT, encoding="utf-8-sig")

    required = {
        "indicator",
        "source",
        "source_reliability",
        "report_count",
        "independently_confirmed",
    }

    if not required.issubset(df.columns):
        raise ValueError(
            f"CSV must contain: {sorted(required)}"
        )

    if df[list(required)].isna().any().any():
        raise ValueError("Evidence fields cannot be empty")

    if (df["report_count"] < 0).any():
        raise ValueError("report_count cannot be negative")

    if not df["source_reliability"].between(0, 1).all():
        raise ValueError(
            "source_reliability must be between 0 and 1"
        )

    # Preserve the original source claim
    df = df.rename(
        columns={
            "independently_confirmed":
            "source_claimed_independent_confirmation"
        }
    )

    results = []

    for _, row in df.iterrows():

        source_claim = parse_bool(
            row["source_claimed_independent_confirmation"]
        )

        # Unverified claims must not increase risk scores
        score = calculate_risk_score(
            feed_reports=int(row["report_count"]),
            source_reliability=float(row["source_reliability"]),
            independently_confirmed=False,
        )

        results.append({
            "source_claimed_independent_confirmation": source_claim,
            "independently_confirmed": False,
            "risk_score": score["risk_score"],
            "risk_level": score["risk_level"],
            "score_reasons": "; ".join(score["reasons"]),
            "is_calibrated_probability": False,
        })

    output = pd.concat(
        [
            df.reset_index(drop=True),
            pd.DataFrame(results).drop(
                columns=["source_claimed_independent_confirmation"]
            ),
        ],
        axis=1,
    )

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    output.to_csv(OUTPUT, index=False, encoding="utf-8")

    print(f"Evidence records processed: {len(output)}")
    print(f"Results saved to: {OUTPUT}")

    print(
        output[
            [
                "indicator",
                "source_claimed_independent_confirmation",
                "independently_confirmed",
                "risk_score",
                "risk_level",
            ]
        ].to_string(index=False)
    )


if __name__ == "__main__":
    main()