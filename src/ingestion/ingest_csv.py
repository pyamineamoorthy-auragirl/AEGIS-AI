
import pandas as pd
from pathlib import Path
from datetime import datetime, timezone

from ioc_validator import classify_ioc


INPUT_FILE = Path("data/raw/sample_iocs.csv")
OUTPUT_FILE = Path("data/processed/validated_iocs.csv")


def main():
    df = pd.read_csv(INPUT_FILE, encoding="utf-8-sig")

    required_columns = {"indicator", "source"}
    if not required_columns.issubset(df.columns):
        raise ValueError(
            "CSV must contain indicator and source columns"
        )

    # Validate each indicator.
    results = df["indicator"].fillna("").astype(str).apply(classify_ioc)
    validated = pd.DataFrame(results.tolist())

    df["normalized_indicator"] = validated["value"]
    df["indicator_type"] = validated["type"]
    df["is_valid"] = validated["valid"]

    # Record processing time in UTC.
    df["collected_at"] = datetime.now(timezone.utc).isoformat()

    # Count duplicate valid indicators without deleting evidence.
    df["is_duplicate"] = False
    valid_mask = df["is_valid"]

    df.loc[valid_mask, "is_duplicate"] = (
        df.loc[valid_mask, "normalized_indicator"]
        .duplicated(keep="first")
    )

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(OUTPUT_FILE, index=False, encoding="utf-8")

    print(f"Rows processed: {len(df)}")
    print(f"Valid indicators: {int(df['is_valid'].sum())}")
    print(f"Invalid indicators: {int((~df['is_valid']).sum())}")
    print(f"Duplicate valid indicators: {int(df['is_duplicate'].sum())}")
    print(f"Saved results to: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
