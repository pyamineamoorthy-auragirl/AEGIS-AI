
import sys
from pathlib import Path

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "src" / "ingestion"),
)

from ioc_validator import classify_ioc


def test_valid_ip():
    result = classify_ioc("192.0.2.10")
    assert result["type"] == "ip"
    assert result["valid"] is True


def test_valid_domain():
    result = classify_ioc("example.com")
    assert result["type"] == "domain"
    assert result["valid"] is True


def test_valid_url():
    result = classify_ioc("https://example.org/test")
    assert result["type"] == "url"
    assert result["valid"] is True


def test_valid_sha256():
    result = classify_ioc("a" * 64)
    assert result["type"] == "sha256"
    assert result["valid"] is True


def test_invalid_indicator():
    result = classify_ioc("not an indicator")
    assert result["type"] == "unknown"
    assert result["valid"] is False


def test_empty_input():
    result = classify_ioc("")
    assert result["valid"] is False

def test_duplicate_detection():
    import pandas as pd

    df = pd.DataFrame({
        "normalized_indicator": [
            "192.0.2.10",
            "example.com",
            "192.0.2.10",
        ],
        "is_valid": [True, True, True],
    })

    df["is_duplicate"] = False
    valid_mask = df["is_valid"]

    df.loc[valid_mask, "is_duplicate"] = (
        df.loc[valid_mask, "normalized_indicator"]
        .duplicated(keep="first")
    )

    assert df["is_duplicate"].tolist() == [False, False, True]
