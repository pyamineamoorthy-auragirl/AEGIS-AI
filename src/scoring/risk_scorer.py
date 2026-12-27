
def calculate_risk_score(
    feed_reports: int = 0,
    source_reliability: float = 0.0,
    independently_confirmed: bool = False,
) -> dict:
    """Return an explainable demonstration score, not a probability."""

    if feed_reports < 0:
        raise ValueError("feed_reports cannot be negative")

    if not 0.0 <= source_reliability <= 1.0:
        raise ValueError("source_reliability must be between 0 and 1")

    score = 0
    reasons = []

    if feed_reports >= 3:
        score += 40
        reasons.append("3 or more reports: +40")
    elif feed_reports == 2:
        score += 25
        reasons.append("2 reports: +25")
    elif feed_reports == 1:
        score += 10
        reasons.append("1 report: +10")
    else:
        reasons.append("No reports: +0")

    reliability_points = round(source_reliability * 30)
    score += reliability_points
    reasons.append(f"Source reliability contribution: +{reliability_points}")

    if independently_confirmed:
        score += 30
        reasons.append("Independent confirmation supplied: +30")

    score = min(score, 100)

    if score >= 70:
        level = "high"
    elif score >= 35:
        level = "medium"
    else:
        level = "low"

    return {
        "risk_score": score,
        "risk_level": level,
        "reasons": reasons,
        "is_calibrated_probability": False,
    }
