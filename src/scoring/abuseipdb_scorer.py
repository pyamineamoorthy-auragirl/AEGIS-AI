from datetime import datetime, timezone


def calculate_abuseipdb_risk_score(
    abuse_confidence_score,
    total_reports=0,
    last_reported_at=None,
):
    """
    Calculate an explainable AEGIS score using AbuseIPDB data.

    Abuse confidence determines the score.
    Report count and report recency provide context.
    """

    if abuse_confidence_score is None:
        raise ValueError("Abuse confidence score cannot be empty")

    confidence = float(abuse_confidence_score)

    if not 0 <= confidence <= 100:
        raise ValueError(
            "Abuse confidence score must be between 0 and 100"
        )

    reports = int(total_reports or 0)

    if reports < 0:
        raise ValueError("Report count cannot be negative")

    score = round(confidence)

    if score >= 70:
        level = "high"
    elif score >= 35:
        level = "medium"
    else:
        level = "low"

    reasons = [
        f"AbuseIPDB confidence score: {confidence}%"
    ]

    reasons.append(
        f"Total AbuseIPDB reports: {reports} "
        "(context only; no automatic risk bonus)"
    )

    if last_reported_at:
        try:
            reported = datetime.fromisoformat(
                str(last_reported_at).replace("Z", "+00:00")
            )

            if reported.tzinfo is None:
                reported = reported.replace(tzinfo=timezone.utc)

            now = datetime.now(timezone.utc)
            days_old = max(
                0,
                (now - reported.astimezone(timezone.utc)).days,
            )

            reasons.append(
                f"Last report was {days_old} days ago"
            )

        except ValueError:
            reasons.append("Last report date could not be parsed")

    else:
        reasons.append("Last report date unavailable")

    return {
        "risk_score": score,
        "risk_level": level,
        "reasons": reasons,
        "is_calibrated_probability": False,
    }