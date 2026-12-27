def fuse_evidence(
    report_count: int = 0,
    source_reliability: float = 0.0,
    independently_confirmed: bool = False,
    enrichment_confidence: float = 0.0,
    enrichment_available: bool = False,
) -> dict:

    """
    Combine multiple evidence signals into a normalized
    evidence profile for AEGIS.

    This is an evidence aggregation layer, not a probability.
    """

    if report_count < 0:
        raise ValueError("report_count cannot be negative")

    if not 0.0 <= source_reliability <= 1.0:
        raise ValueError(
            "source_reliability must be between 0 and 1"
        )

    if not 0.0 <= enrichment_confidence <= 1.0:
        raise ValueError(
            "enrichment_confidence must be between 0 and 1"
        )

    signals = []

    if report_count > 0:
        signals.append("threat reports present")

    if source_reliability > 0:
        signals.append("trusted source evidence present")

    if independently_confirmed:
        signals.append("independent confirmation present")

    if enrichment_available:
        signals.append("external enrichment available")

    if enrichment_confidence > 0:
        signals.append("enrichment confidence present")

    return {
        "report_count": report_count,
        "source_reliability": source_reliability,
        "independently_confirmed": independently_confirmed,
        "enrichment_confidence": enrichment_confidence,
        "enrichment_available": enrichment_available,
        "evidence_signal_count": len(signals),
        "evidence_signals": signals,
    }