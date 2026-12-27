def abuseipdb_to_evidence(enrichment: dict) -> dict:
    """
    Convert AbuseIPDB data into standardized AEGIS evidence.

    AbuseIPDB report count is retained as context.
    It does not establish independent confirmation.
    """

    abuse_score = enrichment.get("abuse_confidence_score")
    total_reports = enrichment.get("total_reports")

    if abuse_score is None:
        abuse_score = 0

    if total_reports is None:
        total_reports = 0

    source_reliability = float(abuse_score) / 100.0

    return {
        "report_count": 0,
        "source_reliability": source_reliability,
        "independently_confirmed": False,
        "total_reports_context": int(total_reports),
    }