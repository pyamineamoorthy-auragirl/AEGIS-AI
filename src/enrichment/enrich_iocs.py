
import ipaddress

import pandas as pd

from enrichment.abuseipdb_client import check_ip_reputation


def enrich_iocs(input_file: str, output_file: str) -> pd.DataFrame:
    """Enrich public IP indicators using AbuseIPDB."""
    df = pd.read_csv(input_file, encoding="utf-8-sig")

    if "normalized_indicator" not in df.columns:
        raise ValueError(
            "Input CSV must contain normalized_indicator"
        )

    results = []

    for indicator in df["normalized_indicator"]:
        if not isinstance(indicator, str) or not indicator.strip():
            results.append({
                "abuse_confidence_score": None,
                "total_reports": None,
                "last_reported_at": None,
                "country_code": None,
                "enrichment_status": "skipped",
            })
            continue

        try:
            address = ipaddress.ip_address(indicator.strip())

            if not address.is_global:
                results.append({
                    "abuse_confidence_score": None,
                    "total_reports": None,
                    "last_reported_at": None,
                    "country_code": None,
                    "enrichment_status": "skipped",
                })
                continue

        except ValueError:
            results.append({
                "abuse_confidence_score": None,
                "total_reports": None,
                "last_reported_at": None,
                "country_code": None,
                "enrichment_status": "skipped",
            })
            continue

        try:
            reputation = check_ip_reputation(str(address))
            reputation["enrichment_status"] = "success"

        except RuntimeError:
            reputation = {
                "abuse_confidence_score": None,
                "total_reports": None,
                "last_reported_at": None,
                "country_code": None,
                "enrichment_status": "failed",
            }

        results.append(reputation)

    enrichment_df = pd.DataFrame(results)
    output_df = pd.concat(
        [df.reset_index(drop=True), enrichment_df], axis=1
    )

    output_df.to_csv(output_file, index=False, encoding="utf-8")
    return output_df
