
import ipaddress
import os

import requests
from dotenv import load_dotenv


load_dotenv()

API_URL = os.getenv(
    "ABUSEIPDB_BASE_URL",
    "https://api.abuseipdb.com/api/v2/check",
)


def check_ip_reputation(ip: str) -> dict:
    """Look up a public IP using AbuseIPDB."""

    try:
        address = ipaddress.ip_address(ip.strip())
    except ValueError:
        raise ValueError("Invalid IP address") from None

    if not address.is_global:
        raise ValueError("Only public global IP addresses can be queried")

    api_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError(
            "AbuseIPDB API key is missing. Configure it in .env."
        )

    headers = {
        "Accept": "application/json",
        "Key": api_key,
    }
    params = {
        "ipAddress": str(address),
        "maxAgeInDays": 90,
    }
    try:
        response = requests.get(
            API_URL,
            headers=headers,
            params=params,
            timeout=10,
        )
        response.raise_for_status()
        payload = response.json()

    except requests.HTTPError as exc:
        status_code = (
            exc.response.status_code
            if exc.response is not None
            else "unknown"
        )

        try:
            error_body = (
                exc.response.json()
                if exc.response is not None
                else {}
            )
            errors = error_body.get("errors", [])

            message = (
                errors[0].get("detail", "Unauthorized request")
                if errors
                else "Unauthorized request"
            )

        except ValueError:
            message = "AbuseIPDB returned a non-JSON error response."

        raise RuntimeError(
            f"AbuseIPDB HTTP {status_code}: {message}"
        ) from exc

    except requests.RequestException as exc:
        raise RuntimeError(
            "AbuseIPDB request failed. Check connectivity and API limits."
        ) from exc

    except ValueError as exc:
        raise RuntimeError(
            "AbuseIPDB returned an invalid JSON response."
        ) from exc

    data = payload.get("data")

    if not isinstance(data, dict):
        raise RuntimeError(
            "AbuseIPDB response is missing its data object"
        )

    return {
        "ip_address": str(address),
        "source": "AbuseIPDB",
        "abuse_confidence_score": data.get("abuseConfidenceScore"),
        "total_reports": data.get("totalReports"),
        "last_reported_at": data.get("lastReportedAt"),
        "country_code": data.get("countryCode"),
        "is_public": data.get("isPublic"),
    }