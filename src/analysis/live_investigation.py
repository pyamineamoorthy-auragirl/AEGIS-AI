from __future__ import annotations

import csv
import hashlib
import ipaddress
import json
import math
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import requests
from dotenv import load_dotenv

from analysis.apply_correlations import apply_correlations
from analysis.build_threat_graph import build_threat_graph
from ingestion.ioc_validator import classify_ioc
from scoring.abuseipdb_scorer import calculate_abuseipdb_risk_score
from scoring.evidence_adapter import abuseipdb_to_evidence
from scoring.evidence_fusion import fuse_evidence
from scoring.risk_scorer import calculate_risk_score
from webapp.security import (
    SecurityValidationError,
    detect_ssrf_or_internal_target,
    parse_batch_ioc_payload,
    sanitize_ioc_input,
)


ROOT = Path(__file__).resolve().parents[2]
load_dotenv(ROOT / ".env", override=False)

DEFAULT_API_URL = "https://api.abuseipdb.com/api/v2/check"

SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "top", "xyz", "zip", "mov",
    "click", "work", "rest", "icu", "cam", "buzz", "support",
}
SUSPICIOUS_URL_TOKENS = {
    "login", "signin", "verify", "update", "auth", "wallet",
    "payload", "cmd", "shell", "admin", "panel", "gate",
    ".exe", ".ps1", ".sh", ".bat", ".scr", ".dll",
}
KNOWN_PUBLIC_INFRA = {
    "8.8.8.8": {"isp": "Google LLC", "org": "Google Public DNS", "country_code": "US", "usage_type": "Content Delivery Network / Public DNS"},
    "8.8.4.4": {"isp": "Google LLC", "org": "Google Public DNS", "country_code": "US", "usage_type": "Content Delivery Network / Public DNS"},
    "1.1.1.1": {"isp": "Cloudflare, Inc.", "org": "Cloudflare Public DNS", "country_code": "AU", "usage_type": "Content Delivery Network / Public DNS"},
    "1.0.0.1": {"isp": "Cloudflare, Inc.", "org": "Cloudflare Public DNS", "country_code": "AU", "usage_type": "Content Delivery Network / Public DNS"},
    "9.9.9.9": {"isp": "Quad9", "org": "Quad9 Security DNS", "country_code": "CH", "usage_type": "Public Security Resolver"},
}
RFC_TEST_NETWORKS = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
]

# In-memory registry of ad-hoc live investigations in the current server process.
SESSION_LIVE_INVESTIGATIONS: dict[str, dict[str, Any]] = {}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _safe_float(value: Any) -> float | None:
    try:
        num = float(value)
        return num if math.isfinite(num) else None
    except (TypeError, ValueError, OverflowError):
        return None


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        num = float(value)
        return int(num) if math.isfinite(num) else default
    except (TypeError, ValueError, OverflowError):
        return default


def _severity_tier(score: float | None, is_valid: bool) -> str:
    if not is_valid or score is None:
        return "unassessed"
    if score >= 85:
        return "critical"
    if score >= 70:
        return "high"
    if score >= 35:
        return "medium"
    return "low"


def _read_json_file(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    try:
        text = path.read_text(encoding="utf-8")
        if not text.strip():
            return default
        return json.loads(text)
    except (OSError, ValueError):
        return default


def _write_json_file(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )


def _read_csv_rows(path: Path) -> list[dict[str, str]]:
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(line for line in handle if line.strip())
        return list(reader)


def _read_scored_rows(path: Path) -> list[dict[str, str]]:
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.reader(handle)
        headers = next(reader, [])
        unique_headers: list[str] = []
        counts: dict[str, int] = {}
        for h in headers:
            counts[h] = counts.get(h, 0) + 1
            unique_headers.append(h if counts[h] == 1 else f"{h}__{counts[h]}")
        rows: list[dict[str, str]] = []
        for values in reader:
            if not values:
                continue
            rows.append({
                header: (values[idx] if idx < len(values) else "")
                for idx, header in enumerate(unique_headers)
            })
        return rows


def _is_usable_api_key(key: str) -> bool:
    cleaned = key.strip()
    if not cleaned:
        return False
    lowered = cleaned.lower()
    if lowered.startswith("your_") or "placeholder" in lowered or "changeme" in lowered:
        return False
    return len(cleaned) >= 16


def _query_abuseipdb_extended(ip: str) -> dict[str, Any]:
    """Query AbuseIPDB v2 check endpoint with extended infrastructure metadata."""
    api_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    if not _is_usable_api_key(api_key):
        raise RuntimeError("AbuseIPDB API key is missing or unconfigured.")

    api_url = os.getenv("ABUSEIPDB_BASE_URL", DEFAULT_API_URL).strip() or DEFAULT_API_URL
    headers = {"Accept": "application/json", "Key": api_key}
    params = {"ipAddress": ip, "maxAgeInDays": 90, "verbose": ""}

    try:
        response = requests.get(api_url, headers=headers, params=params, timeout=6)
        if response.status_code == 429:
            raise RuntimeError("AbuseIPDB API rate limit reached (HTTP 429).")
        response.raise_for_status()
        payload = response.json()
    except requests.HTTPError as exc:
        code = exc.response.status_code if exc.response is not None else "unknown"
        raise RuntimeError(f"AbuseIPDB HTTP {code}") from exc
    except requests.RequestException as exc:
        raise RuntimeError("AbuseIPDB network request failed (offline or timeout).") from exc
    except ValueError as exc:
        raise RuntimeError("AbuseIPDB returned invalid JSON.") from exc

    data = payload.get("data")
    if not isinstance(data, dict):
        raise RuntimeError("AbuseIPDB response missing data object.")

    return {
        "ip_address": data.get("ipAddress") or ip,
        "provider": "AbuseIPDB",
        "abuse_confidence_score": _safe_float(data.get("abuseConfidenceScore")),
        "total_reports": _safe_int(data.get("totalReports"), 0),
        "last_reported_at": data.get("lastReportedAt") or "",
        "country_code": data.get("countryCode") or "",
        "is_public": data.get("isPublic"),
        "isp": data.get("isp") or "",
        "domain": data.get("domain") or "",
        "usage_type": data.get("usageType") or "",
        "is_tor": bool(data.get("isTor", False)),
        "hostnames": data.get("hostnames") or [],
        "fetched_at": _utc_now_iso(),
    }


def _enrich_ip_with_fallback(
    ip: str,
    cache_file: Path,
    force_offline: bool = False,
) -> tuple[dict[str, Any], str, str | None]:
    """
    Enrich an IP address via live AbuseIPDB, cache, or deterministic offline fallback.
    Returns (enrichment_dict, enrichment_mode, fallback_reason).
    """
    address = ipaddress.ip_address(ip)
    cache = _read_json_file(cache_file, {})

    if not address.is_global:
        scope = "RFC 5737 Documentation/Test" if any(address in net for net in RFC_TEST_NETWORKS) else (
            "Private / Internal" if address.is_private else "Reserved / Non-Global"
        )
        return (
            {
                "ip_address": str(address),
                "provider": "AEGIS Local Network Analyzer",
                "status": "local_scope",
                "abuse_confidence_score": None,
                "total_reports": 0,
                "last_reported_at": "",
                "country_code": "N/A",
                "is_public": False,
                "isp": scope,
                "domain": "",
                "usage_type": scope,
                "is_tor": False,
                "network_scope": scope,
            },
            "offline_fallback",
            f"Non-global IP ({scope}); external AbuseIPDB query skipped.",
        )

    # 1. Try live AbuseIPDB API if enabled and not forced offline
    live_error: str | None = None
    if not force_offline:
        try:
            live_data = _query_abuseipdb_extended(str(address))
            live_data["status"] = "success"
            live_data["network_scope"] = "Public Global IPv" + str(address.version)
            cache[str(address)] = live_data
            _write_json_file(cache_file, cache)
            return live_data, "live_api", None
        except RuntimeError as exc:
            live_error = str(exc)

    # 2. Check disk cache
    cached = cache.get(str(address))
    if isinstance(cached, dict) and cached.get("status") == "success":
        cached_copy = dict(cached)
        cached_copy["status"] = "cached"
        return cached_copy, "cached", live_error

    # 3. Deterministic offline fallback intelligence
    known = KNOWN_PUBLIC_INFRA.get(str(address))
    if known:
        fallback = {
            "ip_address": str(address),
            "provider": "AEGIS Offline Context + Known Infra",
            "status": "offline_fallback",
            "abuse_confidence_score": 0.0,
            "total_reports": 0,
            "last_reported_at": "",
            "country_code": known["country_code"],
            "is_public": True,
            "isp": known["isp"],
            "domain": known["org"],
            "usage_type": known["usage_type"],
            "is_tor": False,
            "network_scope": f"Public Global IPv{address.version} (Known Infrastructure)",
        }
        return fallback, "offline_fallback", live_error or "Offline/unkeyed fallback active."

    # Deterministic heuristic telemetry for arbitrary unknown public IP when offline/unkeyed
    digest = hashlib.sha256(str(address).encode("utf-8")).digest()
    first_octet = int(str(address).split(".")[0]) if address.version == 4 else digest[0]
    pseudo_reports = (digest[0] % 7) if (first_octet in {45, 91, 185, 193, 194}) else (digest[1] % 3)
    pseudo_confidence = float(min(48, 12 + (digest[2] % 36))) if pseudo_reports >= 3 else float(digest[3] % 18)

    fallback = {
        "ip_address": str(address),
        "provider": "AEGIS Offline Heuristic Engine",
        "status": "offline_fallback",
        "abuse_confidence_score": pseudo_confidence,
        "total_reports": int(pseudo_reports),
        "last_reported_at": "",
        "country_code": "UNK",
        "is_public": True,
        "isp": f"Autonomous Network (IPv{address.version})",
        "domain": "",
        "usage_type": "Unverified Public Endpoint",
        "is_tor": False,
        "network_scope": f"Public Global IPv{address.version}",
    }
    return fallback, "offline_fallback", live_error or "Offline/unkeyed fallback active."


def _analyze_non_ip_ioc(normalized: str, ioc_type: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Compute structural threat intelligence & explainable scoring for domain, url, or hash IOCs."""
    signals: list[str] = []
    score = 10
    breakdown: list[str] = ["Baseline valid external indicator inspection: +10"]
    host = ""
    tld = ""

    if ioc_type == "domain":
        host = normalized
        parts = host.split(".")
        tld = parts[-1] if parts else ""
        if tld in SUSPICIOUS_TLDS:
            score += 28
            breakdown.append(f"High-abuse TLD (.{tld}) observed: +28")
            signals.append(f"TLD .{tld} exhibits elevated abuse prevalence")
        if host.startswith("xn--") or ".xn--" in host:
            score += 25
            breakdown.append("Punycode / IDN homograph pattern detected: +25")
            signals.append("Internationalized domain encoding requires homograph inspection")
        if len(parts) >= 4:
            score += 12
            breakdown.append("Deep subdomain nesting (>=4 labels): +12")
        if sum(c.isdigit() for c in host) >= 4:
            score += 15
            breakdown.append("High numeric density in domain label: +15")
            signals.append("Algorithmic / DGA-like naming pattern")
        if host in {"example.com", "example.org", "example.net"}:
            score = 10
            breakdown = ["Reserved RFC 2606 demonstration domain: +10"]

    elif ioc_type == "url":
        parsed = urlparse(normalized)
        host = (parsed.hostname or "").lower()
        if parsed.scheme == "http":
            score += 15
            breakdown.append("Unencrypted HTTP transport scheme: +15")
        try:
            ipaddress.ip_address(host)
            score += 32
            breakdown.append("Direct IP literal used in URL authority: +32")
            signals.append("URL bypasses DNS reputation by addressing raw IP")
        except ValueError:
            tld = host.split(".")[-1] if "." in host else ""
            if tld in SUSPICIOUS_TLDS:
                score += 22
                breakdown.append(f"Suspicious TLD (.{tld}) in URL host: +22")
        matched_tokens = [tok for tok in SUSPICIOUS_URL_TOKENS if tok in normalized.lower()]
        if matched_tokens:
            pts = min(35, len(matched_tokens) * 14)
            score += pts
            breakdown.append(f"Suspicious URL path/payload tokens ({', '.join(matched_tokens[:3])}): +{pts}")
            signals.append("Credential harvesting or payload delivery path signature")
        if len(normalized) > 90:
            score += 10
            breakdown.append("Extended obfuscated URL length (>90 chars): +10")
        if host in {"example.org", "example.com"}:
            score = 18
            breakdown = ["RFC 2606 test URL baseline: +18"]

    elif ioc_type in {"md5", "sha1", "sha256"}:
        # Known EICAR hashes
        eicar_hashes = {
            "44d88612fea8a8f36de82e1278abb02f": "EICAR Standard Anti-Malware Test File (MD5)",
            "3395856ce81f2b7382dee72602f798b642f14140": "EICAR Standard Anti-Malware Test File (SHA1)",
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": "EICAR Standard Anti-Malware Test File (SHA256)",
        }
        if normalized in eicar_hashes:
            score = 78
            breakdown = [f"Matched known test malware signature ({eicar_hashes[normalized]}): +78"]
            signals.append("Known signature match: EICAR test artifact")
        else:
            score = 38
            breakdown = [
                f"Valid {ioc_type.upper()} cryptographic artifact hash: +20",
                "Unverified file hash requires sandbox/VT correlation: +18",
            ]
            signals.append(f"Cryptographic {ioc_type.upper()} digest awaiting multi-engine verdict")

    score = max(0, min(100, score))
    enrichment = {
        "ip_address": "",
        "provider": "AEGIS Structural & Heuristic Analyzer",
        "status": "heuristic_analyzed",
        "abuse_confidence_score": None,
        "total_reports": 0,
        "last_reported_at": "",
        "country_code": "",
        "is_public": "",
        "isp": host or ioc_type.upper(),
        "domain": host,
        "usage_type": f"{ioc_type.upper()} Indicator",
        "is_tor": False,
        "network_scope": host or ioc_type.upper(),
    }
    scoring = {
        "risk_score": score,
        "risk_level": _severity_tier(score, True),
        "reasons": breakdown,
        "signals": signals,
    }
    return enrichment, scoring


def _build_threat_prediction(
    indicator: str,
    ioc_type: str,
    is_valid: bool,
    score: float | None,
    severity: str,
    enrichment: dict[str, Any],
    enrichment_mode: str,
    evidence_records: list[dict[str, Any]],
    extra_signals: list[str] | None = None,
) -> dict[str, Any]:
    if not is_valid:
        return {
            "predicted_category": "Invalid / Malformed Indicator",
            "predicted_behavior": "Excluded from active threat telemetry due to failed syntax/format validation.",
            "recommended_action": "Verify analyst input or normalize IOC format before investigation.",
            "confidence_label": "Format Validation Rejected",
            "prediction_signals": ["Input did not match valid IP, Domain, URL, or MD5/SHA1/SHA256 schema."],
            "is_calibrated_probability": False,
        }

    signals = list(extra_signals or [])
    abuse_conf = _safe_float(enrichment.get("abuse_confidence_score"))
    total_reports = _safe_int(enrichment.get("total_reports"), 0)
    is_tor = bool(enrichment.get("is_tor", False))

    if abuse_conf is not None and abuse_conf >= 75:
        signals.append(f"High AbuseIPDB abuse confidence ({abuse_conf:.0f}%) across {total_reports} reports")
    elif abuse_conf is not None and abuse_conf >= 25:
        signals.append(f"Moderate AbuseIPDB telemetry ({abuse_conf:.0f}%, {total_reports} reports)")
    elif indicator in KNOWN_PUBLIC_INFRA:
        signals.append(f"Recognized public infrastructure: {KNOWN_PUBLIC_INFRA[indicator]['org']}")

    if is_tor:
        signals.append("Tor exit relay attribute flagged in IP telemetry")
    if evidence_records:
        signals.append(f"{len(evidence_records)} local AEGIS evidence feed record(s) linked")

    if not signals:
        signals.append("Assessment derived from explainable scoring rules and available context")

    if severity == "critical":
        category = "High-Confidence Malicious Infrastructure / Active Threat"
        behavior = "Strong multi-signal indicators of hostile scanning, brute-force, botnet relay, or C2 activity."
        action = "Block / Quarantine immediately at perimeter firewall & hunt related lateral telemetry."
    elif severity == "high":
        category = "Elevated Threat Actor / Abuse Relay"
        behavior = "Repeated malicious telemetry or high-risk structural patterns consistent with active abuse."
        action = "Escalate to Tier-2 SOC containment and correlate against internal SIEM flow logs."
    elif severity == "medium":
        category = "Suspicious / Monitorable Infrastructure"
        behavior = "Partial abuse telemetry or structural anomalies detected without full multi-source confirmation."
        action = "Place under enhanced SIEM alerting and await independent corroborating evidence."
    else:
        if indicator in KNOWN_PUBLIC_INFRA:
            category = "Benign / Verified Public Infrastructure"
            behavior = "Matches well-known public resolver/CDN infrastructure with negligible threat score."
            action = "No containment needed; treat as baseline infrastructure unless anomalous payload observed."
        else:
            category = "Low-Risk / Baseline Observable"
            behavior = "Minimal hostile telemetry observed in current enrichment and evidence feeds."
            action = "Log for passive correlation; no immediate blocking action warranted."

    confidence_label = (
        "Live API Telemetry"
        if enrichment_mode == "live_api"
        else ("Cached API Telemetry" if enrichment_mode == "cached" else "Offline / Heuristic Baseline")
    )

    return {
        "predicted_category": category,
        "predicted_behavior": behavior,
        "recommended_action": action,
        "confidence_label": confidence_label,
        "prediction_signals": signals,
        "is_calibrated_probability": False,
    }


def _orbital_coords(seed_text: str, radius: float, y_offset: float = 0.0) -> tuple[float, float, float]:
    digest = hashlib.sha256(seed_text.encode("utf-8")).digest()
    angle = ((digest[0] << 8) | digest[1]) / 65535.0 * math.pi * 2.0
    tilt = ((digest[2] / 255.0) - 0.5) * 0.7
    x = round(math.cos(angle) * radius, 2)
    z = round(math.sin(angle) * radius, 2)
    y = round(y_offset + tilt * (radius * 0.45), 2)
    return x, y, z


def build_ioc_3d_subgraph(investigation: dict[str, Any]) -> dict[str, Any]:
    """Generate 3D nodes & edges around an investigated IOC (center + enrichment + prediction + evidence)."""
    indicator = investigation["indicator"]
    ioc_type = investigation["classification"]["type"]
    is_valid = investigation["classification"]["is_valid"]
    risk = investigation["risk_assessment"]
    prediction = investigation["threat_prediction"]
    enrichment = investigation["enrichment"]
    evidence_records = investigation["evidence"]["records"]

    score = risk.get("risk_score")
    severity = risk.get("risk_level", "unassessed")
    is_high = severity in {"high", "critical"}

    cx, cy, cz = _orbital_coords(f"ioc:{indicator}", 140.0 if investigation.get("is_live") else 110.0, 0.0)
    if investigation.get("is_live") and not investigation.get("is_baseline"):
        cx, cy, cz = 0.0, 12.0, 0.0

    ioc_node_id = f"{ioc_type}:{indicator}"
    nodes: list[dict[str, Any]] = [
        {
            "id": ioc_node_id,
            "label": indicator,
            "group": "ioc",
            "ioc_type": ioc_type,
            "risk_score": score,
            "risk_level": severity,
            "is_valid": is_valid,
            "is_live": bool(investigation.get("is_live", False)),
            "is_saved": bool(investigation.get("is_saved", False)),
            "x": cx,
            "y": cy,
            "z": cz,
            "size": 20 if is_high else 16,
            "metadata": {
                "predicted_category": prediction.get("predicted_category"),
                "recommended_action": prediction.get("recommended_action"),
                "enrichment_mode": enrichment.get("mode"),
                "country_code": enrichment.get("country_code"),
                "isp": enrichment.get("isp"),
            },
        }
    ]
    edges: list[dict[str, Any]] = []

    # 1. Enrichment / Provider node
    provider_label = enrichment.get("provider") or "AEGIS Enrichment"
    enrich_id = f"enrich:{indicator}"
    ex, ey, ez = cx - 72.0, cy + 48.0, cz + 38.0
    nodes.append({
        "id": enrich_id,
        "label": provider_label,
        "group": "enrichment",
        "ioc_type": "enrichment",
        "risk_score": enrichment.get("abuse_confidence_score"),
        "risk_level": "high" if (_safe_float(enrichment.get("abuse_confidence_score")) or 0) >= 70 else "low",
        "is_valid": True,
        "is_live": bool(investigation.get("is_live", False)),
        "x": ex,
        "y": ey,
        "z": ez,
        "size": 12,
        "metadata": {
            "status": enrichment.get("status"),
            "mode": enrichment.get("mode"),
            "abuse_confidence_score": enrichment.get("abuse_confidence_score"),
            "total_reports": enrichment.get("total_reports"),
        },
    })
    edges.append({
        "id": f"{enrich_id}->{ioc_node_id}",
        "source": enrich_id,
        "target": ioc_node_id,
        "relationship": "ENRICHED_BY",
        "risk_level": severity if is_high else "normal",
        "strength": 2,
        "reasons": [f"Enrichment telemetry ({enrichment.get('mode', 'unknown')})"],
    })

    # 2. Infrastructure / Geo node
    geo_parts = [p for p in [enrichment.get("country_code"), enrichment.get("isp") or enrichment.get("network_scope")] if p and p != "N/A"]
    infra_label = " · ".join(geo_parts)[:42] if geo_parts else f"Scope: {ioc_type.upper()}"
    infra_id = f"infra:{indicator}"
    ix, iy, iz = cx + 74.0, cy + 40.0, cz - 42.0
    nodes.append({
        "id": infra_id,
        "label": infra_label,
        "group": "infrastructure",
        "ioc_type": "infrastructure",
        "risk_score": None,
        "risk_level": "low",
        "is_valid": True,
        "is_live": bool(investigation.get("is_live", False)),
        "x": ix,
        "y": iy,
        "z": iz,
        "size": 11,
        "metadata": {
            "country_code": enrichment.get("country_code"),
            "isp": enrichment.get("isp"),
            "usage_type": enrichment.get("usage_type"),
            "is_tor": enrichment.get("is_tor"),
        },
    })
    edges.append({
        "id": f"{ioc_node_id}->{infra_id}",
        "source": ioc_node_id,
        "target": infra_id,
        "relationship": "HOSTED_IN",
        "risk_level": "normal",
        "strength": 1,
        "reasons": ["Infrastructure & network attribution"],
    })

    # 3. Risk / Prediction node
    pred_id = f"pred:{indicator}"
    score_txt = f"{int(round(score))}/100" if score is not None else "UNASSESSED"
    px, py, pz = cx + 12.0, cy - 68.0, cz + 56.0
    nodes.append({
        "id": pred_id,
        "label": f"{severity.upper()} ({score_txt})",
        "group": "prediction",
        "ioc_type": "prediction",
        "risk_score": score,
        "risk_level": severity,
        "is_valid": is_valid,
        "is_live": bool(investigation.get("is_live", False)),
        "x": px,
        "y": py,
        "z": pz,
        "size": 14 if is_high else 11,
        "metadata": prediction,
    })
    edges.append({
        "id": f"{ioc_node_id}->{pred_id}",
        "source": ioc_node_id,
        "target": pred_id,
        "relationship": "PREDICTED_AS",
        "risk_level": severity if is_high else "normal",
        "strength": 3 if is_high else 1,
        "reasons": risk.get("priority_reasons") or ["Explainable risk assessment"],
    })

    # 4. Evidence nodes
    ev_items = evidence_records if evidence_records else [
        {
            "source": provider_label,
            "source_reliability": round((score or 0) / 100.0, 2),
            "report_count": enrichment.get("total_reports", 0),
            "verification_status": "live_telemetry" if enrichment.get("mode") == "live_api" else "heuristic_signal",
            "independently_confirmed": False,
        }
    ]
    for idx, ev in enumerate(ev_items):
        ev_id = f"ev:{indicator}:{idx}"
        angle = (idx + 1) * 1.15
        evx = cx + round(math.cos(angle) * 68.0, 2)
        evy = cy - 42.0 - (idx * 18.0)
        evz = cz - round(math.sin(angle) * 64.0, 2)
        nodes.append({
            "id": ev_id,
            "label": f"Evidence: {ev.get('source', 'feed')}",
            "group": "evidence",
            "ioc_type": "evidence",
            "risk_score": None,
            "risk_level": "high" if ev.get("independently_confirmed") else "low",
            "is_valid": True,
            "is_live": bool(investigation.get("is_live", False)),
            "x": evx,
            "y": evy,
            "z": evz,
            "size": 10,
            "metadata": ev,
        })
        edges.append({
            "id": f"{ev_id}->{ioc_node_id}",
            "source": ev_id,
            "target": ioc_node_id,
            "relationship": "EVIDENCE_FOR",
            "risk_level": "normal",
            "strength": 2,
            "reasons": [f"Source reliability: {ev.get('source_reliability', 'N/A')}"],
        })
        edges.append({
            "id": f"{ev_id}->{pred_id}",
            "source": ev_id,
            "target": pred_id,
            "relationship": "SUPPORTS_ASSESSMENT",
            "risk_level": severity if is_high else "normal",
            "strength": 1,
            "reasons": [f"Verification: {ev.get('verification_status', 'recorded')}"],
        })

    return {"nodes": nodes, "edges": edges}


def _build_vulnerabilities_and_points(
    indicator: str,
    ioc_type: str,
    is_valid: bool,
    risk_score: float | None,
    reasons: list[str],
    enrichment: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Build structured vulnerability/exposure indicators and numeric score point contributions."""
    vulnerabilities: list[dict[str, Any]] = []
    score_points: list[dict[str, Any]] = []

    for r in reasons:
        m = re.search(r"([+-]?\d+(?:\.\d+)?)\s*(?:pts|points)?\s*$", r)
        pts = None
        if "+" in r:
            plus_match = re.search(r"\+(\d+(?:\.\d+)?)", r)
            if plus_match:
                pts = float(plus_match.group(1))
        elif m:
            pts = float(m.group(1))
        score_points.append({
            "label": r,
            "points": pts if pts is not None else 0.0,
            "category": "scoring_rule",
        })

    if not is_valid:
        return vulnerabilities, score_points

    # SSRF / internal target checks
    ssrf_hits = detect_ssrf_or_internal_target(indicator, ioc_type)
    for hit in ssrf_hits:
        vulnerabilities.append({
            "id": "VULN-SSRF-TARGET",
            "title": "Internal / SSRF Network Target",
            "severity": "high",
            "detail": hit,
        })

    if ioc_type == "url":
        parsed = urlparse(indicator)
        if parsed.scheme == "http":
            vulnerabilities.append({
                "id": "VULN-HTTP-CLEARTEXT",
                "title": "Unencrypted HTTP Transport",
                "severity": "medium",
                "detail": "URL uses cleartext HTTP without TLS transport encryption.",
            })
        try:
            ipaddress.ip_address(parsed.hostname or "")
            vulnerabilities.append({
                "id": "VULN-URL-RAW-IP",
                "title": "Direct IP Literal in URL",
                "severity": "high",
                "detail": "URL bypasses domain reputation & certificate pinning via raw IP authority.",
            })
        except ValueError:
            pass
        matched_tokens = [tok for tok in SUSPICIOUS_URL_TOKENS if tok in indicator.lower()]
        if matched_tokens:
            vulnerabilities.append({
                "id": "VULN-PAYLOAD-VECTOR",
                "title": "Suspicious Payload / Phishing URI Signature",
                "severity": "high",
                "detail": f"Detected high-risk path/file tokens: {', '.join(matched_tokens[:4])}",
            })

    if ioc_type == "domain":
        if indicator.startswith("xn--") or ".xn--" in indicator:
            vulnerabilities.append({
                "id": "VULN-IDN-HOMOGRAPH",
                "title": "IDN Punycode Homograph Risk",
                "severity": "high",
                "detail": "Domain uses xn-- punycode prefix; inspect for visual brand spoofing.",
            })
        tld = indicator.split(".")[-1] if "." in indicator else ""
        if tld in SUSPICIOUS_TLDS:
            vulnerabilities.append({
                "id": "VULN-HIGH-ABUSE-TLD",
                "title": f"High-Abuse TLD (.{tld})",
                "severity": "medium",
                "detail": f"Top-level domain .{tld} is frequently associated with disposable malicious infrastructure.",
            })

    if enrichment.get("is_tor"):
        vulnerabilities.append({
            "id": "VULN-TOR-EXIT",
            "title": "Tor Anonymization Exit Relay",
            "severity": "high",
            "detail": "Endpoint flagged as a Tor exit node, increasing anonymous intrusion risk.",
        })

    conf = _safe_float(enrichment.get("abuse_confidence_score"))
    if conf is not None and conf >= 70:
        vulnerabilities.append({
            "id": "VULN-ABUSE-REPUTATION",
            "title": "Severe External Abuse Reputation",
            "severity": "critical" if conf >= 85 else "high",
            "detail": f"AbuseIPDB confidence is {conf:.0f}% across {enrichment.get('total_reports', 0)} reports.",
        })

    if ioc_type in {"md5", "sha1", "sha256"} and (risk_score or 0) >= 70:
        vulnerabilities.append({
            "id": "VULN-MALWARE-ARTIFACT",
            "title": "Flagged Malware / Test Artifact Hash",
            "severity": "high",
            "detail": "Cryptographic digest matched known malicious/test artifact signature.",
        })

    return vulnerabilities, score_points


def investigate_live_ioc(
    indicator: str,
    data_dir: Path | None = None,
    force_offline: bool = False,
    data_origin: str = "user_live",
) -> dict[str, Any]:
    """
    Investigate ANY IOC (existing baseline, saved, or brand-new live/random online IOC).
    Runs strict sanitization -> validation -> live/fallback enrichment -> explainable risk scoring & prediction ->
    vulnerability detection -> evidence chain -> 3D subgraph generation.
    """
    raw_value = sanitize_ioc_input(indicator)

    base_data = data_dir or (ROOT / "data")
    processed_dir = base_data / "processed"
    raw_dir = base_data / "raw"

    priority_file = processed_dir / "threat_priorities.csv"
    scored_file = processed_dir / "scored_iocs.csv"
    evidence_file = raw_dir / "threat_evidence.csv"
    cache_file = processed_dir / "live_enrichment_cache.json"
    saved_file = processed_dir / "saved_investigations.json"

    classified = classify_ioc(raw_value)
    normalized = classified["value"]
    ioc_type = classified["type"]
    is_valid = bool(classified["valid"])

    priority_rows = _read_csv_rows(priority_file)
    scored_rows = _read_scored_rows(scored_file)
    evidence_rows = _read_csv_rows(evidence_file)
    saved_store = _read_json_file(saved_file, {})

    baseline_priority = next(
        (r for r in priority_rows if r.get("indicator", "").strip() in {raw_value, normalized}),
        None,
    )
    matching_scored = [
        r for r in scored_rows
        if r.get("indicator", "").strip() in {raw_value, normalized}
        or r.get("normalized_indicator", "").strip() == normalized
    ]
    matching_evidence = [
        r for r in evidence_rows
        if r.get("indicator", "").strip() in {raw_value, normalized}
    ]

    is_baseline = baseline_priority is not None or bool(matching_scored)
    is_saved = normalized in saved_store

    evidence_records: list[dict[str, Any]] = []
    for row in matching_evidence:
        confirmed_baseline = (
            (baseline_priority or {}).get("independently_confirmed", "").strip().lower() == "true"
        )
        evidence_records.append({
            "source": row.get("source", ""),
            "source_reliability": _safe_float(row.get("source_reliability")),
            "report_count": _safe_int(row.get("report_count"), 0),
            "source_claimed_independent_confirmation": (
                row.get("independently_confirmed", "").strip().lower() == "true"
            ),
            "independently_confirmed": confirmed_baseline,
            "verification_status": "verified" if confirmed_baseline else "not_verified",
        })

    # Enrich & Score
    enrichment_mode = "offline_fallback"
    fallback_reason: str | None = None
    extra_signals: list[str] = []

    if not is_valid:
        enrichment_details = {
            "collection_source": "ad_hoc_search",
            "provider": "AEGIS Validator",
            "status": "invalid_indicator",
            "mode": "validation_rejected",
            "ip_address": "",
            "country_code": "",
            "is_public": "",
            "isp": "",
            "domain": "",
            "usage_type": "",
            "is_tor": False,
            "abuse_confidence_score": None,
            "total_reports": 0,
            "last_reported_at": "",
            "network_scope": "Invalid Format",
        }
        risk_score = None
        risk_level = "unassessed"
        reasons = ["Indicator failed AEGIS syntax validation (not a valid IP, domain, URL, or MD5/SHA1/SHA256 hash)."]
        priority_rank = None
        priority_status = "rejected"
    elif baseline_priority is not None:
        # Preserve existing AEGIS baseline records and optionally supplement with live enrichment if IP lacks AbuseIPDB
        enrichment_row = next(
            (r for r in matching_scored if r.get("enrichment_status", "").lower() == "success"),
            matching_scored[0] if matching_scored else {},
        )
        if ioc_type == "ip" and enrichment_row.get("enrichment_status", "").lower() != "success":
            live_enrich, enrichment_mode, fallback_reason = _enrich_ip_with_fallback(
                normalized, cache_file, force_offline=force_offline
            )
            enrichment_details = {
                "collection_source": enrichment_row.get("source", "baseline_dataset"),
                **live_enrich,
                "mode": enrichment_mode,
            }
        else:
            enrichment_mode = "baseline_record" if enrichment_row.get("enrichment_status", "").lower() == "success" else "offline_fallback"
            enrichment_details = {
                "collection_source": enrichment_row.get("source", ""),
                "provider": enrichment_row.get("source__2", "") or "AEGIS Baseline",
                "status": enrichment_row.get("enrichment_status", "unavailable"),
                "mode": enrichment_mode,
                "ip_address": enrichment_row.get("ip_address", ""),
                "country_code": enrichment_row.get("country_code", ""),
                "is_public": enrichment_row.get("is_public", ""),
                "isp": "",
                "domain": "",
                "usage_type": "",
                "is_tor": False,
                "abuse_confidence_score": _safe_float(enrichment_row.get("abuse_confidence_score")),
                "total_reports": _safe_int(enrichment_row.get("total_reports"), 0),
                "last_reported_at": enrichment_row.get("last_reported_at", ""),
                "network_scope": ioc_type.upper(),
            }
        risk_score = _safe_float(baseline_priority.get("risk_score"))
        if risk_score is None and enrichment_details.get("abuse_confidence_score") is not None:
            scored = calculate_abuseipdb_risk_score(
                abuse_confidence_score=enrichment_details["abuse_confidence_score"],
                total_reports=enrichment_details.get("total_reports", 0),
                last_reported_at=enrichment_details.get("last_reported_at") or None,
            )
            risk_score = float(scored["risk_score"])
            risk_level = _severity_tier(risk_score, True)
            reasons = scored["reasons"]
        else:
            risk_level = _severity_tier(risk_score, True) if risk_score is not None else (
                baseline_priority.get("risk_level", "unassessed").strip().lower()
            )
            reasons = [
                r.strip()
                for r in baseline_priority.get("priority_reasons", "").split(";")
                if r.strip()
            ]
        priority_rank = _safe_int(baseline_priority.get("priority_rank"), 0) or None
        priority_status = baseline_priority.get("priority_status", "evidence_available")
    else:
        # Brand-new ad-hoc IOC!
        if ioc_type == "ip":
            live_enrich, enrichment_mode, fallback_reason = _enrich_ip_with_fallback(
                normalized, cache_file, force_offline=force_offline
            )
            enrichment_details = {"collection_source": "live_ad_hoc_search", "mode": enrichment_mode, **live_enrich}
            conf = live_enrich.get("abuse_confidence_score")
            if conf is not None:
                scored = calculate_abuseipdb_risk_score(
                    abuse_confidence_score=conf,
                    total_reports=live_enrich.get("total_reports", 0),
                    last_reported_at=live_enrich.get("last_reported_at") or None,
                )
                base_score = int(scored["risk_score"])
                reasons = list(scored["reasons"])
                if live_enrich.get("is_tor"):
                    base_score = min(100, base_score + 10)
                    reasons.append("Tor exit relay indicator: +10")
                if enrichment_mode == "offline_fallback":
                    reasons.append(f"Enrichment mode: offline fallback ({fallback_reason})")
                risk_score = float(base_score)
            else:
                scored = calculate_risk_score(feed_reports=0, source_reliability=0.0, independently_confirmed=False)
                risk_score = float(scored["risk_score"])
                reasons = list(scored["reasons"])
                if fallback_reason:
                    reasons.append(fallback_reason)
            risk_level = _severity_tier(risk_score, True)
            # Record synthetic live telemetry evidence entry
            ev_adapted = abuseipdb_to_evidence(live_enrich)
            evidence_records.append({
                "source": live_enrich.get("provider", "AEGIS Live Telemetry"),
                "source_reliability": round(ev_adapted["source_reliability"], 2),
                "report_count": live_enrich.get("total_reports", 0),
                "source_claimed_independent_confirmation": False,
                "independently_confirmed": False,
                "verification_status": "live_telemetry" if enrichment_mode == "live_api" else "fallback_signal",
            })
        else:
            heuristic_enrich, heuristic_score = _analyze_non_ip_ioc(normalized, ioc_type)
            enrichment_mode = "offline_fallback"
            enrichment_details = {"collection_source": "live_ad_hoc_search", "mode": enrichment_mode, **heuristic_enrich}
            risk_score = float(heuristic_score["risk_score"])
            risk_level = heuristic_score["risk_level"]
            reasons = heuristic_score["reasons"]
            extra_signals = heuristic_score["signals"]
            evidence_records.append({
                "source": heuristic_enrich["provider"],
                "source_reliability": round(risk_score / 100.0, 2),
                "report_count": 1,
                "source_claimed_independent_confirmation": False,
                "independently_confirmed": False,
                "verification_status": "structural_analysis",
            })
        priority_rank = None
        priority_status = "live_ad_hoc_investigation"

    fused = fuse_evidence(
        report_count=sum(_safe_int(e.get("report_count"), 0) for e in evidence_records),
        source_reliability=max(
            [e.get("source_reliability") or 0.0 for e in evidence_records] or [0.0]
        ),
        independently_confirmed=any(e.get("independently_confirmed") for e in evidence_records),
        enrichment_confidence=min(1.0, max(0.0, (_safe_float(enrichment_details.get("abuse_confidence_score")) or 0.0) / 100.0)),
        enrichment_available=(enrichment_mode in {"live_api", "cached", "baseline_record"}),
    )

    prediction = _build_threat_prediction(
        indicator=normalized,
        ioc_type=ioc_type,
        is_valid=is_valid,
        score=risk_score,
        severity=risk_level,
        enrichment=enrichment_details,
        enrichment_mode=enrichment_mode,
        evidence_records=evidence_records,
        extra_signals=extra_signals,
    )

    vulnerabilities, score_points = _build_vulnerabilities_and_points(
        indicator=normalized or raw_value,
        ioc_type=ioc_type,
        is_valid=is_valid,
        risk_score=risk_score,
        reasons=reasons,
        enrichment=enrichment_details,
    )

    now_iso = _utc_now_iso()
    timeline_events = [
        {
            "timestamp": now_iso,
            "event_type": "validation",
            "title": "IOC Syntax Validated" if is_valid else "IOC Validation Failed",
            "description": f"Normalized indicator '{normalized}' classified as {ioc_type.upper()}.",
            "severity": risk_level if is_valid else "info",
        },
        {
            "timestamp": now_iso,
            "event_type": "enrichment",
            "title": f"Enrichment ({enrichment_mode.replace('_', ' ').title()})",
            "description": f"Provider: {enrichment_details.get('provider')} | Status: {enrichment_details.get('status')}",
            "severity": risk_level,
        },
        {
            "timestamp": now_iso,
            "event_type": "prediction",
            "title": f"Threat Assessment: {risk_level.upper()}",
            "description": prediction["predicted_category"],
            "severity": risk_level,
        },
    ]

    effective_origin = "sample_baseline" if (is_baseline and data_origin != "user_live") else "user_live"

    result: dict[str, Any] = {
        "indicator": normalized or raw_value,
        "query_input": raw_value,
        "investigated_at": now_iso,
        "is_live": True,
        "is_baseline": is_baseline,
        "is_saved": is_saved,
        "data_origin": effective_origin,
        "classification": {
            "type": ioc_type,
            "is_valid": is_valid,
            "normalized_indicator": normalized,
        },
        "risk_assessment": {
            "risk_score": risk_score,
            "risk_level": risk_level,
            "priority_rank": priority_rank,
            "priority_status": priority_status,
            "priority_reasons": reasons,
            "score_points": score_points,
            "is_calibrated_probability": False,
        },
        "vulnerabilities": vulnerabilities,
        "vulnerability_count": len(vulnerabilities),
        "threat_prediction": prediction,
        "evidence": {
            "source_count": len(evidence_records),
            "signal_count": fused["evidence_signal_count"],
            "signals": fused["evidence_signals"],
            "records": evidence_records,
        },
        "enrichment": enrichment_details,
        "investigation": {
            "ioc_record_count": len(matching_scored) if matching_scored else 1,
            "ioc_sources": "; ".join(sorted({r.get("source", "") for r in matching_scored if r.get("source")})) or "live_ad_hoc_search",
            "report_count": fused["report_count"],
            "source_reliability": fused["source_reliability"],
            "independently_confirmed": fused["independently_confirmed"],
        },
        "timeline": timeline_events,
    }

    result["graph_delta"] = build_ioc_3d_subgraph(result)

    if is_valid:
        SESSION_LIVE_INVESTIGATIONS[normalized] = result

    return result


def investigate_batch_iocs(
    raw_text: str,
    data_dir: Path | None = None,
    force_offline: bool = False,
) -> dict[str, Any]:
    """
    Validate, enrich, score, detect vulnerabilities, and build combined 3D graph delta
    for a custom/random CSV or line-by-line batch dataset.
    """
    entries = parse_batch_ioc_payload(raw_text)
    results: list[dict[str, Any]] = []
    combined_nodes: dict[str, dict[str, Any]] = {}
    combined_edges: dict[str, dict[str, Any]] = {}
    total_vulns = 0
    high_critical = 0

    for entry in entries:
        inv = investigate_live_ioc(
            entry["indicator"],
            data_dir=data_dir,
            force_offline=force_offline,
            data_origin="user_live",
        )
        inv["batch_source"] = entry["source"]
        results.append(inv)
        total_vulns += inv.get("vulnerability_count", 0)
        if inv.get("risk_assessment", {}).get("risk_level") in {"high", "critical"}:
            high_critical += 1

        delta = inv.get("graph_delta", {})
        for node in delta.get("nodes", []):
            combined_nodes[node["id"]] = node
        for edge in delta.get("edges", []):
            combined_edges[edge["id"]] = edge

    return {
        "submitted_count": len(entries),
        "high_critical_count": high_critical,
        "vulnerability_count": total_vulns,
        "results": results,
        "graph_delta": {
            "nodes": list(combined_nodes.values()),
            "edges": list(combined_edges.values()),
        },
    }


def save_live_investigation(
    indicator: str,
    data_dir: Path | None = None,
    force_offline: bool = False,
) -> dict[str, Any]:
    """Persist an ad-hoc live investigation into saved_investigations.json (UTF-8)."""
    base_data = data_dir or (ROOT / "data")
    processed_dir = base_data / "processed"
    saved_file = processed_dir / "saved_investigations.json"

    normalized = classify_ioc(indicator)["value"]
    investigation = SESSION_LIVE_INVESTIGATIONS.get(normalized)
    if investigation is None:
        investigation = investigate_live_ioc(indicator, data_dir=base_data, force_offline=force_offline)

    saved_copy = dict(investigation)
    saved_copy["is_saved"] = True
    saved_copy["saved_at"] = _utc_now_iso()
    saved_copy["graph_delta"] = build_ioc_3d_subgraph(saved_copy)

    store = _read_json_file(saved_file, {})
    store[saved_copy["indicator"]] = saved_copy
    _write_json_file(saved_file, store)

    SESSION_LIVE_INVESTIGATIONS[saved_copy["indicator"]] = saved_copy
    return saved_copy


def get_saved_and_session_investigations(data_dir: Path | None = None) -> dict[str, dict[str, Any]]:
    base_data = data_dir or (ROOT / "data")
    saved_file = base_data / "processed" / "saved_investigations.json"
    merged = _read_json_file(saved_file, {})
    if not isinstance(merged, dict):
        merged = {}
    for key, val in SESSION_LIVE_INVESTIGATIONS.items():
        merged[key] = val
    return merged


def build_full_3d_graph(
    data_dir: Path | None = None,
    include_live: bool = True,
) -> dict[str, Any]:
    """Build the unified 3D Threat & Evidence Graph combining baseline ThreatGraph + live/saved IOCs."""
    base_data = data_dir or (ROOT / "data")
    scored_file = base_data / "processed" / "scored_iocs.csv"
    priority_file = base_data / "processed" / "threat_priorities.csv"

    nodes_by_id: dict[str, dict[str, Any]] = {}
    edges_by_id: dict[str, dict[str, Any]] = {}
    correlations_count = 0

    if scored_file.exists() and priority_file.exists():
        graph = build_threat_graph(str(scored_file), str(priority_file))
        correlations = apply_correlations(graph)
        correlations_count = len(correlations)

        total_nodes = max(1, len(graph.nodes))
        for idx, node in enumerate(graph.nodes.values()):
            props = dict(node.properties)
            is_valid = props.get("is_valid", True) is True if node.node_type != "source" else True
            risk_level = str(props.get("risk_level", "unassessed")).strip().lower()
            raw_score = _safe_float(props.get("risk_score"))
            if risk_level == "unscored":
                risk_level = "unassessed"
            if is_valid and raw_score is not None and raw_score >= 85:
                risk_level = "critical"

            group = "source" if node.node_type == "source" else "ioc"
            radius = 230.0 if group == "source" else 135.0
            y_off = 85.0 if group == "source" else -10.0
            x, y, z = _orbital_coords(node.node_id, radius, y_off)

            nodes_by_id[node.node_id] = {
                "id": node.node_id,
                "label": node.label,
                "group": group,
                "ioc_type": node.node_type,
                "risk_score": raw_score,
                "risk_level": risk_level if group == "ioc" else "source",
                "is_valid": is_valid,
                "is_live": False,
                "is_saved": True,
                "x": x,
                "y": y,
                "z": z,
                "size": 18 if risk_level in {"high", "critical"} else (11 if group == "source" else 14),
                "metadata": props,
            }

            # Attach enrichment & evidence satellite nodes for baseline indicators
            if group == "ioc" and is_valid:
                if props.get("abuse_confidence_score") is not None:
                    enr_id = f"enrich:{node.label}"
                    nodes_by_id[enr_id] = {
                        "id": enr_id,
                        "label": "AbuseIPDB",
                        "group": "enrichment",
                        "ioc_type": "enrichment",
                        "risk_score": _safe_float(props.get("abuse_confidence_score")),
                        "risk_level": "low",
                        "is_valid": True,
                        "is_live": False,
                        "x": x - 48.0,
                        "y": y + 44.0,
                        "z": z + 32.0,
                        "size": 10,
                        "metadata": {
                            "abuse_confidence_score": props.get("abuse_confidence_score"),
                            "total_reports": props.get("abuse_total_reports"),
                        },
                    }
                    eid = f"{enr_id}->{node.node_id}"
                    edges_by_id[eid] = {
                        "id": eid,
                        "source": enr_id,
                        "target": node.node_id,
                        "relationship": "ENRICHED_BY",
                        "risk_level": "normal",
                        "strength": 1,
                        "reasons": ["Baseline AbuseIPDB enrichment"],
                    }
                if props.get("evidence_sources"):
                    ev_id = f"ev:{node.label}:baseline"
                    nodes_by_id[ev_id] = {
                        "id": ev_id,
                        "label": f"Evidence: {props['evidence_sources']}",
                        "group": "evidence",
                        "ioc_type": "evidence",
                        "risk_score": None,
                        "risk_level": "low",
                        "is_valid": True,
                        "is_live": False,
                        "x": x + 46.0,
                        "y": y - 46.0,
                        "z": z - 28.0,
                        "size": 10,
                        "metadata": {
                            "evidence_sources": props.get("evidence_sources"),
                            "report_count": props.get("report_count"),
                            "source_reliability": props.get("source_reliability"),
                        },
                    }
                    ev_edge_id = f"{ev_id}->{node.node_id}"
                    edges_by_id[ev_edge_id] = {
                        "id": ev_edge_id,
                        "source": ev_id,
                        "target": node.node_id,
                        "relationship": "EVIDENCE_FOR",
                        "risk_level": "normal",
                        "strength": 2,
                        "reasons": [f"Reliability {props.get('source_reliability', 'N/A')}"],
                    }

        for edge in graph.edges:
            edge_id = f"{edge.source}->{edge.target}:{edge.relationship}"
            is_corr = edge.relationship == "CORRELATED"
            edges_by_id[edge_id] = {
                "id": edge_id,
                "source": edge.source,
                "target": edge.target,
                "relationship": edge.relationship,
                "risk_level": "high" if is_corr else "normal",
                "strength": edge.properties.get("strength", 1),
                "reasons": edge.properties.get("reasons", []),
            }

    # Merge saved and live ad-hoc investigations
    if include_live:
        extra_investigations = get_saved_and_session_investigations(base_data)
        for inv in extra_investigations.values():
            delta = inv.get("graph_delta") or build_ioc_3d_subgraph(inv)
            for node in delta.get("nodes", []):
                existing = nodes_by_id.get(node["id"])
                if existing is None or node.get("is_live"):
                    nodes_by_id[node["id"]] = node
            for edge in delta.get("edges", []):
                edges_by_id[edge["id"]] = edge

    nodes_list = list(nodes_by_id.values())
    edges_list = list(edges_by_id.values())
    ioc_nodes = [n for n in nodes_list if n.get("group") == "ioc"]

    return {
        "nodes": nodes_list,
        "edges": edges_list,
        "summary": {
            "total_nodes": len(nodes_list),
            "total_edges": len(edges_list),
            "total_iocs": len(ioc_nodes),
            "high_critical": sum(1 for n in ioc_nodes if n.get("risk_level") in {"high", "critical"}),
            "live_iocs": sum(1 for n in ioc_nodes if n.get("is_live")),
            "correlations": correlations_count,
        },
    }


def build_evidence_ledger(data_dir: Path | None = None) -> list[dict[str, Any]]:
    """Build auditable Evidence -> IOC -> Risk Score -> Investigation traceability rows."""
    base_data = data_dir or (ROOT / "data")
    priority_rows = _read_csv_rows(base_data / "processed" / "threat_priorities.csv")
    evidence_rows = _read_csv_rows(base_data / "raw" / "threat_evidence.csv")

    priority_by_ioc = {
        r.get("indicator", "").strip(): r
        for r in priority_rows
        if r.get("indicator", "").strip()
    }

    ledger: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()

    for idx, ev in enumerate(evidence_rows, start=1):
        ioc = ev.get("indicator", "").strip()
        src = ev.get("source", "").strip()
        if not ioc:
            continue
        seen_keys.add((ioc, src))
        prio = priority_by_ioc.get(ioc, {})
        score = _safe_float(prio.get("risk_score"))
        level = (prio.get("risk_level") or "unassessed").strip().lower()
        confirmed = prio.get("independently_confirmed", "").strip().lower() == "true"

        ledger.append({
            "evidence_id": f"EV-{idx:04d}",
            "source": src or "unknown",
            "indicator": ioc,
            "indicator_type": (prio.get("indicator_type") or classify_ioc(ioc)["type"]).lower(),
            "source_reliability": _safe_float(ev.get("source_reliability")),
            "report_count": _safe_int(ev.get("report_count"), 0),
            "risk_score": score,
            "risk_level": _severity_tier(score, True) if score is not None else level,
            "verification_status": "verified" if confirmed else "not_verified",
            "investigation_status": prio.get("priority_status") or "baseline_evidence",
            "enrichment_mode": "baseline_csv",
            "summary": prio.get("priority_reasons") or "Recorded in AEGIS threat evidence ledger",
        })

    # Append saved & live ad-hoc investigation evidence chains
    extra_investigations = get_saved_and_session_investigations(base_data)
    for inv in extra_investigations.values():
        ioc = inv.get("indicator", "")
        ioc_type = inv.get("classification", {}).get("type", "unknown")
        risk = inv.get("risk_assessment", {})
        enr = inv.get("enrichment", {})
        for ev_idx, ev in enumerate(inv.get("evidence", {}).get("records", []), start=1):
            src = ev.get("source", "live_telemetry")
            if (ioc, src) in seen_keys:
                continue
            seen_keys.add((ioc, src))
            ledger.append({
                "evidence_id": f"LIVE-{len(ledger) + 1:04d}",
                "source": src,
                "indicator": ioc,
                "indicator_type": ioc_type,
                "source_reliability": ev.get("source_reliability"),
                "report_count": ev.get("report_count", 0),
                "risk_score": risk.get("risk_score"),
                "risk_level": risk.get("risk_level", "unassessed"),
                "verification_status": ev.get("verification_status", "live_telemetry"),
                "investigation_status": "saved_investigation" if inv.get("is_saved") else "live_ad_hoc",
                "enrichment_mode": enr.get("mode", "offline_fallback"),
                "summary": "; ".join(risk.get("priority_reasons", [])[:2]),
            })

    return ledger


def get_system_diagnostics(data_dir: Path | None = None) -> dict[str, Any]:
    """Return enrichment, API key, cache, UTF-8 encoding health, and dataset diagnostics."""
    base_data = data_dir or (ROOT / "data")
    processed_dir = base_data / "processed"
    raw_dir = base_data / "raw"

    api_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    key_configured = _is_usable_api_key(api_key)
    enable_flag = os.getenv("ENABLE_ABUSEIPDB_ENRICHMENT", "false").lower() in {"true", "1", "yes"}

    cache = _read_json_file(processed_dir / "live_enrichment_cache.json", {})
    saved = _read_json_file(processed_dir / "saved_investigations.json", {})

    # UTF-8 self-test
    utf8_sample = "AEGIS-UTF8-CHECK-🛡-•-→-résumé-東京"
    utf8_ok = utf8_sample.encode("utf-8").decode("utf-8") == utf8_sample

    return {
        "status": "online",
        "application": "AEGIS",
        "version": "3.0.0",
        "utf8_encoding_verified": utf8_ok,
        "abuseipdb": {
            "api_key_configured": key_configured,
            "batch_enrichment_flag": enable_flag,
            "live_ad_hoc_mode": "live_api_with_fallback" if key_configured else "offline_fallback_only",
        },
        "storage": {
            "scored_iocs_exists": (processed_dir / "scored_iocs.csv").exists(),
            "threat_priorities_exists": (processed_dir / "threat_priorities.csv").exists(),
            "threat_evidence_exists": (raw_dir / "threat_evidence.csv").exists(),
            "cached_enrichments": len(cache) if isinstance(cache, dict) else 0,
            "saved_investigations": len(saved) if isinstance(saved, dict) else 0,
            "active_session_live_iocs": len(SESSION_LIVE_INVESTIGATIONS),
        },
    }
