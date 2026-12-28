from __future__ import annotations

import csv
import io
import ipaddress
import re
import time
from collections import defaultdict, deque
from typing import Any
from urllib.parse import urlparse


MAX_SINGLE_IOC_LEN = 1024
MAX_BATCH_TEXT_BYTES = 100_000
MAX_BATCH_ITEMS = 50

INJECTION_PATTERNS = [
    re.compile(r"<\s*script", re.IGNORECASE),
    re.compile(r"</\s*script", re.IGNORECASE),
    re.compile(r"javascript\s*:", re.IGNORECASE),
    re.compile(r"vbscript\s*:", re.IGNORECASE),
    re.compile(r"data\s*:\s*text/html", re.IGNORECASE),
    re.compile(r"on(?:error|load|click|mouseover|focus)\s*=", re.IGNORECASE),
    re.compile(r"<\s*(?:svg|iframe|object|embed|img)\b", re.IGNORECASE),
    re.compile(r"(?:\bunion\b\s+\bselect\b|\bdrop\b\s+\btable\b|;\s*--)", re.IGNORECASE),
    re.compile(r"(?:\{\{.*\}\}|\$\{.*\})"),
]

BLOCKED_SSRF_HOSTS = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata",
    "169.254.169.254",
    "100.100.100.200",
}

CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class SecurityValidationError(ValueError):
    """Raised when user input violates AEGIS security sanitization rules."""


def sanitize_ioc_input(raw_value: str) -> str:
    """
    Strictly sanitize a single IOC input string.
    Blocks control bytes, oversized payloads, and XSS/SQL/template injection patterns.
    """
    if not isinstance(raw_value, str):
        raise SecurityValidationError("IOC input must be a string.")

    if CONTROL_CHARS_RE.search(raw_value):
        raise SecurityValidationError("Input contains illegal control characters.")

    cleaned = raw_value.strip()
    if not cleaned:
        raise SecurityValidationError("IOC indicator cannot be empty.")

    if len(cleaned) > MAX_SINGLE_IOC_LEN:
        raise SecurityValidationError(
            f"IOC input exceeds maximum length ({MAX_SINGLE_IOC_LEN} characters)."
        )

    for pattern in INJECTION_PATTERNS:
        if pattern.search(cleaned):
            raise SecurityValidationError(
                "Input blocked by AEGIS security policy (potential XSS or injection payload)."
            )

    # Reject dangerous non-HTTP schemes immediately
    lowered = cleaned.lower()
    for bad_scheme in ("file://", "ftp://", "gopher://", "dict://", "ldap://", "php://"):
        if lowered.startswith(bad_scheme):
            raise SecurityValidationError(
                f"Unsupported or unsafe URI scheme blocked ({bad_scheme.rstrip(':/')})."
            )

    return cleaned


def detect_ssrf_or_internal_target(indicator: str, ioc_type: str) -> list[str]:
    """
    Detect whether an IP or URL targets loopback, link-local, metadata, or private ranges.
    AEGIS never fetches user-submitted URLs, and flags internal/SSRF targets as security findings.
    """
    findings: list[str] = []
    candidate_host = indicator

    if ioc_type == "url":
        try:
            parsed = urlparse(indicator)
            candidate_host = (parsed.hostname or "").strip().lower()
        except ValueError:
            return ["Malformed URL authority"]
    else:
        candidate_host = indicator.strip().lower()

    if candidate_host in BLOCKED_SSRF_HOSTS:
        findings.append(f"SSRF / internal host target detected ({candidate_host})")
        return findings

    try:
        addr = ipaddress.ip_address(candidate_host)
        if addr.is_loopback:
            findings.append("Loopback address target (127.0.0.0/8 or ::1) — external lookup blocked")
        elif addr.is_link_local:
            findings.append("Link-local / cloud metadata range (169.254.0.0/16) — SSRF guard triggered")
        elif addr.is_private:
            findings.append("Private RFC1918 / internal network address — external lookup skipped")
        elif addr.is_multicast or addr.is_reserved:
            findings.append("Reserved / multicast IP space — external lookup skipped")
    except ValueError:
        if candidate_host.endswith(".local") or candidate_host.endswith(".internal"):
            findings.append(f"Internal hostname suffix detected ({candidate_host})")

    return findings


def neutralize_csv_cell(value: str) -> str:
    """Prevent CSV formula injection when exporting or displaying spreadsheet cells."""
    text = str(value or "")
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def parse_batch_ioc_payload(raw_text: str) -> list[dict[str, str]]:
    """
    Safely parse line-by-line or CSV-formatted batch IOC input.
    Returns list of {"indicator": ..., "source": ...} sanitized entries.
    """
    if not isinstance(raw_text, str):
        raise SecurityValidationError("Batch dataset payload must be text.")

    encoded_size = len(raw_text.encode("utf-8", errors="ignore"))
    if encoded_size > MAX_BATCH_TEXT_BYTES:
        raise SecurityValidationError(
            f"Batch dataset exceeds {MAX_BATCH_TEXT_BYTES // 1000}KB safety limit."
        )

    lines = [ln.strip() for ln in raw_text.splitlines() if ln.strip()]
    if not lines:
        raise SecurityValidationError("Batch dataset is empty.")

    entries: list[dict[str, str]] = []
    seen: set[str] = set()

    # Check if headered CSV (contains 'indicator' column)
    first_lower = lines[0].lower()
    if "," in lines[0] and "indicator" in first_lower:
        reader = csv.DictReader(io.StringIO("\n".join(lines)))
        field_map = {k.strip().lower(): k for k in (reader.fieldnames or []) if k}
        ind_key = field_map.get("indicator")
        src_key = field_map.get("source")
        if not ind_key:
            raise SecurityValidationError("CSV header must include an 'indicator' column.")
        for row in reader:
            raw_ind = (row.get(ind_key) or "").strip()
            if not raw_ind:
                continue
            clean_ind = sanitize_ioc_input(raw_ind)
            raw_src = (row.get(src_key) or "user_batch_csv").strip() if src_key else "user_batch_csv"
            clean_src = CONTROL_CHARS_RE.sub("", raw_src)[:64] or "user_batch_csv"
            if clean_ind not in seen:
                seen.add(clean_ind)
                entries.append({"indicator": clean_ind, "source": clean_src})
            if len(entries) >= MAX_BATCH_ITEMS:
                break
        return entries

    # Otherwise parse line-by-line or simple "indicator,source" rows
    for line in lines:
        if line.startswith("#"):
            continue
        if "," in line:
            parts = [p.strip() for p in line.split(",", 1)]
            raw_ind = parts[0]
            raw_src = parts[1] if len(parts) > 1 and parts[1] else "user_batch_upload"
        else:
            raw_ind = line
            raw_src = "user_batch_upload"

        if raw_ind.lower() in {"indicator", "ioc", "ip", "url"}:
            continue

        clean_ind = sanitize_ioc_input(raw_ind)
        clean_src = CONTROL_CHARS_RE.sub("", raw_src)[:64] or "user_batch_upload"
        if clean_ind not in seen:
            seen.add(clean_ind)
            entries.append({"indicator": clean_ind, "source": clean_src})
        if len(entries) >= MAX_BATCH_ITEMS:
            break

    if not entries:
        raise SecurityValidationError("No valid IOC entries found in batch dataset.")

    return entries


class SlidingWindowRateLimiter:
    """Thread-safe-enough single-process sliding-window rate limiter per client IP."""

    def __init__(self, max_requests: int = 60, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def check_and_record(self, client_key: str) -> tuple[bool, int]:
        now = time.monotonic()
        bucket = self._hits[client_key]
        cutoff = now - self.window_seconds
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) >= self.max_requests:
            retry_after = max(1, int(self.window_seconds - (now - bucket[0])))
            return False, retry_after
        bucket.append(now)
        return True, 0

    def remaining(self, client_key: str) -> int:
        now = time.monotonic()
        bucket = self._hits[client_key]
        cutoff = now - self.window_seconds
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        return max(0, self.max_requests - len(bucket))


def build_security_headers() -> dict[str, str]:
    """Return strict HTTP security headers for all AEGIS web responses."""
    csp = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com data:; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none'; "
        "form-action 'self'"
    )
    return {
        "Content-Security-Policy": csp,
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
    }
