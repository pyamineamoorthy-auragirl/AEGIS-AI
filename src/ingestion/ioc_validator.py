
import hashlib
import ipaddress
import re
from urllib.parse import urlparse


def classify_ioc(value: str) -> dict:
    """Validate and classify an IP, domain, URL, or file hash."""

    value = value.strip()

    if not value:
        return {"value": value, "type": "unknown", "valid": False}

    # IP address
    try:
        ipaddress.ip_address(value)
        return {"value": value, "type": "ip", "valid": True}
    except ValueError:
        pass

    # File hashes: MD5, SHA-1, or SHA-256
    hash_lengths = {32: "md5", 40: "sha1", 64: "sha256"}
    if len(value) in hash_lengths and re.fullmatch(
        r"[0-9a-fA-F]+", value
    ):
        return {
            "value": value.lower(),
            "type": hash_lengths[len(value)],
            "valid": True,
        }

    # URL: validate its structure without visiting it
    if "://" in value:
        try:
            parsed = urlparse(value)
            if (
                parsed.scheme in {"http", "https"}
                and parsed.hostname
                and not any(char.isspace() for char in value)
            ):
                return {"value": value, "type": "url", "valid": True}
        except ValueError:
            pass

        return {"value": value, "type": "unknown", "valid": False}

    # Domain name
    domain = value.rstrip(".").lower()
    if len(domain) <= 253 and "." in domain:
        labels = domain.split(".")
        if all(
            1 <= len(label) <= 63
            and re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
            for label in labels
        ):
            return {"value": domain, "type": "domain", "valid": True}

    return {"value": value, "type": "unknown", "valid": False}


if __name__ == "__main__":
    examples = [
        "192.0.2.10",
        "example.com",
        "https://example.org/test",
        hashlib.sha256(b"aegis-demo").hexdigest(),
        "not an indicator",
    ]

    for example in examples:
        print(classify_ioc(example))
