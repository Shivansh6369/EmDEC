"""Digital evidence: cryptographic hashes + UTC acquisition timestamp."""

import hashlib
from datetime import datetime, timezone


def generate_evidence(text: str) -> dict:
    data = text.encode("utf-8")
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "md5": hashlib.md5(data).hexdigest(),
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "byte_size": len(data),
    }
