"""Email header extraction using Python's standard email library."""

import email
from email import policy

HEADER_FIELDS = [
    "From", "To", "Subject", "Reply-To", "Date",
    "Message-ID", "Received", "X-Mailer", "Return-Path",
    "Received-SPF", "Authentication-Results",
]


def analyze_headers(raw_email_text: str) -> dict:
    """Parse headers from raw .eml content or pasted text.

    Returns a dict of header fields (None when absent). Plain text without
    headers degrades gracefully to a dict of Nones.
    """
    result = {field: None for field in HEADER_FIELDS}
    try:
        msg = email.message_from_string(raw_email_text, policy=policy.default)
        for field in HEADER_FIELDS:
            if field == "Received":
                received = msg.get_all("Received")
                result[field] = " | ".join(str(r) for r in received) if received else None
            else:
                value = msg.get(field)
                result[field] = str(value) if value else None
    except Exception:
        pass  # malformed input -> empty header dict
    return result
