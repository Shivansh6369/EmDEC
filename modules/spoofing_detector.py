"""Spoofing heuristics: SPF/DKIM results, From/Reply-To mismatch, display-name spoofing."""

import re


def _extract_email(value):
    if not value:
        return None
    match = re.search(r"[\w.+-]+@[\w-]+\.[\w.-]+", value)
    return match.group(0).lower() if match else None


def _domain(address):
    return address.split("@")[-1] if address and "@" in address else None


def detect_spoofing(headers: dict) -> dict:
    """Score spoofing risk from parsed headers.

    0 failures = Low Risk, 1 = Medium Risk, 2+ = High Risk.
    """
    auth = (headers.get("Authentication-Results") or "").lower()
    spf_header = (headers.get("Received-SPF") or "").lower()

    # SPF status
    spf_status = "none"
    if "spf=fail" in auth or "spf=softfail" in auth or \
       spf_header.startswith("fail") or spf_header.startswith("softfail"):
        spf_status = "fail"
    elif "spf=pass" in auth or spf_header.startswith("pass"):
        spf_status = "pass"

    # DKIM status
    dkim_status = "none"
    if "dkim=fail" in auth:
        dkim_status = "fail"
    elif "dkim=pass" in auth:
        dkim_status = "pass"

    # From vs Reply-To domain mismatch
    from_raw = headers.get("From")
    reply_raw = headers.get("Reply-To")
    from_email = _extract_email(from_raw)
    reply_email = _extract_email(reply_raw)
    sender_mismatch = bool(
        from_email and reply_email and _domain(from_email) != _domain(reply_email)
    )

    # Display name spoofing: display name implies a brand absent from the domain
    display_spoof = False
    if from_raw and from_email:
        display = re.sub(r"<[^>]*>", "", from_raw).strip().strip('"').lower()
        domain_part = _domain(from_email) or ""
        if display:
            tokens = [t for t in re.findall(r"[a-z]{4,}", display)
                      if t not in ("mail", "team", "info", "support", "service",
                                   "noreply", "admin", "from")]
            if tokens and not any(t in domain_part for t in tokens):
                display_spoof = True

    flags = []
    if spf_status == "fail":
        flags.append("SPF failure detected")
    if dkim_status == "fail":
        flags.append("DKIM failure detected")
    if sender_mismatch:
        flags.append("Sender/Reply-To domain mismatch")
    if display_spoof:
        flags.append("Display name does not match sender domain")

    failures = len(flags)
    if failures == 0:
        risk_level, risk_color = "Low Risk", "success"
    elif failures == 1:
        risk_level, risk_color = "Medium Risk", "warning"
    else:
        risk_level, risk_color = "High Risk", "danger"

    return {
        "spf_status": spf_status,
        "dkim_status": dkim_status,
        "sender_mismatch": sender_mismatch,
        "risk_level": risk_level,
        "risk_color": risk_color,
        "flags": flags,
    }
