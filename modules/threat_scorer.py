"""Threat score calculation based on category and model confidence."""

BASE_SCORES = {
    "safe": 5,
    "phishing": 55,
    "threatening": 75,
    "blackmail": 80,
    "harassment": 60,
}


def get_threat_score(category: str, confidence: float) -> dict:
    """Compute a 0-100 threat score and map it to a level + Bootstrap color.

    score = base + (confidence/100 * 20) - 10, clamped to [0, 100]
    Levels: 0-33 Low (green), 34-66 Medium (yellow), 67-100 High (red)
    """
    base = BASE_SCORES.get(category, 50)
    score = base + (confidence / 100.0 * 20) - 10
    score = int(round(max(0, min(100, score))))

    if score <= 33:
        level, color = "Low", "success"
    elif score <= 66:
        level, color = "Medium", "warning"
    else:
        level, color = "High", "danger"

    return {"score": score, "level": level, "color": color}
