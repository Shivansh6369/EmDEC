"""Explainability: keyword spotting, dangerous-sentence extraction, highlighting."""

import html
import re

try:  # NLTK data is fetched in train_model.py; this is a safety net
    import nltk

    try:
        nltk.data.find("corpora/stopwords")
    except LookupError:
        nltk.download("stopwords", quiet=True)
    try:
        nltk.data.find("tokenizers/punkt")
    except LookupError:
        nltk.download("punkt", quiet=True)
except Exception:
    pass

KEYWORDS = {
    "phishing": ["click here", "verify", "account suspended", "login", "password",
                 "bank", "urgent", "confirm", "update your", "unusual activity",
                 "prize", "winner", "claim", "limited time", "act now"],
    "threatening": ["kill", "hurt", "destroy", "weapon", "die", "blood",
                    "regret", "suffer", "make you pay", "find you", "come after"],
    "blackmail": ["pay", "bitcoin", "crypto", "expose", "photos", "private",
                  "leak", "send money", "transfer", "or else", "silence", "ransom"],
    "harassment": ["stupid", "worthless", "hate you", "loser", "ugly", "idiot",
                   "pathetic", "disgusting", "freak", "nobody likes"],
    "safe": [],
}

REASONS = {
    "safe": "No threat indicators found. Content matches normal communication patterns.",
    "phishing": "Contains phishing indicators: credential/account requests, urgency language, or suspicious links.",
    "threatening": "Contains threatening language indicating intent to intimidate or cause harm.",
    "blackmail": "Contains extortion indicators: payment demands tied to exposure or coercion.",
    "harassment": "Contains abusive, demeaning, or repeated hostile language targeting the recipient.",
}


def _split_sentences(text: str):
    return [s.strip() for s in re.split(r"(?<=[.!?])\s+|\n+", text) if s.strip()]


def explain_classification(text: str, category: str) -> dict:
    """Find which keywords drove the classification and highlight them in HTML."""
    keywords = KEYWORDS.get(category, [])
    lowered = text.lower()

    found = [kw for kw in keywords if kw in lowered]

    dangerous_sentences = []
    if found:
        for sentence in _split_sentences(text):
            s_low = sentence.lower()
            if any(kw in s_low for kw in found):
                dangerous_sentences.append(sentence)
        dangerous_sentences = dangerous_sentences[:5]

    # Build highlighted HTML: escape first, then wrap matched keywords in <mark>
    escaped = html.escape(text)
    if found:
        pattern = re.compile(
            "(" + "|".join(re.escape(html.escape(kw)) for kw in
                           sorted(found, key=len, reverse=True)) + ")",
            re.IGNORECASE,
        )
        escaped = pattern.sub(r"<mark class='highlight'>\1</mark>", escaped)
    highlighted_html = "<span>" + escaped.replace("\n", "<br>") + "</span>"

    reason = REASONS.get(category, "Classification based on overall text patterns.")
    if found:
        reason += f" Detected keywords: {', '.join(found[:6])}."

    return {
        "suspicious_keywords": found,
        "dangerous_sentences": dangerous_sentences,
        "highlighted_html": highlighted_html,
        "reason": reason,
    }
