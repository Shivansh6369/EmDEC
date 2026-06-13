"""ML classification module. Loads the trained model + vectorizer once."""

import joblib

from config import MODEL_PATH, VECTORIZER_PATH

# Loaded once at import time so every request reuses the same objects
_model = joblib.load(MODEL_PATH)
if not hasattr(_model, 'multi_class'):
    _model.multi_class = 'auto'
_vectorizer = joblib.load(VECTORIZER_PATH)


def classify_email(text: str) -> dict:
    """Classify email text into one of the five threat categories.

    Returns:
        {
            "category": "phishing",
            "confidence": 87.3,
            "all_probabilities": {"safe": 5.2, "phishing": 87.3, ...}
        }
    """
    vec = _vectorizer.transform([text])
    probabilities = _model.predict_proba(vec)[0]
    classes = _model.classes_

    all_probs = {
        cls: round(float(prob) * 100, 1) for cls, prob in zip(classes, probabilities)
    }
    category = max(all_probs, key=all_probs.get)

    return {
        "category": category,
        "confidence": all_probs[category],
        "all_probabilities": all_probs,
    }
