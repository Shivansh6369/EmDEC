"""
Train the email threat classifier.

Pipeline:
  1. Load data/sample_emails.csv
  2. 80/20 train/test split (stratified)
  3. TF-IDF: max_features=5000, ngram_range=(1,2), stop_words='english'
  4. Logistic Regression: max_iter=1000, class_weight='balanced', C=1.0
  5. Print classification report
  6. Save model -> models/email_classifier.pkl
  7. Save vectorizer -> models/tfidf_vectorizer.pkl

Run this BEFORE committing so the .pkl files ship with the repo.
"""

import csv
import os
import sys

import joblib
import nltk
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report
from sklearn.model_selection import train_test_split

# Make project root importable so config paths can be reused
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)
from config import MODEL_PATH, VECTORIZER_PATH  # noqa: E402

DATA_PATH = os.path.join(BASE_DIR, "data", "sample_emails.csv")


def download_nltk_data():
    """Fetch NLTK corpora needed downstream (explainer / tokenization)."""
    for pkg in ("stopwords", "punkt"):
        try:
            nltk.download(pkg, quiet=True)
        except Exception as exc:  # offline machines can still train
            print(f"[warn] NLTK download '{pkg}' failed: {exc}")


def load_data():
    texts, labels = [], []
    with open(DATA_PATH, encoding="utf-8") as f:
        for row in csv.DictReader(f):
            texts.append(row["text"])
            labels.append(row["label"])
    return texts, labels


def main():
    download_nltk_data()

    print(f"Loading dataset from {DATA_PATH}")
    texts, labels = load_data()
    print(f"Loaded {len(texts)} samples across {len(set(labels))} categories")

    X_train, X_test, y_train, y_test = train_test_split(
        texts, labels, test_size=0.2, random_state=42, stratify=labels
    )

    vectorizer = TfidfVectorizer(
        max_features=5000, ngram_range=(1, 2), stop_words="english"
    )
    X_train_vec = vectorizer.fit_transform(X_train)
    X_test_vec = vectorizer.transform(X_test)

    model = LogisticRegression(max_iter=1000, class_weight="balanced", C=1.0)
    model.fit(X_train_vec, y_train)

    y_pred = model.predict(X_test_vec)
    print("\n=== Classification Report ===")
    print(classification_report(y_test, y_pred))
    print(f"Accuracy: {accuracy_score(y_test, y_pred) * 100:.2f}%")

    joblib.dump(model, MODEL_PATH)
    joblib.dump(vectorizer, VECTORIZER_PATH)
    print(f"\nSaved model      -> {MODEL_PATH}")
    print(f"Saved vectorizer -> {VECTORIZER_PATH}")


if __name__ == "__main__":
    main()
