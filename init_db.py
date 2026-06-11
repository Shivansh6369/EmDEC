"""Initialize the SQLite database and seed it with demo records."""

import hashlib
import json
import os
import random
import sqlite3
from datetime import datetime, timedelta

from config import BASE_DIR, DATABASE

SCHEMA_PATH = os.path.join(BASE_DIR, "database", "schema.sql")

random.seed(7)

SEEDS = [
    ("Urgent: Verify your SBI account now", "alerts@sbi-secure-verify.com",
     "Dear customer, unusual activity detected. Click here to verify your account immediately or it will be suspended within 24 hours.",
     "phishing", 91.4, "click here, verify, urgent, unusual activity", "Medium Risk"),
    ("Team meeting moved to Friday", "manager@acmecorp.com",
     "Hi team, the sprint review is moved to Friday at 11 AM. Please update your calendars and bring the Q3 report drafts.",
     "safe", 96.2, "", "Low Risk"),
    ("You will regret ignoring me", "unknown94@tempmail.net",
     "I know where you live. Keep ignoring my messages and you will see what happens to people who cross me. This is your final warning.",
     "threatening", 88.7, "regret, find you", "High Risk"),
    ("I have your private photos", "shadow_anon@protonmail.com",
     "I gained access to your device. Pay 0.05 BTC within 48 hours or everything gets sent to your contacts.",
     "blackmail", 93.1, "pay, bitcoin, photos, private", "High Risk"),
    ("Everyone is laughing at you", "noreply@anonsender.io",
     "You are pathetic and everyone at the office knows it. Nobody likes you. I will keep sending these every day.",
     "harassment", 89.5, "pathetic, nobody likes", "Medium Risk"),
    ("Invoice #4521 attached", "accounts@bluerivltd.com",
     "Dear customer, please find attached the invoice for last month's services. Payment due within 30 days.",
     "safe", 94.8, "", "Low Risk"),
    ("Congratulations! You won $5,000", "lottery@reward-claim-portal.net",
     "Dear winner, claim your prize within 24 hours by submitting your bank details. Act now, limited time offer!",
     "phishing", 95.3, "winner, claim, prize, act now, limited time", "High Risk"),
    ("Your KYC has expired", "kyc-update@hdfc-alerts.info",
     "Dear HDFC customer, your account will be frozen within 48 hours unless you update your details and confirm your login.",
     "phishing", 90.6, "confirm, login, bank", "Medium Risk"),
    ("Pay or your files get leaked", "datavault@onionmail.org",
     "We breached your account and copied your private data. Transfer $2,500 in crypto within 72 hours or your files are leaked.",
     "blackmail", 92.0, "pay, crypto, leak, private, transfer", "High Risk"),
    ("Lunch on Thursday?", "priya.k@technova.com",
     "Hey! There's a new place near the office I want to try. Are you free Thursday? Let me know!",
     "safe", 97.1, "", "Low Risk"),
]

BASE_SCORES = {"safe": 5, "phishing": 55, "threatening": 75,
               "blackmail": 80, "harassment": 60}


def threat_for(category, confidence):
    score = BASE_SCORES[category] + (confidence / 100 * 20) - 10
    score = int(round(max(0, min(100, score))))
    level = "Low" if score <= 33 else ("Medium" if score <= 66 else "High")
    return score, level


def main():
    os.makedirs(os.path.dirname(DATABASE), exist_ok=True)
    conn = sqlite3.connect(DATABASE)

    with open(SCHEMA_PATH, encoding="utf-8") as f:
        conn.executescript(f.read())

    existing = conn.execute("SELECT COUNT(*) FROM analyses").fetchone()[0]
    if existing == 0:
        now = datetime.now()
        for i, (subject, sender, body, category, confidence,
                keywords, spoof_risk) in enumerate(SEEDS):
            # Spread seed records over the past 6 days so the trend chart renders
            stamp = (now - timedelta(days=random.randint(0, 6),
                                     hours=random.randint(0, 12))
                     ).strftime("%Y-%m-%d %H:%M:%S")
            score, level = threat_for(category, confidence)
            data = body.encode("utf-8")
            headers = {"From": sender, "Subject": subject, "To": "victim@example.com"}
            conn.execute(
                """INSERT INTO analyses
                   (timestamp, email_subject, email_sender, email_body, category,
                    confidence, threat_score, threat_level, sha256_hash, md5_hash,
                    spoofing_risk, header_data, suspicious_keywords, pdf_path)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (stamp, subject, sender, body, category, confidence, score, level,
                 hashlib.sha256(data).hexdigest(), hashlib.md5(data).hexdigest(),
                 spoof_risk, json.dumps(headers), keywords, None))
        conn.commit()
        print(f"Seeded {len(SEEDS)} demo records.")
    else:
        print(f"Database already has {existing} records, skipping seed.")

    conn.close()
    print("Database initialized successfully")


if __name__ == "__main__":
    main()
