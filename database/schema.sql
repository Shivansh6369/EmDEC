CREATE TABLE IF NOT EXISTS analyses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    email_subject TEXT,
    email_sender TEXT,
    email_body TEXT,
    category TEXT NOT NULL,
    confidence REAL NOT NULL,
    threat_score INTEGER NOT NULL,
    threat_level TEXT NOT NULL,
    sha256_hash TEXT NOT NULL,
    md5_hash TEXT NOT NULL,
    spoofing_risk TEXT,
    header_data TEXT,
    suspicious_keywords TEXT,
    pdf_path TEXT
);
