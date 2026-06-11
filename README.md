# Email Threat Detector — Digital Forensics Lab

A local Flask web application that classifies emails into five threat categories
(safe, phishing, threatening, blackmail, harassment) using TF-IDF + Logistic
Regression, performs header and spoofing analysis, generates cryptographic
evidence hashes, and exports forensic PDF reports.

**For academic use only — built as a Digital Forensics lab demonstration.**

## Features
- ML email classification with confidence scores (scikit-learn)
- Threat scoring (0–100) with Low / Medium / High levels
- Explainable AI: suspicious keyword highlighting and flagged sentences
- Email header parsing (.eml support) and SPF/DKIM/spoofing heuristics
- Digital evidence: SHA-256 + MD5 hashes with UTC acquisition timestamps
- SQLite-backed investigation history with filters
- Professional forensic PDF report generation (reportlab)
- Dark forensics-themed dashboard with Chart.js analytics

## Setup
```
git clone <repo>
cd email_threat_detector
pip install -r requirements.txt
python init_db.py
python app.py
```

## Open in browser
http://localhost:5000

## First time ML setup (only if .pkl files are missing)
The trained model files are committed to the repo, so retraining is not needed.
If they are ever missing, regenerate them:
```
python data/generate_dataset.py
python models/train_model.py
```

## NLTK setup (runs automatically, but if needed)
```
python -c "import nltk; nltk.download('stopwords'); nltk.download('punkt')"
```

## Project structure
```
app.py                 Flask routes
config.py              Cross-platform paths and settings
init_db.py             DB initialization + demo seed records
data/                  Dataset generator + training CSV
models/                Training script + committed .pkl artifacts
modules/               classifier, threat_scorer, explainer,
                       header_analyzer, spoofing_detector,
                       evidence, pdf_generator
database/              schema.sql (forensics.db created at runtime)
templates/ + static/   Bootstrap 5 dark UI, Chart.js, custom CSS/JS
```

## Notes
- Cross-platform (macOS / Windows): all paths use `os.path.join`.
- Desktop layout only (1366×768+), fixed 260px sidebar.
- Generated PDFs are saved to `static/reports/`.
