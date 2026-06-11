"""Email Threat Detector — Flask application (Digital Forensics Lab Demo)."""

import json
import os
import sqlite3
from datetime import datetime, timedelta

from flask import (Flask, jsonify, render_template, request, send_file)

from config import (DATABASE, REPORTS_FOLDER, SECRET_KEY, UPLOAD_FOLDER)
from modules.classifier import classify_email
from modules.threat_scorer import get_threat_score
from modules.explainer import explain_classification
from modules.header_analyzer import analyze_headers
from modules.spoofing_detector import detect_spoofing
from modules.evidence import generate_evidence
from modules.pdf_generator import generate_pdf_report

app = Flask(__name__)
app.secret_key = SECRET_KEY


def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def _dashboard_stats():
    conn = get_db()
    cur = conn.cursor()

    total_emails = cur.execute("SELECT COUNT(*) FROM analyses").fetchone()[0]
    total_threats = cur.execute(
        "SELECT COUNT(*) FROM analyses WHERE category != 'safe'").fetchone()[0]
    high_risk = cur.execute(
        "SELECT COUNT(*) FROM analyses WHERE threat_level = 'High'").fetchone()[0]
    avg_score = cur.execute(
        "SELECT AVG(threat_score) FROM analyses").fetchone()[0]
    avg_score = round(avg_score, 1) if avg_score is not None else 0

    # last 7 days daily counts
    labels, counts = [], []
    for offset in range(6, -1, -1):
        day = datetime.now() - timedelta(days=offset)
        day_str = day.strftime("%Y-%m-%d")
        labels.append(day.strftime("%d %b"))
        count = cur.execute(
            "SELECT COUNT(*) FROM analyses WHERE timestamp LIKE ? AND category != 'safe'",
            (day_str + "%",)).fetchone()[0]
        counts.append(count)

    # category distribution
    category_rows = cur.execute(
        "SELECT category, COUNT(*) AS n FROM analyses GROUP BY category").fetchall()
    category_dist = {row["category"]: row["n"] for row in category_rows}

    recent = cur.execute(
        "SELECT * FROM analyses ORDER BY timestamp DESC, id DESC LIMIT 10").fetchall()
    recent = [dict(r) for r in recent]

    conn.close()
    return {
        "total_emails": total_emails,
        "total_threats": total_threats,
        "high_risk": high_risk,
        "avg_score": avg_score,
        "trend_labels": labels,
        "trend_counts": counts,
        "category_dist": category_dist,
        "recent": recent,
    }


@app.route("/")
def dashboard():
    stats = _dashboard_stats()
    return render_template("dashboard.html", **stats)


@app.route("/analysis")
def analysis():
    return render_template("analysis.html")


@app.route("/analyze", methods=["POST"])
def analyze():
    # Accept pasted text or uploaded .eml file
    text = ""
    uploaded = request.files.get("eml_file")
    if uploaded and uploaded.filename:
        text = uploaded.read().decode("utf-8", errors="replace")
    else:
        text = (request.form.get("email_text") or "").strip()

    if not text:
        return jsonify({"error": "No email content provided."}), 400

    # Full analysis pipeline
    classification = classify_email(text)
    category = classification["category"]
    confidence = classification["confidence"]
    threat = get_threat_score(category, confidence)
    explanation = explain_classification(text, category)
    headers = analyze_headers(text)
    spoofing = detect_spoofing(headers)
    evidence = generate_evidence(text)

    subject = headers.get("Subject")
    sender = headers.get("From")
    if not subject:
        first_line = text.strip().splitlines()[0][:80]
        subject = first_line if first_line else "(no subject)"

    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        """INSERT INTO analyses
           (timestamp, email_subject, email_sender, email_body, category,
            confidence, threat_score, threat_level, sha256_hash, md5_hash,
            spoofing_risk, header_data, suspicious_keywords, pdf_path)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            subject,
            sender,
            text,
            category,
            confidence,
            threat["score"],
            threat["level"],
            evidence["sha256"],
            evidence["md5"],
            spoofing["risk_level"],
            json.dumps(headers),
            ", ".join(explanation["suspicious_keywords"]),
            None,
        ),
    )
    analysis_id = cur.lastrowid
    conn.commit()
    conn.close()

    return jsonify({
        "analysis_id": analysis_id,
        "classification": classification,
        "threat": threat,
        "explanation": explanation,
        "headers": headers,
        "spoofing": spoofing,
        "evidence": evidence,
        "subject": subject,
        "sender": sender,
    })


@app.route("/history")
def history():
    conn = get_db()
    rows = conn.execute(
        "SELECT * FROM analyses ORDER BY timestamp DESC, id DESC").fetchall()
    conn.close()
    return render_template("history.html", analyses=[dict(r) for r in rows])


@app.route("/history/<int:analysis_id>")
def history_detail(analysis_id):
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM analyses WHERE id = ?", (analysis_id,)).fetchone()
    conn.close()
    if row is None:
        return jsonify({"error": "Analysis not found."}), 404
    record = dict(row)
    try:
        record["header_data"] = json.loads(record.get("header_data") or "{}")
    except (TypeError, ValueError):
        record["header_data"] = {}
    return jsonify(record)


@app.route("/reports")
def reports():
    conn = get_db()
    rows = conn.execute(
        """SELECT * FROM analyses WHERE pdf_path IS NOT NULL
           ORDER BY timestamp DESC, id DESC""").fetchall()
    conn.close()
    report_cards = []
    for row in rows:
        record = dict(row)
        if record["pdf_path"] and os.path.exists(record["pdf_path"]):
            report_cards.append(record)
    return render_template("reports.html", reports=report_cards)


@app.route("/generate_report/<int:analysis_id>", methods=["POST"])
def generate_report(analysis_id):
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM analyses WHERE id = ?", (analysis_id,)).fetchone()
    if row is None:
        conn.close()
        return jsonify({"error": "Analysis not found."}), 404

    record = dict(row)
    spoof = detect_spoofing(json.loads(record.get("header_data") or "{}"))
    record["spoofing"] = spoof
    pdf_path = generate_pdf_report(record)

    conn.execute("UPDATE analyses SET pdf_path = ? WHERE id = ?",
                 (pdf_path, analysis_id))
    conn.commit()
    conn.close()
    return jsonify({
        "success": True,
        "download_url": f"/download_report/{analysis_id}",
    })


@app.route("/download_report/<int:analysis_id>")
def download_report(analysis_id):
    conn = get_db()
    row = conn.execute(
        "SELECT pdf_path FROM analyses WHERE id = ?", (analysis_id,)).fetchone()
    conn.close()
    if row is None or not row["pdf_path"] or not os.path.exists(row["pdf_path"]):
        return jsonify({"error": "Report not found. Generate it first."}), 404
    return send_file(row["pdf_path"], as_attachment=True)


@app.route("/api/dashboard_stats")
def api_dashboard_stats():
    stats = _dashboard_stats()
    return jsonify(stats)


if __name__ == "__main__":
    os.makedirs(UPLOAD_FOLDER, exist_ok=True)
    os.makedirs(REPORTS_FOLDER, exist_ok=True)
    app.run(debug=True, port=5000)
