"""Forensic PDF report generation with reportlab."""

import json
import os
from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (Paragraph, SimpleDocTemplate, Spacer, Table,
                                TableStyle)

from config import REPORTS_FOLDER

NAVY = colors.HexColor("#0f1629")
BLUE = colors.HexColor("#0077b6")
LIGHT = colors.HexColor("#f0f4f8")


def _styles():
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle("title", parent=base["Title"], fontSize=16,
                                textColor=colors.white, alignment=1),
        "meta": ParagraphStyle("meta", parent=base["Normal"], fontSize=9,
                               textColor=colors.HexColor("#555555")),
        "h2": ParagraphStyle("h2", parent=base["Heading2"], fontSize=12,
                             textColor=BLUE, spaceBefore=14, spaceAfter=6),
        "body": ParagraphStyle("body", parent=base["Normal"], fontSize=9.5,
                               leading=13),
        "mono": ParagraphStyle("mono", parent=base["Normal"], fontSize=8,
                               fontName="Courier", leading=11),
        "footer": ParagraphStyle("footer", parent=base["Normal"], fontSize=8,
                                 textColor=colors.HexColor("#888888"), alignment=1),
    }


def _kv_table(rows, col_widths=(45 * mm, 120 * mm)):
    table = Table(rows, colWidths=col_widths)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), LIGHT),
        ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#222222")),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cccccc")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    return table


def _p(text, style):
    return Paragraph(str(text) if text is not None else "—", style)


def generate_pdf_report(analysis: dict) -> str:
    """Build a forensic report PDF for one analysis record. Returns file path."""
    s = _styles()
    analysis_id = analysis.get("id", 0)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"report_{analysis_id}_{stamp}.pdf"
    filepath = os.path.join(REPORTS_FOLDER, filename)

    doc = SimpleDocTemplate(filepath, pagesize=A4,
                            topMargin=15 * mm, bottomMargin=15 * mm,
                            leftMargin=18 * mm, rightMargin=18 * mm)
    story = []

    # ---- header bar
    header = Table(
        [[Paragraph("DIGITAL FORENSICS INVESTIGATION REPORT", s["title"])]],
        colWidths=[174 * mm], rowHeights=[16 * mm])
    header.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), NAVY),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]))
    story.append(header)
    story.append(Spacer(1, 4))
    story.append(_p(
        f"Case ID: ETD-{analysis_id:05d} &nbsp;|&nbsp; "
        f"Report Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} "
        f"&nbsp;|&nbsp; Analyst: Lab Demo System", s["meta"]))
    story.append(Spacer(1, 8))

    headers = {}
    try:
        headers = json.loads(analysis.get("header_data") or "{}")
    except (TypeError, ValueError):
        pass

    # ---- 1. email details
    story.append(_p("1. Email Details", s["h2"]))
    story.append(_kv_table([
        ["Subject", _p(analysis.get("email_subject"), s["body"])],
        ["From", _p(analysis.get("email_sender"), s["body"])],
        ["To", _p(headers.get("To"), s["body"])],
        ["Date", _p(headers.get("Date"), s["body"])],
    ]))

    # ---- 2. classification
    story.append(_p("2. Classification Result", s["h2"]))
    story.append(_kv_table([
        ["Category", _p(str(analysis.get("category", "")).upper(), s["body"])],
        ["Confidence", _p(f"{analysis.get('confidence', 0)}%", s["body"])],
        ["Threat Score", _p(f"{analysis.get('threat_score', 0)} / 100", s["body"])],
        ["Threat Level", _p(analysis.get("threat_level"), s["body"])],
    ]))

    # ---- 3. AI explanation
    story.append(_p("3. AI Explanation", s["h2"]))
    keywords = analysis.get("suspicious_keywords") or "None detected"
    story.append(_kv_table([
        ["Keywords Found", _p(keywords, s["body"])],
        ["Reason", _p(analysis.get("reason", "Automated classification based on learned text patterns."), s["body"])],
    ]))

    # ---- 4. header analysis
    story.append(_p("4. Header Analysis", s["h2"]))
    header_rows = []
    for field in ("From", "To", "Subject", "Reply-To", "Date", "Message-ID",
                  "X-Mailer", "Return-Path"):
        header_rows.append([field, _p(headers.get(field), s["body"])])
    story.append(_kv_table(header_rows))

    # ---- 5. spoofing analysis
    story.append(_p("5. Spoofing Analysis", s["h2"]))
    spoof = analysis.get("spoofing", {})
    story.append(_kv_table([
        ["SPF Result", _p(spoof.get("spf_status", "none"), s["body"])],
        ["DKIM Result", _p(spoof.get("dkim_status", "none"), s["body"])],
        ["Sender Mismatch", _p("Yes" if spoof.get("sender_mismatch") else "No", s["body"])],
        ["Risk Level", _p(analysis.get("spoofing_risk", "Low Risk"), s["body"])],
        ["Flags", _p(", ".join(spoof.get("flags", [])) or "None", s["body"])],
    ]))

    # ---- 6. digital evidence
    story.append(_p("6. Digital Evidence", s["h2"]))
    story.append(_kv_table([
        ["SHA-256", _p(analysis.get("sha256_hash"), s["mono"])],
        ["MD5", _p(analysis.get("md5_hash"), s["mono"])],
        ["Acquired (UTC)", _p(analysis.get("timestamp"), s["body"])],
        ["Size (bytes)", _p(analysis.get("byte_size", len((analysis.get("email_body") or "").encode("utf-8"))), s["body"])],
    ]))

    story.append(Spacer(1, 18))
    story.append(_p("Generated by Email Threat Detector v1.0 | For Academic Use Only",
                    s["footer"]))

    doc.build(story)
    return filepath
