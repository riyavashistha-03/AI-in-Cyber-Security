"""Generate the Capstone Design Report PDF for Riya Vashistha (2301730345)."""

import os
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.units import mm
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak,
    HRFlowable,
)
from reportlab.graphics.shapes import Drawing, Rect, String, Line, Polygon
from reportlab.graphics.charts.barcharts import HorizontalBarChart, VerticalBarChart


NAVY = colors.HexColor("#102A43")
BLUE = colors.HexColor("#243B53")
ACCENT = colors.HexColor("#1D4ED8")
TEAL = colors.HexColor("#0F766E")
AMBER = colors.HexColor("#B45309")
RED = colors.HexColor("#B91C1C")
GREEN = colors.HexColor("#15803D")
LIGHT_BG = colors.HexColor("#F0F4F8")
BORDER = colors.HexColor("#BCCCDC")
TEXT_DARK = colors.HexColor("#1F2933")
MUTED = colors.HexColor("#52606D")


def draw_architecture_diagram() -> Drawing:
    """Draw a clean vector diagram of the 5-stage AI Threat Detection pipeline."""
    w, h = 480, 145
    d = Drawing(w, h)

    d.add(Rect(0, 0, w, h, fillColor=LIGHT_BG, strokeColor=BORDER, strokeWidth=1, rx=6, ry=6))
    d.add(String(14, h - 18, "End-to-End AI Threat Detection & Prevention Pipeline", fontName="Helvetica-Bold", fontSize=10, fillColor=NAVY))

    stages = [
        ("1. Ingestion", ["EDR / NetFlow", "IdP / DNS Logs", "Kafka + SHA-256"], colors.HexColor("#DBEAFE")),
        ("2. Features", ["Entropy & Ratio", "Beacon Periodicity", "Flink + Redis"], colors.HexColor("#E0E7FF")),
        ("3. ML / DL", ["XGBoost + NLP", "Autoencoder", "Adv. Squeezing"], colors.HexColor("#EDE9FE")),
        ("4. XAI & Alert", ["SHAP Explainer", "MITRE Mapping", "SIEM Triage"], colors.HexColor("#FEF3C7")),
        ("5. SOAR", ["Tier-1 Contain", "Tier-2 MFA", "Tier-3 SOC"], colors.HexColor("#DCFCE7")),
    ]

    box_w = 80
    box_h = 84
    gap = 14
    start_x = 12
    y = 26

    for idx, (title, lines, fill) in enumerate(stages):
        x = start_x + idx * (box_w + gap)
        d.add(Rect(x, y, box_w, box_h, fillColor=fill, strokeColor=NAVY, strokeWidth=1, rx=4, ry=4))
        d.add(Rect(x, y + box_h - 20, box_w, 20, fillColor=NAVY, strokeColor=NAVY, strokeWidth=1, rx=2, ry=2))
        d.add(String(x + 6, y + box_h - 13, title, fontName="Helvetica-Bold", fontSize=8, fillColor=colors.white))

        for line_idx, text in enumerate(lines):
            d.add(String(x + 5, y + box_h - 36 - line_idx * 15, text, fontName="Helvetica", fontSize=7, fillColor=TEXT_DARK))

        if idx < len(stages) - 1:
            ax1 = x + box_w + 1
            ax2 = x + box_w + gap - 2
            ay = y + box_h / 2
            d.add(Line(ax1, ay, ax2 - 4, ay, strokeColor=NAVY, strokeWidth=1.5))
            d.add(Polygon([ax2 - 4, ay + 3, ax2, ay, ax2 - 4, ay - 3], fillColor=NAVY, strokeColor=NAVY))

    return d


def draw_threat_scores_chart() -> Drawing:
    """Bar chart comparing observed hybrid risk scores across the top-5 threats vs benign baseline."""
    w, h = 480, 185
    d = Drawing(w, h)
    d.add(Rect(0, 0, w, h, fillColor=LIGHT_BG, strokeColor=BORDER, strokeWidth=1, rx=6, ry=6))
    d.add(String(14, h - 18, "Observed Hybrid Risk Scores (0-100) vs. Alert Threshold (55.0)", fontName="Helvetica-Bold", fontSize=10, fillColor=NAVY))

    chart = VerticalBarChart()
    chart.x = 48
    chart.y = 35
    chart.height = 115
    chart.width = 410
    chart.data = [[80.0, 70.3, 68.6, 66.5, 65.2, 18.5]]
    chart.categoryAxis.categoryNames = [
        "Phishing\n(EVT-2003)",
        "Cred. Stuffing\n(EVT-2002)",
        "Ransomware\n(EVT-2001)",
        "Lateral Mov.\n(EVT-2004)",
        "C2 Exfil.\n(EVT-2005)",
        "Benign Avg\n(25 Events)",
    ]
    chart.categoryAxis.labels.fontName = "Helvetica"
    chart.categoryAxis.labels.fontSize = 7.5
    chart.categoryAxis.labels.dy = -4
    chart.valueAxis.valueMin = 0
    chart.valueAxis.valueMax = 100
    chart.valueAxis.valueStep = 20
    chart.valueAxis.labels.fontName = "Helvetica"
    chart.valueAxis.labels.fontSize = 8
    chart.bars[0].fillColor = ACCENT
    chart.bars[(0, 0)].fillColor = RED
    chart.bars[(0, 5)].fillColor = GREEN
    chart.barLabelFormat = "%.1f"
    chart.barLabels.nudge = 6
    chart.barLabels.fontName = "Helvetica-Bold"
    chart.barLabels.fontSize = 7.5

    d.add(chart)

    # Threshold dashed reference line at y = 55.0 -> 35 + (55/100)*115 = 98.25
    thresh_y = 35 + 0.55 * 115
    d.add(Line(48, thresh_y, 458, thresh_y, strokeColor=AMBER, strokeWidth=1.2, strokeDashArray=[4, 3]))
    d.add(String(362, thresh_y + 4, "Alert Threshold: 55.0", fontName="Helvetica-Bold", fontSize=7.5, fillColor=AMBER))
    return d


def draw_soar_flowchart() -> Drawing:
    """Vector decision diagram for tiered SOAR automated response."""
    w, h = 480, 130
    d = Drawing(w, h)
    d.add(Rect(0, 0, w, h, fillColor=LIGHT_BG, strokeColor=BORDER, strokeWidth=1, rx=6, ry=6))
    d.add(String(14, h - 18, "Tiered SOAR Automated Response Decision Flow", fontName="Helvetica-Bold", fontSize=10, fillColor=NAVY))

    # Root box
    d.add(Rect(14, 42, 115, 48, fillColor=NAVY, strokeColor=NAVY, rx=4, ry=4))
    d.add(String(22, 71, "Hybrid Risk Score", fontName="Helvetica-Bold", fontSize=8.5, fillColor=colors.white))
    d.add(String(22, 56, "0.65*P_sup + 0.35*Anom", fontName="Helvetica", fontSize=7.2, fillColor=colors.HexColor("#DBEAFE")))

    tiers = [
        ("Score >= 75 (CRITICAL)", "Tier 1: Auto-Isolate Host & Block IP", colors.HexColor("#FEE2E2"), RED, 86),
        ("Score 55 - 74 (HIGH)", "Tier 2: Enforce MFA & Rate-Limit Egress", colors.HexColor("#FEF3C7"), AMBER, 48),
        ("Score < 55 (MED/LOW)", "Tier 3: 24h Watchlist / Baseline Log", colors.HexColor("#DCFCE7"), GREEN, 10),
    ]

    for label, action, fill, border_c, y in tiers:
        d.add(Line(129, 66, 175, y + 14, strokeColor=NAVY, strokeWidth=1.2))
        d.add(Rect(175, y, 290, 28, fillColor=fill, strokeColor=border_c, strokeWidth=1, rx=4, ry=4))
        d.add(String(183, y + 16, label, fontName="Helvetica-Bold", fontSize=8, fillColor=border_c))
        d.add(String(183, y + 5, action, fontName="Helvetica", fontSize=7.8, fillColor=TEXT_DARK))

    return d


def draw_xai_shap_chart() -> Drawing:
    """Horizontal bar chart illustrating SHAP-style feature contributions for Alert EVT-2005."""
    w, h = 480, 175
    d = Drawing(w, h)
    d.add(Rect(0, 0, w, h, fillColor=LIGHT_BG, strokeColor=BORDER, strokeWidth=1, rx=6, ry=6))
    d.add(String(14, h - 18, "SHAP Feature Attribution Breakdown — Alert EVT-2005 (C2 Beaconing & Exfiltration)", fontName="Helvetica-Bold", fontSize=9.5, fillColor=NAVY))

    chart = HorizontalBarChart()
    chart.x = 135
    chart.y = 28
    chart.height = 120
    chart.width = 315
    chart.data = [[16.0, 5.7, 5.5, 4.3, 4.1, 0.0]]
    chart.categoryAxis.categoryNames = [
        "bytes_out_in_ratio",
        "beacon_regularity",
        "file_write_entropy",
        "dns_subdomain_entropy",
        "log_bytes_out",
        "failed_logins_5m",
    ]
    chart.categoryAxis.labels.fontName = "Courier-Bold"
    chart.categoryAxis.labels.fontSize = 7.5
    chart.valueAxis.valueMin = 0
    chart.valueAxis.valueMax = 20
    chart.valueAxis.valueStep = 5
    chart.valueAxis.labels.fontName = "Helvetica"
    chart.valueAxis.labels.fontSize = 8
    chart.bars[0].fillColor = TEAL
    chart.bars[(0, 0)].fillColor = RED
    chart.barLabelFormat = "+%.1f pts"
    chart.barLabels.nudge = 18
    chart.barLabels.fontName = "Helvetica-Bold"
    chart.barLabels.fontSize = 7.5
    d.add(chart)
    return d


def header_footer(canvas, doc):
    """Add running header and footer to all pages after cover."""
    if doc.page == 1:
        return
    canvas.saveState()
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(MUTED)
    canvas.drawString(20 * mm, A4[1] - 12 * mm, "AI-Based Threat Detection & Prevention System | Capstone Design Report")
    canvas.drawRightString(A4[0] - 20 * mm, A4[1] - 12 * mm, "Riya Vashistha (Roll No: 2301730345)")
    canvas.setStrokeColor(BORDER)
    canvas.line(20 * mm, A4[1] - 14 * mm, A4[0] - 20 * mm, A4[1] - 14 * mm)

    canvas.line(20 * mm, 14 * mm, A4[0] - 20 * mm, 14 * mm)
    canvas.drawString(20 * mm, 10 * mm, "Mid-Sized Enterprise Security Architecture")
    canvas.drawRightString(A4[0] - 20 * mm, 10 * mm, f"Page {doc.page}")
    canvas.restoreState()


def build_pdf(output_path: str) -> None:
    doc = SimpleDocTemplate(
        output_path,
        pagesize=A4,
        leftMargin=20 * mm,
        rightMargin=20 * mm,
        topMargin=20 * mm,
        bottomMargin=20 * mm,
        title="AI-Based Threat Detection and Prevention System - Riya Vashistha",
        author="Riya Vashistha (2301730345)",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("CoverTitle", parent=styles["Title"], fontName="Helvetica-Bold", fontSize=22, leading=28, textColor=NAVY, spaceAfter=12)
    subtitle_style = ParagraphStyle("CoverSub", parent=styles["Normal"], fontName="Helvetica", fontSize=13, leading=18, textColor=ACCENT, spaceAfter=20)
    h1 = ParagraphStyle("H1", parent=styles["Heading1"], fontName="Helvetica-Bold", fontSize=14, leading=18, textColor=NAVY, spaceBefore=4, spaceAfter=6)
    h2 = ParagraphStyle("H2", parent=styles["Heading2"], fontName="Helvetica-Bold", fontSize=11, leading=15, textColor=BLUE, spaceBefore=10, spaceAfter=4)
    body = ParagraphStyle("Body", parent=styles["Normal"], fontName="Helvetica", fontSize=9.5, leading=14, textColor=TEXT_DARK, spaceAfter=6)
    bullet = ParagraphStyle("Bullet", parent=body, leftIndent=14, bulletIndent=4, spaceAfter=4)
    code_style = ParagraphStyle("CodeBox", parent=styles["Normal"], fontName="Courier", fontSize=8.2, leading=11.5, textColor=TEXT_DARK, backColor=LIGHT_BG, borderPadding=8, spaceAfter=8)

    story = []

    # --- COVER PAGE ---
    story.append(Spacer(1, 45))
    story.append(Paragraph("CAPSTONE PROJECT DESIGN REPORT", ParagraphStyle("Tag", parent=body, fontName="Helvetica-Bold", fontSize=10, textColor=ACCENT, spaceAfter=8)))
    story.append(Paragraph("Comprehensive AI-Based Threat Detection and Prevention System (TDPS) for a Mid-Sized Enterprise", title_style))
    story.append(Paragraph("End-to-End Architecture, Threat Modeling, Feature Engineering, Adversarial Robustness, Explainable AI, and Ethical Governance", subtitle_style))
    story.append(HRFlowable(width="100%", thickness=2, color=ACCENT, spaceAfter=24))

    meta_data = [
        ["Student Name", "Riya Vashistha"],
        ["Roll Number", "2301730345"],
        ["Submission Type", "Lab Capstone Design Report & Reference Implementation (120 Marks)"],
        ["Target Environment", "Mid-Sized Enterprise (~1,200 Endpoints, Hybrid Cloud + On-Premises)"],
        ["Date", "November 26, 2026"],
    ]
    meta_table = Table(meta_data, colWidths=[140, 330])
    meta_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), LIGHT_BG),
        ("TEXTCOLOR", (0, 0), (0, -1), NAVY),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTNAME", (1, 0), (1, -1), "Helvetica"),
        ("FONTSIZE", (0, 0), (-1, -1), 10),
        ("PADDING", (0, 0), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.5, BORDER),
    ]))
    story.append(meta_table)
    story.append(Spacer(1, 30))
    story.append(Paragraph(
        "<b>Abstract:</b> Mid-sized enterprises face the same sophisticated adversaries as Fortune 500 corporations "
        "but operate with lean Security Operations Center (SOC) teams. This report presents a production-oriented "
        "AI-Based Threat Detection and Prevention System (TDPS) combining real-time telemetry ingestion, domain-engineered "
        "behavioral features, a hybrid supervised/unsupervised ML ensemble, adversarial evasion defenses, SHAP-based "
        "Explainable AI (XAI) for non-technical stakeholders, and privacy-preserving automated SOAR playbooks.",
        body,
    ))
    story.append(PageBreak())

    # --- SECTION 1: EXECUTIVE SUMMARY ---
    story.append(Paragraph("1. Executive Summary", h1))
    story.append(HRFlowable(width="100%", thickness=1, color=BORDER, spaceAfter=8))
    story.append(Paragraph("1.1 Scope", h2))
    story.append(Paragraph(
        "The proposed Threat Detection and Prevention System (TDPS) is engineered for a mid-sized enterprise operating "
        "approximately 1,200 employee endpoints, 80 on-premises/cloud servers, a central Identity Provider (IdP/Active Directory), "
        "and SaaS productivity suites. The system ingests ~150,000 telemetry events per minute across endpoint detection (EDR), "
        "NetFlow/firewall logs, DNS queries, and authentication records.",
        body,
    ))
    story.append(Paragraph("1.2 Objectives", h2))
    for item in [
        "<b>Sub-60 Second Mean Time to Detect (MTTD):</b> Identify active multi-stage intrusions in near real time.",
        "<b>Low Alert Fatigue (&lt;0.5% False Positive Rate):</b> Correlate multi-modal signals to prevent SOC burnout.",
        "<b>Zero-Day &amp; Unknown Threat Resilience:</b> Pair supervised classifiers with unsupervised anomaly detectors.",
        "<b>Actionable Transparency &amp; Governance:</b> Provide plain-English XAI briefs and privacy-by-design telemetry.",
    ]:
        story.append(Paragraph(f"&bull; {item}", bullet))

    story.append(Paragraph("1.3 Key Design Decisions", h2))
    for item in [
        "<b>Hybrid ML/DL Ensemble:</b> Combines Gradient Boosted Trees (XGBoost/LightGBM) for high-precision classification of known tactics with a Deep Autoencoder / Isolation Forest for zero-day behavioral deviations.",
        "<b>Streaming Feature Store:</b> Apache Kafka + Flink compute sliding-window features (5-min, 1-hr) backed by Redis for low-latency inference (&lt;50 ms/event).",
        "<b>Tiered SOAR Containment:</b> Separates automated high-confidence blocking (Tier 1) from step-up MFA challenges (Tier 2) and human-in-the-loop SOC investigation (Tier 3).",
    ]:
        story.append(Paragraph(f"&bull; {item}", bullet))
    story.append(PageBreak())

    # --- SECTION 2: THREAT MODEL ---
    story.append(Paragraph("2. Threat Model: Top-5 Enterprise Threats &amp; AI/ML Detection Strategy", h1))
    story.append(HRFlowable(width="100%", thickness=1, color=BORDER, spaceAfter=8))
    story.append(Paragraph(
        "Based on enterprise incident telemetry and the MITRE ATT&amp;CK framework, the TDPS prioritizes the following five "
        "high-impact threat categories, each mapped to a tailored AI/ML detection strategy:",
        body,
    ))

    threat_rows = [
        ["#", "Threat & MITRE ATT&CK", "Business Justification", "Proposed AI/ML Strategy"],
        ["1", "Ransomware & Endpoint Malware\n(TA0040 / T1486)", "Highest operational downtime & extortion risk; encrypts file shares within minutes.", "Random Forest / LightGBM on file-write entropy & process trees + Isolation Forest for novel variants."],
        ["2", "Credential Stuffing & ATO\n(TA0006 / T1110.004)", "Remote/hybrid workforce makes exposed credentials the #1 initial access vector.", "XGBoost classifier on login velocity, impossible-travel km/h, and ASN reputation."],
        ["3", "Phishing & Malicious URLs\n(TA0001 / T1566)", "Primary delivery mechanism for malware and credential harvesting.", "Fine-tuned Transformer (DistilBERT) on email/URL lexical & semantic patterns."],
        ["4", "Lateral Movement & PrivEsc\n(TA0008 / T1021)", "Attackers pivot from a single compromised laptop to Domain Controllers.", "Sequence Autoencoder (LSTM) over Kerberos/SMB/SSH session graphs."],
        ["5", "C2 Beaconing & Exfiltration\n(TA0011 / T1071, TA0010)", "Stealthy data theft and persistent attacker remote control.", "Deep Autoencoder + Random Forest on DNS entropy, byte asymmetry, and callback periodicity."],
    ]
    t_table = Table(threat_rows, colWidths=[20, 125, 160, 170])
    t_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT_BG]),
        ("GRID", (0, 0), (-1, -1), 0.5, BORDER),
        ("PADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(t_table)
    story.append(Spacer(1, 14))
    story.append(draw_threat_scores_chart())
    story.append(Spacer(1, 6))
    story.append(Paragraph(
        "<i>Figure 2.1:</i> Risk scores produced by the reference TDPS pipeline across all 5 simulated attack classes "
        "compared to the 55.0 alert threshold and the 25-event benign baseline average (18.5).",
        body,
    ))
    story.append(PageBreak())

    # --- SECTION 3: SYSTEM ARCHITECTURE ---
    story.append(Paragraph("3. System Architecture &amp; End-to-End Pipeline", h1))
    story.append(HRFlowable(width="100%", thickness=1, color=BORDER, spaceAfter=8))
    story.append(draw_architecture_diagram())
    story.append(Spacer(1, 10))

    story.append(Paragraph("3.1 Data Ingestion &amp; Normalization", h2))
    story.append(Paragraph(
        "Agents and log forwarders (Sysmon/EDR, Zeek NetFlow, Okta/AD IdP, and DNS resolvers) stream JSON events into "
        "Apache Kafka topics. A normalization service maps fields to a unified schema and immediately hashes employee "
        "usernames with a salted SHA-256 function (e.g., <i>usr_d284b89ce85f</i>) before downstream storage.",
        body,
    ))

    story.append(Paragraph("3.2 Feature Engineering &amp; Rationale", h2))
    story.append(Paragraph(
        "Raw logs lack temporal and structural context. The feature engine computes domain-specific behavioral indicators "
        "designed to capture attacker invariants rather than brittle static signatures:",
        body,
    ))

    feat_rows = [
        ["Engineered Feature", "Computation / Telemetry Source", "Security Rationale (Why)"],
        ["dns_subdomain_entropy", "Shannon entropy H(X) of DNS subdomain", "Detects DGA malware and DNS tunneling (high randomness vs. human words)."],
        ["bytes_out_in_ratio", "bytes_out / max(bytes_in, 1) per flow", "Captures asymmetric data exfiltration where uploads dwarf downloads."],
        ["beacon_regularity", "1 - (std(intervals) / mean(intervals))", "Identifies automated C2 heartbeats (near-constant intervals, e.g., 60s +/- 0.2s)."],
        ["failed_logins_5m", "Sliding 5-minute count per account/IP", "Detects brute-force and credential-stuffing bursts before lockout."],
        ["geo_distance_km", "Haversine distance between consecutive logins", "Flags impossible travel (e.g., 6,400 km in 10 minutes)."],
        ["file_write_entropy", "Shannon entropy of newly written disk blocks", "Ransomware encryption produces near-maximum entropy (~7.8–8.0 bits/byte)."],
        ["new_admin_process", "Binary flag for unexpected privileged spawn", "Captures post-exploitation privilege escalation and living-off-the-land."],
        ["phishing_url_score", "NLP/lexical probability from URL model", "Quantifies deceptive lookalike domains (typosquatting, suspicious TLDs)."],
    ]
    f_table = Table(feat_rows, colWidths=[115, 165, 195])
    f_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), BLUE),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTNAME", (0, 1), (0, -1), "Courier-Bold"),
        ("FONTNAME", (1, 1), (-1, -1), "Helvetica"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT_BG]),
        ("GRID", (0, 0), (-1, -1), 0.5, BORDER),
        ("PADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(f_table)
    story.append(Spacer(1, 10))

    story.append(Paragraph("3.3 ML/DL Models, Alerting, and Tiered SOAR Response", h2))
    story.append(Paragraph(
        "Each event is scored by a hybrid fusion layer: <b>Risk = 0.65 * P_supervised + 0.35 * Anomaly_unsupervised</b>. "
        "Alerts exceeding the risk threshold (55/100) are enriched with MITRE ATT&amp;CK IDs and SHAP explanations, then routed "
        "to tiered SOAR playbooks as illustrated below:",
        body,
    ))
    story.append(draw_soar_flowchart())
    story.append(PageBreak())

    # --- SECTION 4: ADVERSARIAL ROBUSTNESS ---
    story.append(Paragraph("4. Adversarial Attacks &amp; Mitigation Strategy", h1))
    story.append(HRFlowable(width="100%", thickness=1, color=BORDER, spaceAfter=8))
    story.append(Paragraph("4.1 How Adversarial Attacks Compromise the System", h2))
    story.append(Paragraph(
        "&bull; <b>Evasion Attacks (Inference-Time):</b> Attackers probe the detector to craft traffic that stays just below decision "
        "boundaries—for example, adding random jitter to C2 beacons to lower <i>beacon_regularity</i>, padding outbound packets "
        "with dummy inbound requests to depress <i>bytes_out_in_ratio</i>, or stuffing extreme values into unguarded features.<br/>"
        "&bull; <b>Data Poisoning (Training-Time):</b> If the unsupervised baseline retrains automatically on live traffic, an attacker "
        "can slowly increase suspicious activity ('boiling the frog') so the model learns malicious behavior as normal.",
        body,
    ))
    story.append(Paragraph("4.2 Proposed Mitigation Strategy", h2))
    story.append(Paragraph(
        "The TDPS implements <b>Feature Squeezing &amp; Non-Gameable Behavioral Invariants</b> paired with <b>Adversarial Training "
        "and Curated Retraining Gates</b>. All incoming features are clamped to physical/domain bounds and softly saturated so no "
        "single manipulated feature can mask another. Supervised models are augmented with adversarially perturbed C2/exfiltration "
        "samples (e.g., jittered intervals), and unsupervised baselines only update from analyst-verified, cryptographically signed "
        "clean snapshots.",
        body,
    ))

    adv_rows = [
        ["Attack Vector", "Target Component", "Impact if Unmitigated", "Implemented Defense"],
        ["C2 Beacon Jitter", "beacon_regularity", "Drops periodicity score below 55.0", "Adversarial training + multi-feature fusion"],
        ["Feature Overflow / Padding", "bytes_out_in_ratio, entropy", "Skews z-scores or masks other signals", "Feature squeezing bounds + soft saturation"],
        ["Baseline Poisoning", "Unsupervised Autoencoder", "Normalizes slow-drip exfiltration", "Signed clean snapshots + drift gate"],
    ]
    adv_table = Table(adv_rows, colWidths=[110, 115, 125, 125])
    adv_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT_BG]),
        ("GRID", (0, 0), (-1, -1), 0.5, BORDER),
        ("PADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(Spacer(1, 8))
    story.append(adv_table)
    story.append(PageBreak())

    # --- SECTION 5: XAI FOR NON-TECHNICAL STAKEHOLDERS ---
    story.append(Paragraph("5. Explainable AI (XAI) for Non-Technical Stakeholders", h1))
    story.append(HRFlowable(width="100%", thickness=1, color=BORDER, spaceAfter=8))
    story.append(Paragraph(
        "Security alerts often require sign-off from non-technical executives, HR, or legal counsel before disrupting business "
        "operations. The TDPS computes <b>SHAP (SHapley Additive exPlanations)</b> feature attributions for every alert and "
        "translates the top-3 technical contributors into a plain-English Stakeholder Brief:",
        body,
    ))
    story.append(draw_xai_shap_chart())
    story.append(Spacer(1, 10))
    story.append(Paragraph(
        "[XAI STAKEHOLDER BRIEF | Alert EVT-2005]<br/>"
        "Affected Account (Pseudonymized): usr_d284b89ce85f<br/>"
        "Assessment: C2 Beaconing &amp; Data Exfiltration (Risk Score: 65.2/100, Confidence: 65.8%)<br/>"
        "Why the AI flagged this activity:<br/>"
        "  - Much more data leaving the company than coming in (possible data leak) (+16.0 risk pts)<br/>"
        "  - Automated, clockwork-like check-ins to an external server (+5.7 risk pts)<br/>"
        "  - Files being rapidly scrambled/encrypted on disk (+5.5 risk pts)<br/>"
        "Automated Action Taken: TIER-2 STEP-UP: Enforce MFA challenge, rate-limit egress, create SOC ticket.",
        code_style,
    ))
    story.append(PageBreak())

    # --- SECTION 6: ETHICAL & PRIVACY CONCERNS ---
    story.append(Paragraph("6. Ethical &amp; Privacy Considerations", h1))
    story.append(HRFlowable(width="100%", thickness=1, color=BORDER, spaceAfter=8))
    story.append(Paragraph(
        "<b>Concern — Employee Surveillance &amp; Algorithmic Bias:</b> Continuous monitoring of endpoint processes, DNS queries, "
        "and login geolocation risks turning a security tool into invasive workplace surveillance. Furthermore, false positives "
        "caused by legitimate remote travel or non-standard work hours can unfairly trigger account lockouts or reputational harm.",
        body,
    ))
    story.append(Paragraph("<b>Architectural Safeguards:</b>", body))
    for item in [
        "<b>Pseudonymization at Ingestion:</b> Employee identifiers are salted-SHA-256 hashed before ML storage; de-pseudonymization requires dual-control SOC + Legal approval.",
        "<b>Data Minimization &amp; TTL:</b> Raw packet/URL payloads are not retained; engineered numerical features expire after 30 days.",
        "<b>Human-in-the-Loop Governance:</b> Automated SOAR actions are strictly technical (MFA, IP block); no HR or disciplinary action can ever be triggered solely by an AI score.",
        "<b>Fairness Audits:</b> Quarterly false-positive rate audits across departments and remote-work cohorts.",
    ]:
        story.append(Paragraph(f"&bull; {item}", bullet))
    story.append(PageBreak())

    # --- SECTION 7: REFERENCE IMPLEMENTATION ---
    story.append(Paragraph("7. Reference Implementation &amp; Verification", h1))
    story.append(HRFlowable(width="100%", thickness=1, color=BORDER, spaceAfter=8))
    story.append(Paragraph(
        "A modular Python reference implementation accompanies this report in the repository (<i>src/ingestion.py</i>, "
        "<i>src/features.py</i>, <i>src/detector.py</i>, <i>src/xai.py</i>, <i>src/response.py</i>). Automated unit tests "
        "(<i>tests/test_pipeline.py</i>) verified 5/5 passing checks: PII pseudonymization, Shannon entropy DGA separation, "
        "100% detection across all 5 threat classes with 0 false positives on 25 benign baseline events, adversarial feature "
        "squeezing, and XAI/SOAR routing.",
        body,
    ))

    verify_rows = [
        ["Verification Check", "Module Tested", "Observed Result"],
        ["PII Pseudonymization", "src/ingestion.py", "PASS — Deterministic SHA-256 usr_* hash hides username"],
        ["DGA Shannon Entropy", "src/features.py", "PASS — DGA domain entropy > normal portal domain"],
        ["Top-5 Threat Detection", "src/detector.py", "PASS — 5/5 threats detected (65.2–80.0), 0 false positives"],
        ["Adversarial Feature Squeezing", "src/detector.py", "PASS — Out-of-bounds values clamped & flagged"],
        ["XAI & SOAR Routing", "src/xai.py, src/response.py", "PASS — Plain-English brief + Tier 1/2/3 playbook assigned"],
    ]
    v_table = Table(verify_rows, colWidths=[140, 125, 210])
    v_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), TEAL),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT_BG]),
        ("GRID", (0, 0), (-1, -1), 0.5, BORDER),
        ("PADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(Spacer(1, 8))
    story.append(v_table)

    doc.build(story, onFirstPage=header_footer, onLaterPages=header_footer)


if __name__ == "__main__":
    out = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "Capstone_Report_Riya_Vashistha_2301730345.pdf",
    )
    build_pdf(out)
    print(f"Generated PDF: {out}")
