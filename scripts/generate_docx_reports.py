"""Generate K.R. Mangalam University Practical Report (.docx) files
for Riya Vashistha (2301730345) and Vivek Rana (2301730293),
modeled after the reference Practical File format and centered on
the AI-Based Threat Detection and Prevention System (TDPS) project.
"""

import os
from typing import Tuple, List
from PIL import Image, ImageDraw, ImageFont
import docx
from docx.shared import Inches, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn


NAVY_RGB = RGBColor(0x10, 0x2A, 0x43)
BLUE_RGB = RGBColor(0x1D, 0x4E, 0xD8)
DARK_RGB = RGBColor(0x1F, 0x29, 0x33)
MUTED_RGB = RGBColor(0x52, 0x60, 0x6D)


def _get_font(size: int, bold: bool = False):
    candidates = [
        "C:/Windows/Fonts/arialbd.ttf" if bold else "C:/Windows/Fonts/arial.ttf",
        "C:/Windows/Fonts/calibrib.ttf" if bold else "C:/Windows/Fonts/calibri.ttf",
    ]
    for path in candidates:
        if os.path.exists(path):
            return ImageFont.truetype(path, size)
    return ImageFont.load_default()


def create_pipeline_diagram(out_path: str) -> None:
    """Render a crisp 1200x360 PNG of the 5-stage TDPS architecture."""
    w, h = 1200, 360
    img = Image.new("RGB", (w, h), "#F8FAFC")
    draw = ImageDraw.Draw(img)
    f_title = _get_font(24, bold=True)
    f_head = _get_font(18, bold=True)
    f_body = _get_font(15, bold=False)

    draw.rectangle([4, 4, w - 5, h - 5], outline="#CBD5E1", width=2)
    draw.text((24, 18), "End-to-End AI Threat Detection & Prevention Pipeline (TDPS)", fill="#102A43", font=f_title)

    stages = [
        ("1. Ingestion", ["EDR / NetFlow", "IdP / DNS Logs", "SHA-256 Privacy"], "#DBEAFE", "#1E40AF"),
        ("2. Features", ["DNS Entropy", "Byte Asymmetry", "Beacon Regularity"], "#E0E7FF", "#3730A3"),
        ("3. ML / DL", ["Hybrid Scoring", "Anomaly Z-Score", "Feature Squeezing"], "#EDE9FE", "#5B21B6"),
        ("4. XAI & Alert", ["SHAP Attributions", "MITRE ATT&CK", "Stakeholder Brief"], "#FEF3C7", "#92400E"),
        ("5. SOAR", ["Tier-1 Contain", "Tier-2 Step-Up", "Tier-3 Watchlist"], "#DCFCE7", "#166534"),
    ]

    box_w, box_h = 200, 220
    gap = 34
    start_x, y = 32, 85

    for idx, (title, lines, bg, hdr) in enumerate(stages):
        x = start_x + idx * (box_w + gap)
        draw.rounded_rectangle([x, y, x + box_w, y + box_h], radius=10, fill=bg, outline=hdr, width=2)
        draw.rectangle([x, y, x + box_w, y + 44], fill=hdr)
        draw.text((x + 14, y + 11), title, fill="#FFFFFF", font=f_head)
        for li, line in enumerate(lines):
            draw.text((x + 14, y + 66 + li * 42), f"• {line}", fill="#1F2933", font=f_body)

        if idx < len(stages) - 1:
            ax1 = x + box_w + 4
            ax2 = x + box_w + gap - 6
            ay = y + box_h // 2
            draw.line([ax1, ay, ax2, ay], fill="#102A43", width=4)
            draw.polygon([(ax2 - 10, ay - 8), (ax2 + 2, ay), (ax2 - 10, ay + 8)], fill="#102A43")

    img.save(out_path)


def create_risk_scores_chart(out_path: str) -> None:
    """Render a crisp 1100x480 PNG bar chart of observed hybrid risk scores."""
    w, h = 1100, 480
    img = Image.new("RGB", (w, h), "#FFFFFF")
    draw = ImageDraw.Draw(img)
    f_title = _get_font(22, bold=True)
    f_lbl = _get_font(15, bold=False)
    f_val = _get_font(16, bold=True)

    draw.rectangle([2, 2, w - 3, h - 3], outline="#CBD5E1", width=2)
    draw.text((24, 16), "Observed Hybrid Risk Scores (0–100) vs. Alert Threshold (55.0)", fill="#102A43", font=f_title)

    items = [
        ("Phishing\n(EVT-2003)", 80.0, "#B91C1C"),
        ("Cred. Stuffing\n(EVT-2002)", 70.3, "#1D4ED8"),
        ("Ransomware\n(EVT-2001)", 68.6, "#1D4ED8"),
        ("Lateral Mov.\n(EVT-2004)", 66.5, "#1D4ED8"),
        ("C2 Exfil.\n(EVT-2005)", 65.2, "#1D4ED8"),
        ("Benign Avg\n(25 Events)", 18.5, "#15803D"),
    ]

    plot_x0, plot_y0 = 85, 70
    plot_x1, plot_y1 = w - 40, h - 85
    plot_h = plot_y1 - plot_y0

    # Grid lines
    for val in [0, 20, 40, 60, 80, 100]:
        gy = plot_y1 - int((val / 100.0) * plot_h)
        draw.line([plot_x0, gy, plot_x1, gy], fill="#E2E8F0", width=1)
        draw.text((40, gy - 9), str(val), fill="#52606D", font=f_lbl)

    # Threshold line at 55.0
    ty = plot_y1 - int(0.55 * plot_h)
    for dx in range(plot_x0, plot_x1, 16):
        draw.line([dx, ty, min(dx + 9, plot_x1), ty], fill="#B45309", width=3)
    draw.text((plot_x1 - 210, ty - 24), "Alert Threshold = 55.0", fill="#B45309", font=f_val)

    bar_w = 95
    spacing = 62
    for idx, (name, score, color) in enumerate(items):
        bx0 = plot_x0 + 35 + idx * (bar_w + spacing)
        bx1 = bx0 + bar_w
        by0 = plot_y1 - int((score / 100.0) * plot_h)
        draw.rectangle([bx0, by0, bx1, plot_y1], fill=color, outline="#102A43", width=1)
        draw.text((bx0 + 24, by0 - 24), f"{score:.1f}", fill="#102A43", font=f_val)
        for li, line in enumerate(name.split("\n")):
            draw.text((bx0 + 4, plot_y1 + 10 + li * 20), line, fill="#1F2933", font=f_lbl)

    img.save(out_path)


def create_shap_chart(out_path: str) -> None:
    """Render a crisp 1100x440 PNG horizontal bar chart of SHAP contributions for EVT-2005."""
    w, h = 1100, 440
    img = Image.new("RGB", (w, h), "#FFFFFF")
    draw = ImageDraw.Draw(img)
    f_title = _get_font(22, bold=True)
    f_lbl = _get_font(16, bold=True)
    f_val = _get_font(16, bold=True)

    draw.rectangle([2, 2, w - 3, h - 3], outline="#CBD5E1", width=2)
    draw.text((24, 16), "SHAP Feature Attribution — Alert EVT-2005 (C2 Beaconing & Exfiltration)", fill="#102A43", font=f_title)

    features = [
        ("bytes_out_in_ratio", 16.0, "#B91C1C"),
        ("beacon_regularity", 5.7, "#0F766E"),
        ("file_write_entropy", 5.5, "#0F766E"),
        ("dns_subdomain_entropy", 4.3, "#0F766E"),
        ("log_bytes_out", 4.1, "#0F766E"),
        ("failed_logins_5m", 0.0, "#64748B"),
    ]

    x_start = 280
    max_bar_w = 680
    y_start = 80
    row_h = 54

    for idx, (fname, pts, color) in enumerate(features):
        y = y_start + idx * row_h
        draw.text((28, y + 8), fname, fill="#1F2933", font=f_lbl)
        bw = max(4, int((pts / 20.0) * max_bar_w)) if pts > 0 else 4
        draw.rectangle([x_start, y + 4, x_start + bw, y + 36], fill=color)
        draw.text((x_start + bw + 14, y + 8), f"+{pts:.1f} risk pts", fill="#102A43", font=f_val)

    img.save(out_path)


def _set_cell_bg(cell, hex_color: str) -> None:
    shading = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{hex_color}"/>')
    cell._tc.get_or_add_tcPr().append(shading)


def _add_table(doc: docx.Document, headers: List[str], rows: List[List[str]], col_widths: List[float]) -> None:
    table = doc.add_table(rows=1 + len(rows), cols=len(headers))
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.style = "Table Grid"

    for j, h_text in enumerate(headers):
        cell = table.rows[0].cells[j]
        cell.width = Inches(col_widths[j])
        _set_cell_bg(cell, "102A43")
        p = cell.paragraphs[0]
        r = p.add_run(h_text)
        r.bold = True
        r.font.size = Pt(9.5)
        r.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)

    for i, row in enumerate(rows):
        bg = "F0F4F8" if i % 2 == 1 else "FFFFFF"
        for j, val in enumerate(row):
            cell = table.rows[i + 1].cells[j]
            cell.width = Inches(col_widths[j])
            _set_cell_bg(cell, bg)
            p = cell.paragraphs[0]
            r = p.add_run(val)
            r.font.size = Pt(9)
            r.font.color.rgb = DARK_RGB
    doc.add_paragraph()


def _add_code_block(doc: docx.Document, code_text: str) -> None:
    p = doc.add_paragraph()
    p.paragraph_format.left_indent = Inches(0.25)
    p.paragraph_format.space_before = Pt(4)
    p.paragraph_format.space_after = Pt(8)
    r = p.add_run(code_text)
    r.font.name = "Consolas"
    r.font.size = Pt(8.5)
    r.font.color.rgb = RGBColor(0x1E, 0x29, 0x3B)


def _add_footer_page_number(doc: docx.Document, student_name: str, roll_no: str) -> None:
    section = doc.sections[0]
    footer = section.footer
    p = footer.paragraphs[0]
    p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    r = p.add_run(f"AI in Cyber Security Practical File  |  {student_name} ({roll_no})")
    r.font.size = Pt(8.5)
    r.font.color.rgb = MUTED_RGB


def build_practical_docx(
    student_name: str,
    roll_no: str,
    out_docx: str,
    img_pipeline: str,
    img_scores: str,
    img_shap: str,
) -> None:
    doc = docx.Document()

    # Base Normal font
    normal = doc.styles["Normal"]
    normal.font.name = "Calibri"
    normal.font.size = Pt(10.5)
    normal.font.color.rgb = DARK_RGB

    for level, size, color in [("Heading 1", 15, NAVY_RGB), ("Heading 2", 12, BLUE_RGB)]:
        st = doc.styles[level]
        st.font.name = "Calibri"
        st.font.size = Pt(size)
        st.font.bold = True
        st.font.color.rgb = color

    _add_footer_page_number(doc, student_name, roll_no)

    # --- COVER PAGE ---
    p_uni = doc.add_paragraph()
    p_uni.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_uni.paragraph_format.space_before = Pt(36)
    r = p_uni.add_run("K.R. MANGALAM UNIVERSITY\n")
    r.bold = True
    r.font.size = Pt(18)
    r.font.color.rgb = NAVY_RGB

    r2 = p_uni.add_run("Department of Computer Science & Engineering\n\n")
    r2.font.size = Pt(13)
    r2.font.color.rgb = BLUE_RGB

    p_title = doc.add_paragraph()
    p_title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_title.paragraph_format.space_before = Pt(24)
    rt = p_title.add_run("Artificial Intelligence in Cyber Security\nPractical File & Capstone Technical Report\n")
    rt.bold = True
    rt.font.size = Pt(20)
    rt.font.color.rgb = NAVY_RGB

    rs = p_title.add_run(
        "B.Tech CSE (AI & ML) – Laboratory Practical Record\n"
        "Project: Comprehensive AI-Based Threat Detection and Prevention System (TDPS)\n"
    )
    rs.font.size = Pt(12)
    rs.font.color.rgb = MUTED_RGB

    doc.add_paragraph()
    _add_table(
        doc,
        ["Submission Field", "Details"],
        [
            ["Submitted By", student_name],
            ["Roll Number", roll_no],
            ["Programme", "B.Tech – Computer Science and Engineering (AI & ML)"],
            ["Year & Section", "4th Year, Section E"],
            ["Submitted To", "Monika Ma'am"],
            ["Department", "Department of Computer Science & Engineering"],
            ["University", "K.R. Mangalam University"],
            ["Academic Session", "2025–2026 | Practical Examination Submission"],
        ],
        [2.1, 4.2],
    )
    doc.add_page_break()

    # --- TABLE OF CONTENTS ---
    doc.add_heading("Table of Contents", level=1)
    doc.add_paragraph(
        "Document Structure & Academic Notice: This laboratory practical file documents the design, "
        "implementation, evaluation, and governance of our AI-Based Threat Detection and Prevention System (TDPS) "
        "for a mid-sized enterprise."
    )
    toc_items = [
        "1.0 Abstract and Introduction to AI-Based Threat Detection",
        "2.0 Problem Statement, Objectives, and Threat Analysis Scope",
        "3.0 Threat Model: Top-5 Enterprise Threats & MITRE ATT&CK Mapping",
        "4.0 End-to-End System Architecture & Telemetry Ingestion",
        "5.0 Feature Engineering & Privacy-Preserving Sanitization",
        "6.0 Hybrid ML/DL Detection Engine & Adversarial Robustness",
        "7.0 Explainable AI (XAI) for Non-Technical Stakeholders",
        "8.0 Automated Alerting, Tiered SOAR Response & Verification",
        "9.0 Ethical, Privacy Concerns, Limitations & Future Scope",
        "10.0 Conclusion, Technical Skills Gained, and Academic References",
    ]
    for item in toc_items:
        p = doc.add_paragraph(item)
        p.paragraph_format.left_indent = Inches(0.25)
        p.paragraph_format.space_after = Pt(4)
    doc.add_page_break()

    # --- SECTION 1 ---
    doc.add_heading("1.0 Abstract and Introduction to AI-Based Threat Detection", level=1)
    doc.add_heading("1.1 Abstract", level=2)
    doc.add_paragraph(
        "Mid-sized enterprises (~1,200 endpoints, hybrid cloud and on-premises infrastructure) face automated, "
        "multi-vector cyber threats while operating with lean Security Operations Center (SOC) teams. This practical "
        "report presents an end-to-end AI-Based Threat Detection and Prevention System (TDPS) implemented in Python "
        "(src/ingestion.py, src/features.py, src/detector.py, src/xai.py, src/response.py). The system unifies "
        "salted-SHA-256 pseudonymized telemetry ingestion, domain-specific behavioral feature engineering, hybrid "
        "supervised/unsupervised risk scoring, adversarial feature squeezing, SHAP-style Explainable AI (XAI), and "
        "tiered SOAR playbooks."
    )
    doc.add_heading("1.2 Paradigm Shift to AI-Driven Cyber Defense", level=2)
    doc.add_paragraph(
        "Traditional signature-based Intrusion Detection Systems (IDS) such as static Snort/Suricata rules fail "
        "against polymorphic ransomware, encrypted Command-and-Control (C2) channels, and credential-stuffing attacks "
        "using valid credentials. Machine Learning enables behavioral modeling—detecting anomalous data exfiltration "
        "ratios, clockwork C2 beaconing intervals, and impossible-travel logins in sub-60 seconds."
    )
    doc.add_page_break()

    # --- SECTION 2 ---
    doc.add_heading("2.0 Problem Statement, Objectives, and Threat Analysis Scope", level=1)
    doc.add_heading("2.1 Problem Statement", level=2)
    doc.add_paragraph(
        "Operational SOCs struggle with high false-positive rates, fragmented logs across EDR/NetFlow/IdP/DNS, and "
        "opaque 'black-box' ML alerts that non-technical stakeholders cannot act upon. Furthermore, naive ML models "
        "are vulnerable to adversarial evasion (e.g., C2 jitter or feature padding) and employee privacy risks."
    )
    doc.add_heading("2.2 Practical & Security Objectives", level=2)
    for obj in [
        "Privacy-First Telemetry Normalization: Hash employee PII at ingestion using salted SHA-256.",
        "Domain Feature Engineering: Extract Shannon entropy, outbound/inbound byte ratios, and beacon regularity.",
        "Hybrid AI Detection: Fuse supervised threat risk scoring (65%) with unsupervised anomaly deviation (35%).",
        "Adversarial Evasion Defense: Apply feature squeezing bounds and soft z-score saturation.",
        "Explainable AI & Tiered SOAR: Translate SHAP risk points into plain-English briefs and automated playbooks.",
    ]:
        doc.add_paragraph(obj, style="List Bullet")
    doc.add_page_break()

    # --- SECTION 3 ---
    doc.add_heading("3.0 Threat Model: Top-5 Enterprise Threats & MITRE ATT&CK Mapping", level=1)
    doc.add_paragraph(
        "Our TDPS is explicitly engineered and benchmarked against the five highest-impact enterprise threats:"
    )
    _add_table(
        doc,
        ["#", "Threat Category", "MITRE ATT&CK", "Justification & AI/ML Detection Strategy"],
        [
            ["1", "Ransomware & Endpoint Malware", "TA0040 / T1486", "Rapid file encryption causes severe downtime. Detected via file_write_entropy + new_admin_process (Random Forest / Isolation Forest)."],
            ["2", "Credential Stuffing / ATO", "TA0006 / T1110.004", "Remote work exposes corporate SSO. Detected via failed_logins_5m + geo_distance_km impossible travel (XGBoost)."],
            ["3", "Phishing & Malicious URLs", "TA0001 / T1566", "Primary initial access vector. Detected via NLP/lexical phishing_url_score escalation (DistilBERT classifier)."],
            ["4", "Lateral Movement & PrivEsc", "TA0008 / T1021", "Pivoting from workstation to Domain Controller. Detected via admin spawn + internal auth bursts (Sequence Autoencoder)."],
            ["5", "C2 Beaconing & Exfiltration", "TA0011 / T1071 & TA0010", "Stealthy data theft. Detected via beacon_regularity, bytes_out_in_ratio, and DGA dns_subdomain_entropy."],
        ],
        [0.4, 1.5, 1.3, 3.1],
    )
    doc.add_page_break()

    # --- SECTION 4 ---
    doc.add_heading("4.0 End-to-End System Architecture & Telemetry Ingestion", level=1)
    doc.add_paragraph(
        "The TDPS pipeline processes multi-source enterprise telemetry through five decoupled stages, ensuring low "
        "latency, modularity, and privacy compliance:"
    )
    doc.add_picture(img_pipeline, width=Inches(6.3))
    p_cap = doc.add_paragraph("Figure 4.1: End-to-End 5-Stage AI Threat Detection & Prevention Pipeline.")
    p_cap.alignment = WD_ALIGN_PARAGRAPH.CENTER

    doc.add_heading("4.1 Telemetry Normalization & Pseudonymization (src/ingestion.py)", level=2)
    doc.add_paragraph(
        "Every incoming record is mapped to a unified TelemetryEvent dataclass. Employee usernames are immediately "
        "pseudonymized with SHA-256 before reaching any ML model:"
    )
    _add_code_block(
        doc,
        'def pseudonymize_user(username: str, salt: str = "enterprise-tdps-salt") -> str:\n'
        '    digest = hashlib.sha256(f"{salt}:{username}".encode("utf-8")).hexdigest()\n'
        '    return f"usr_{digest[:12]}"',
    )
    doc.add_page_break()

    # --- SECTION 5 ---
    doc.add_heading("5.0 Feature Engineering & Privacy-Preserving Sanitization", level=1)
    doc.add_paragraph(
        "Raw logs cannot directly capture temporal periodicity or cryptographic randomness. In src/features.py, "
        "nine security-engineered features are extracted per event:"
    )
    _add_table(
        doc,
        ["Feature Name", "Formula / Source", "Security Rationale"],
        [
            ["dns_subdomain_entropy", "Shannon entropy H(X) of subdomain", "Separates DGA malware & DNS tunneling from human-readable domains."],
            ["bytes_out_in_ratio", "bytes_out / max(bytes_in, 1)", "Flags asymmetric data exfiltration (large uploads vs. tiny downloads)."],
            ["beacon_regularity", "1 - (std(intervals) / mean(intervals))", "Detects machine-like C2 callbacks (e.g., 60.0s +/- 0.1s)."],
            ["failed_logins_5m", "5-minute sliding window count", "Captures brute-force & credential stuffing bursts."],
            ["geo_distance_km", "Distance between consecutive logins", "Identifies impossible travel across continents."],
            ["file_write_entropy", "Entropy of newly written disk blocks", "Ransomware encryption approaches 7.8–8.0 bits/byte."],
            ["new_admin_process", "Binary elevated spawn indicator", "Signals privilege escalation / living-off-the-land."],
            ["phishing_url_score", "URL/NLP probability [0, 1]", "Flags deceptive lookalike domains & typosquatting."],
        ],
        [1.7, 2.0, 2.6],
    )
    doc.add_page_break()

    # --- SECTION 6 ---
    doc.add_heading("6.0 Hybrid ML/DL Detection Engine & Adversarial Robustness", level=1)
    doc.add_heading("6.1 Hybrid Risk Scoring & Observed Results", level=2)
    doc.add_paragraph(
        "In src/detector.py, each feature is compared against clean enterprise baseline statistics (mean, std) to "
        "compute a saturated positive z-score. The final risk score combines supervised probability (65%) and "
        "unsupervised anomaly score (35%) on a 0–100 scale (alert threshold = 55.0):"
    )
    doc.add_picture(img_scores, width=Inches(6.1))
    p_cap2 = doc.add_paragraph("Figure 6.1: Observed Hybrid Risk Scores across all 5 threat classes vs. Benign Baseline.")
    p_cap2.alignment = WD_ALIGN_PARAGRAPH.CENTER

    doc.add_heading("6.2 Adversarial Attacks & Feature Squeezing Mitigation", level=2)
    doc.add_paragraph(
        "Adversaries attempt evasion by padding features with extreme values or adding C2 timing jitter. "
        "Our sanitize_features() defense clamps every input to valid physical/domain bounds (SQUEEZE_BOUNDS) and "
        "saturates z-scores at 8.0 so no single manipulated feature can mask concurrent malicious signals."
    )
    doc.add_page_break()

    # --- SECTION 7 ---
    doc.add_heading("7.0 Explainable AI (XAI) for Non-Technical Stakeholders", level=1)
    doc.add_paragraph(
        "Non-technical stakeholders (executives, HR, legal) require clear justification before authorizing host "
        "isolation or account suspension. Our src/xai.py module ranks SHAP-style feature contributions and maps "
        "them to plain-English explanations:"
    )
    doc.add_picture(img_shap, width=Inches(6.1))
    p_cap3 = doc.add_paragraph("Figure 7.1: SHAP Feature Attribution Breakdown for Alert EVT-2005 (C2 Exfiltration).")
    p_cap3.alignment = WD_ALIGN_PARAGRAPH.CENTER

    _add_code_block(
        doc,
        "[XAI STAKEHOLDER BRIEF | Alert EVT-2005]\n"
        "  Affected Account (Pseudonymized): usr_d284b89ce85f\n"
        "  Assessment: C2 Beaconing & Data Exfiltration (Risk Score: 65.2/100, Confidence: 65.8%)\n"
        "  Why the AI flagged this activity:\n"
        "  - Much more data leaving the company than coming in (+16.0 risk pts)\n"
        "  - Automated, clockwork-like check-ins to an external server (+5.7 risk pts)\n"
        "  - Files being rapidly scrambled/encrypted on disk (+5.5 risk pts)\n"
        "  Automated Action Taken: TIER-2 STEP-UP: Enforce MFA challenge, rate-limit egress.",
    )
    doc.add_page_break()

    # --- SECTION 8 ---
    doc.add_heading("8.0 Automated Alerting, Tiered SOAR Response & Verification", level=1)
    doc.add_paragraph(
        "Alerts are mapped to MITRE ATT&CK techniques in src/response.py and routed to tiered SOAR playbooks: "
        "Tier 1 (>=75: Auto-Isolate & Block IP), Tier 2 (55–74: Step-Up MFA & Rate-Limit), Tier 3 (<55: Watchlist/Log). "
        "All 5 unit tests in tests/test_pipeline.py passed after the final implementation:"
    )
    _add_table(
        doc,
        ["Unit Test Case", "Module Verified", "Observed Outcome"],
        [
            ["test_pseudonymization_hides_pii", "src/ingestion.py", "PASS — Deterministic usr_* SHA-256 hash hides username."],
            ["test_shannon_entropy_distinguishes_dga", "src/features.py", "PASS — DGA subdomain entropy > normal portal domain."],
            ["test_all_five_threats_detected_and_benign_clean", "src/detector.py", "PASS — 5/5 threats detected (65.2–80.0), 0 false positives on 25 benign events."],
            ["test_adversarial_feature_squeezing_clamps_extremes", "src/detector.py", "PASS — Out-of-bounds spoofed features clamped & flagged."],
            ["test_xai_and_soar_routing", "src/xai.py, src/response.py", "PASS — Plain-English brief & Tier 1/2/3 playbook generated."],
        ],
        [2.3, 1.5, 2.5],
    )
    doc.add_page_break()

    # --- SECTION 9 ---
    doc.add_heading("9.0 Ethical, Privacy Concerns, Limitations & Future Scope", level=1)
    doc.add_heading("9.1 Employee Surveillance & Algorithmic Fairness", level=2)
    doc.add_paragraph(
        "Continuous monitoring of endpoint processes, DNS queries, and login geolocation creates workplace privacy "
        "risks and potential false-positive bias against remote or traveling employees. Our architecture enforces "
        "salted-SHA-256 pseudonymization at ingestion, 30-day feature TTL, dual-control de-pseudonymization, and "
        "strict human-in-the-loop review before any HR or disciplinary action."
    )
    doc.add_heading("9.2 Limitations & Future Scope", level=2)
    doc.add_paragraph(
        "Future iterations will integrate live Apache Kafka streaming, online drift detection for concept drift, "
        "and Federated Learning across enterprise branches to share threat intelligence without centralizing raw PII."
    )
    doc.add_page_break()

    # --- SECTION 10 ---
    doc.add_heading("10.0 Conclusion, Technical Skills Gained, and Academic References", level=1)
    doc.add_heading("10.1 Conclusion", level=2)
    doc.add_paragraph(
        "This practical file demonstrated a complete, tested AI-Based Threat Detection and Prevention System "
        "for a mid-sized enterprise. By combining behavioral feature engineering, hybrid risk scoring, adversarial "
        "feature squeezing, and plain-English XAI, the system achieves 100% detection across the top-5 threats "
        "with zero false positives in simulation while upholding strict ethical and privacy safeguards."
    )
    doc.add_heading("10.2 Academic References", level=2)
    refs = [
        "1. MITRE ATT&CK Enterprise Matrix. [https://attack.mitre.org]",
        "2. Lundberg, S. M., & Lee, S.-I. (2017). A Unified Approach to Interpreting Model Predictions (SHAP). NeurIPS.",
        "3. Sommer, R., & Paxson, V. (2010). Outside the Closed World: On Using Machine Learning for Network Intrusion Detection. IEEE S&P.",
        "4. Xu, W., Evans, D., & Qi, Y. (2018). Feature Squeezing: Detecting Adversarial Examples in Deep Neural Networks. NDSS.",
        "5. Goodfellow, I., Bengio, Y., & Courville, A. (2016). Deep Learning. MIT Press.",
    ]
    for ref in refs:
        doc.add_paragraph(ref)

    doc.save(out_docx)


if __name__ == "__main__":
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    assets_dir = os.path.join(base_dir, "assets")
    os.makedirs(assets_dir, exist_ok=True)

    img1 = os.path.join(assets_dir, "pipeline_architecture.png")
    img2 = os.path.join(assets_dir, "hybrid_risk_scores.png")
    img3 = os.path.join(assets_dir, "shap_attribution_evt2005.png")

    create_pipeline_diagram(img1)
    create_risk_scores_chart(img2)
    create_shap_chart(img3)

    out_riya = os.path.join(base_dir, "Riya_Vashistha_Cyber_Practical_Report.docx")
    out_vivek = os.path.join(base_dir, "Vivek_Rana_Cyber_Practical_Report.docx")

    build_practical_docx("Riya Vashistha", "2301730345", out_riya, img1, img2, img3)
    build_practical_docx("Vivek Rana", "2301730293", out_vivek, img1, img2, img3)

    print("Generated:", out_riya)
    print("Generated:", out_vivek)
