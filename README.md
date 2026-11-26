# AI-Based Threat Detection and Prevention System

**Author:** Riya Vashistha  
**Roll No:** 2301730345  
**Course:** AI/ML in Cybersecurity — Capstone Project  

---

## Overview

This repository contains the design report and a working reference implementation of an **AI-Based Threat Detection and Prevention System (TDPS)** tailored for a mid-sized enterprise (~500–2,000 endpoints, hybrid cloud + on-premises infrastructure).

### Key Capabilities
1. **Data Ingestion & Telemetry Normalization**: Unified ingestion schema for Network/NetFlow, Identity/Auth (IdP), Endpoint (EDR), and DNS logs.
2. **Feature Engineering Engine**: Extracts behavioral, statistical, and information-theoretic features (Shannon entropy, beaconing periodicity, login velocity, byte asymmetry).
3. **Hybrid AI/ML Detection Engine**:
   - **Supervised Risk Scoring**: Weighted behavioral & signature-aware classifier for known attack patterns (Credential Stuffing, C2 Beaconing, Ransomware, Lateral Movement, Phishing).
   - **Unsupervised Anomaly Detection**: Z-score / Isolation-style multi-dimensional deviation scoring for zero-day threats.
4. **Adversarial Robustness Module**: Input sanitization, feature-range clamping, and ensemble agreement checks to mitigate evasion attacks.
5. **Explainable AI (XAI) Translator**: Generates SHAP-style feature attributions and translates technical alerts into plain-English summaries for non-technical stakeholders.
6. **Automated Alerting & SOAR Response**: Tiered response engine (Log/Monitor, MFA Challenge/Rate-Limit, Host Isolation/IP Block) with human-in-the-loop escalation.

---

## Project Structure

```text
ai-threat-detection-system/
├── README.md
├── requirements.txt
├── Capstone_Report_Riya_Vashistha_2301730345.pdf   # Full 120-mark Design Report (PDF)
├── src/
│   ├── __init__.py
│   ├── ingestion.py          # Telemetry schema & synthetic enterprise log generator
│   ├── features.py           # Feature engineering (entropy, periodicity, velocity)
│   ├── detector.py           # Hybrid ML/anomaly detection & adversarial defense
│   ├── xai.py                # Explainable AI (SHAP-style attribution + executive summary)
│   ├── response.py           # Alerting, MITRE ATT&CK mapping & tiered SOAR playbooks
│   └── main.py               # End-to-end pipeline demonstration
├── scripts/
│   └── generate_report.py    # Script used to build the PDF design report
└── tests/
    └── test_pipeline.py      # Unit tests for features, detection, XAI, and response
```

---

## Quick Start

```bash
# Run the end-to-end simulation pipeline
python -m src.main

# Run unit tests
python -m unittest discover -s tests -v
```
