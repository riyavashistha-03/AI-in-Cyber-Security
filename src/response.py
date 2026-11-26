"""Alerting, MITRE ATT&CK Mapping & Tiered SOAR Response Module."""

from dataclasses import dataclass
from typing import Dict
from .detector import DetectionResult


MITRE_MAPPING: Dict[str, str] = {
    "Ransomware & Endpoint Malware": "TA0040 Impact / T1486 Data Encrypted for Impact",
    "Credential Stuffing / Account Takeover": "TA0006 Credential Access / T1110.004 Credential Stuffing",
    "Phishing & Malicious URL Delivery": "TA0001 Initial Access / T1566 Phishing",
    "Lateral Movement & Privilege Escalation": "TA0008 Lateral Movement / T1021 Remote Services",
    "C2 Beaconing & Data Exfiltration": "TA0011 Command & Control / T1071 & TA0010 Exfiltration",
    "Anomalous / Zero-Day Activity": "TA0000 Behavioral Anomaly (Pending Triage)",
    "Benign": "None",
}


@dataclass
class AlertTicket:
    """Structured SIEM/SOAR alert ticket."""

    event_id: str
    severity: str
    threat_type: str
    mitre_technique: str
    risk_score: float
    response_playbook: str


def route_response(event_id: str, detection: DetectionResult) -> AlertTicket:
    """Assign severity and tiered SOAR response based on risk score."""
    score = detection.risk_score
    mitre = MITRE_MAPPING.get(detection.predicted_threat, "TA0000 Unknown")

    if score >= 75.0:
        severity = "CRITICAL"
        playbook = "TIER-1 AUTO-CONTAIN: Isolate host/session, block dst_ip at firewall, page SOC Lead."
    elif score >= 55.0:
        severity = "HIGH"
        playbook = "TIER-2 STEP-UP: Enforce MFA challenge, rate-limit egress, create SOC analyst ticket."
    elif score >= 35.0:
        severity = "MEDIUM"
        playbook = "TIER-3 MONITOR: Enrich telemetry and place entity on 24h watchlist."
    else:
        severity = "LOW"
        playbook = "LOG ONLY: Record baseline telemetry."

    return AlertTicket(
        event_id=event_id,
        severity=severity,
        threat_type=detection.predicted_threat,
        mitre_technique=mitre,
        risk_score=score,
        response_playbook=playbook,
    )
