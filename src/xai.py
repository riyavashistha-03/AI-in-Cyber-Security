"""Explainable AI (XAI) Translation Module.

Converts SHAP-style additive feature attributions into plain-English
explanations for non-technical stakeholders (executives, HR, legal, compliance).
"""

from typing import Dict, List, Tuple
from .detector import DetectionResult


PLAIN_ENGLISH_LABELS: Dict[str, str] = {
    "dns_subdomain_entropy": "Unusual, randomized web address pattern (common in hidden malware channels)",
    "bytes_out_in_ratio": "Much more data leaving the company than coming in (possible data leak)",
    "log_bytes_out": "Unusually large volume of outbound data transfer",
    "beacon_regularity": "Automated, clockwork-like check-ins to an external server",
    "failed_logins_5m": "Rapid burst of failed password attempts",
    "geo_distance_km": "Login attempt from an impossible travel location thousands of kilometers away",
    "file_write_entropy": "Files being rapidly scrambled/encrypted on disk (ransomware behavior)",
    "new_admin_process": "Unexpected elevated administrator program launched",
    "phishing_url_score": "Link matches known deceptive/phishing website characteristics",
}


def top_contributing_factors(
    contributions: Dict[str, float], top_k: int = 3
) -> List[Tuple[str, float, str]]:
    """Return top-k features sorted by attribution score with plain-English descriptions."""
    ranked = sorted(contributions.items(), key=lambda kv: kv[1], reverse=True)
    result: List[Tuple[str, float, str]] = []
    for name, score in ranked[:top_k]:
        if score > 0.5:
            result.append((name, score, PLAIN_ENGLISH_LABELS.get(name, name)))
    return result


def explain_to_stakeholder(
    event_id: str,
    user_hash: str,
    detection: DetectionResult,
    action_taken: str,
) -> str:
    """Generate a non-technical stakeholder alert explanation card."""
    factors = top_contributing_factors(detection.feature_contributions, top_k=3)
    bullet_lines = "\n".join(
        f"  - {desc} (Impact: +{score:.1f} risk pts)" for _, score, desc in factors
    )
    if not bullet_lines:
        bullet_lines = "  - Minor statistical deviations within normal operating bounds."

    return (
        f"[XAI STAKEHOLDER BRIEF | Alert {event_id}]\n"
        f"  Affected Account (Pseudonymized): {user_hash}\n"
        f"  Assessment: {detection.predicted_threat} "
        f"(Risk Score: {detection.risk_score:.1f}/100, Confidence: {detection.supervised_prob * 100:.1f}%)\n"
        f"  Why the AI flagged this activity:\n"
        f"{bullet_lines}\n"
        f"  Automated Action Taken: {action_taken}\n"
    )
