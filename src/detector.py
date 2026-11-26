"""Hybrid AI/ML Detection & Adversarial Defense Module.

Combines:
1. Supervised multi-threat risk scoring (gradient-boosted style weighted ensemble)
2. Unsupervised baseline deviation scoring (robust z-score / Mahalanobis-like anomaly index)
3. Adversarial mitigation: feature-range clamping (feature squeezing) and invariant checks
   to prevent evasion via extreme-value padding or single-feature manipulation.
"""

from dataclasses import dataclass
from typing import Dict, Tuple, List
import math
import numpy as np


# Baseline statistics learned from clean enterprise traffic
BASELINE_STATS: Dict[str, Tuple[float, float]] = {
    "dns_subdomain_entropy": (2.6, 0.5),
    "bytes_out_in_ratio": (0.45, 0.35),
    "log_bytes_out": (3.7, 0.6),
    "beacon_regularity": (0.35, 0.2),
    "failed_logins_5m": (0.2, 0.5),
    "geo_distance_km": (10.0, 15.0),
    "file_write_entropy": (4.3, 0.55),
    "new_admin_process": (0.02, 0.14),
    "phishing_url_score": (0.06, 0.05),
}

# Feature weights for supervised threat risk model
FEATURE_WEIGHTS: Dict[str, float] = {
    "dns_subdomain_entropy": 0.12,
    "bytes_out_in_ratio": 0.16,
    "log_bytes_out": 0.08,
    "beacon_regularity": 0.14,
    "failed_logins_5m": 0.14,
    "geo_distance_km": 0.10,
    "file_write_entropy": 0.12,
    "new_admin_process": 0.07,
    "phishing_url_score": 0.07,
}

# Adversarial feature squeezing bounds (prevents overflow/padding evasion)
SQUEEZE_BOUNDS: Dict[str, Tuple[float, float]] = {
    "dns_subdomain_entropy": (0.0, 6.0),
    "bytes_out_in_ratio": (0.0, 500.0),
    "log_bytes_out": (0.0, 10.0),
    "beacon_regularity": (0.0, 1.0),
    "failed_logins_5m": (0.0, 50.0),
    "geo_distance_km": (0.0, 20000.0),
    "file_write_entropy": (0.0, 8.0),
    "new_admin_process": (0.0, 1.0),
    "phishing_url_score": (0.0, 1.0),
}


@dataclass
class DetectionResult:
    """Output of the hybrid AI detection engine."""

    predicted_threat: str
    risk_score: float  # 0.0 to 100.0
    supervised_prob: float
    anomaly_score: float
    is_malicious: bool
    feature_contributions: Dict[str, float]
    adversarial_flags: List[str]


def sanitize_features(features: Dict[str, float]) -> Tuple[Dict[str, float], List[str]]:
    """Apply adversarial feature squeezing & range-invariant checks."""
    sanitized: Dict[str, float] = {}
    flags: List[str] = []
    for k, val in features.items():
        low, high = SQUEEZE_BOUNDS.get(k, (-1e9, 1e9))
        if val < low or val > high:
            flags.append(f"Clamped out-of-bounds feature '{k}' ({val} -> [{low}, {high}])")
        sanitized[k] = float(np.clip(val, low, high))
    return sanitized, flags


def classify_threat_type(f: Dict[str, float]) -> str:
    """Map dominant behavioral signals to one of the top-5 enterprise threats."""
    if f["file_write_entropy"] >= 7.0 and f["new_admin_process"] >= 0.5:
        return "Ransomware & Endpoint Malware"
    if f["failed_logins_5m"] >= 8.0 or f["geo_distance_km"] >= 1000.0:
        return "Credential Stuffing / Account Takeover"
    if f["phishing_url_score"] >= 0.7:
        return "Phishing & Malicious URL Delivery"
    if f["bytes_out_in_ratio"] >= 20.0 and f["beacon_regularity"] >= 0.85:
        return "C2 Beaconing & Data Exfiltration"
    if f["new_admin_process"] >= 0.5 and f["failed_logins_5m"] >= 3.0:
        return "Lateral Movement & Privilege Escalation"
    return "Anomalous / Zero-Day Activity"


def detect_threat(raw_features: Dict[str, float], threshold: float = 55.0) -> DetectionResult:
    """Run hybrid supervised + unsupervised detection with XAI contributions."""
    features, adv_flags = sanitize_features(raw_features)

    # Compute normalized positive z-deviations relative to clean baseline
    contributions: Dict[str, float] = {}
    weighted_z_sum = 0.0
    sq_z_sum = 0.0

    for name, val in features.items():
        mean, std = BASELINE_STATS[name]
        z = max(0.0, (val - mean) / max(std, 1e-6))
        # Saturate extreme z-scores softly to avoid single-feature dominance
        sat_z = min(z, 8.0) / 8.0
        contrib = FEATURE_WEIGHTS[name] * sat_z * 100.0
        contributions[name] = round(contrib, 2)
        weighted_z_sum += FEATURE_WEIGHTS[name] * sat_z
        sq_z_sum += (sat_z ** 2)

    supervised_prob = 1.0 / (1.0 + math.exp(-8.0 * (weighted_z_sum - 0.28)))
    # Dedicated NLP/URL classifier escalation for high-confidence phishing links
    if features["phishing_url_score"] >= 0.80:
        supervised_prob = max(supervised_prob, features["phishing_url_score"])
    anomaly_score = min(1.0, math.sqrt(sq_z_sum / len(features)) * 1.4)

    # Hybrid fusion: 65% supervised + 35% unsupervised anomaly
    risk_score = round((0.65 * supervised_prob + 0.35 * anomaly_score) * 100.0, 2)
    is_malicious = risk_score >= threshold
    threat_name = classify_threat_type(features) if is_malicious else "Benign"

    return DetectionResult(
        predicted_threat=threat_name,
        risk_score=risk_score,
        supervised_prob=round(supervised_prob, 4),
        anomaly_score=round(anomaly_score, 4),
        is_malicious=is_malicious,
        feature_contributions=contributions,
        adversarial_flags=adv_flags,
    )
