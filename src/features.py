"""Feature Engineering Engine.

Transforms raw normalized telemetry into security-relevant ML features:
- Shannon entropy of DNS subdomains (detects DGA & DNS tunneling)
- Outbound-to-inbound byte ratio (detects data exfiltration)
- Beaconing periodicity (coefficient of variation of callback intervals)
- Authentication velocity & impossible-travel distance
- Endpoint file-write entropy & privilege escalation indicators
"""

from dataclasses import dataclass
from typing import Dict
import math
import numpy as np

from .ingestion import TelemetryEvent


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits/char) of a string such as a DNS subdomain."""
    if not text:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def extract_features(event: TelemetryEvent) -> Dict[str, float]:
    """Compute engineered feature vector from a TelemetryEvent."""
    subdomain = event.dst_domain.split(".")[0] if "." in event.dst_domain else event.dst_domain
    dns_entropy = shannon_entropy(subdomain)

    bytes_ratio = event.bytes_out / max(float(event.bytes_in), 1.0)
    log_bytes_out = math.log10(max(event.bytes_out, 1))

    if len(event.beacon_intervals_sec) >= 2:
        arr = np.array(event.beacon_intervals_sec, dtype=float)
        mean_iv = float(np.mean(arr))
        std_iv = float(np.std(arr))
        # Lower CV indicates machine-like periodic beaconing
        beacon_regularity = max(0.0, 1.0 - (std_iv / max(mean_iv, 1e-6)))
    else:
        beacon_regularity = 0.0

    return {
        "dns_subdomain_entropy": round(dns_entropy, 4),
        "bytes_out_in_ratio": round(min(bytes_ratio, 1000.0), 4),
        "log_bytes_out": round(log_bytes_out, 4),
        "beacon_regularity": round(beacon_regularity, 4),
        "failed_logins_5m": float(event.failed_logins_5m),
        "geo_distance_km": float(event.geo_distance_km),
        "file_write_entropy": float(event.file_write_entropy),
        "new_admin_process": 1.0 if event.new_admin_process else 0.0,
        "phishing_url_score": float(event.phishing_url_score),
    }
