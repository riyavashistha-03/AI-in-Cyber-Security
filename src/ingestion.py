"""Data Ingestion & Telemetry Normalization Module.

Defines unified telemetry schemas for network, identity, DNS, and endpoint logs,
and provides a deterministic synthetic enterprise event generator for simulation.
"""

from dataclasses import dataclass, field
from typing import List, Dict, Any
import hashlib
import random


@dataclass
class TelemetryEvent:
    """Normalized enterprise telemetry record (pseudonymized for privacy)."""

    event_id: str
    timestamp_epoch: float
    user_hash: str
    src_ip: str
    dst_ip: str
    dst_domain: str
    bytes_out: int
    bytes_in: int
    failed_logins_5m: int
    geo_distance_km: float
    beacon_intervals_sec: List[float] = field(default_factory=list)
    file_write_entropy: float = 4.2
    new_admin_process: bool = False
    phishing_url_score: float = 0.0
    label: str = "benign"


def pseudonymize_user(username: str, salt: str = "enterprise-tdps-salt") -> str:
    """Hash PII username at ingestion to preserve employee privacy."""
    digest = hashlib.sha256(f"{salt}:{username}".encode("utf-8")).hexdigest()
    return f"usr_{digest[:12]}"


def generate_enterprise_stream(seed: int = 42) -> List[TelemetryEvent]:
    """Generate a realistic mix of benign enterprise traffic and the top-5 threats."""
    rng = random.Random(seed)
    events: List[TelemetryEvent] = []

    # 1. Benign baseline events
    for idx in range(25):
        events.append(
            TelemetryEvent(
                event_id=f"EVT-{1000 + idx}",
                timestamp_epoch=1700000000.0 + idx * 15,
                user_hash=pseudonymize_user(f"employee_{idx % 8}"),
                src_ip=f"10.20.1.{10 + (idx % 20)}",
                dst_ip="172.16.0.10",
                dst_domain="portal.company.internal",
                bytes_out=rng.randint(800, 12000),
                bytes_in=rng.randint(2000, 45000),
                failed_logins_5m=rng.choice([0, 0, 0, 1]),
                geo_distance_km=rng.uniform(0.0, 25.0),
                beacon_intervals_sec=[rng.uniform(5.0, 120.0) for _ in range(5)],
                file_write_entropy=rng.uniform(3.5, 5.2),
                new_admin_process=False,
                phishing_url_score=rng.uniform(0.0, 0.15),
                label="benign",
            )
        )

    # 2. Threat 1: Ransomware & Endpoint Malware Execution
    events.append(
        TelemetryEvent(
            event_id="EVT-2001",
            timestamp_epoch=1700000500.0,
            user_hash=pseudonymize_user("finance_ws04"),
            src_ip="10.20.4.44",
            dst_ip="10.20.4.1",
            dst_domain="fileserver.company.internal",
            bytes_out=250000,
            bytes_in=15000,
            failed_logins_5m=0,
            geo_distance_km=2.0,
            beacon_intervals_sec=[12.0, 45.0, 90.0, 18.0, 62.0],
            file_write_entropy=7.92,
            new_admin_process=True,
            phishing_url_score=0.1,
            label="ransomware",
        )
    )

    # 3. Threat 2: Credential Stuffing / Account Takeover (ATO)
    events.append(
        TelemetryEvent(
            event_id="EVT-2002",
            timestamp_epoch=1700000600.0,
            user_hash=pseudonymize_user("hr_director"),
            src_ip="185.220.101.45",
            dst_ip="10.20.0.5",
            dst_domain="sso.company.com",
            bytes_out=18000,
            bytes_in=9500,
            failed_logins_5m=24,
            geo_distance_km=6400.0,
            beacon_intervals_sec=[1.2, 1.3, 1.1, 1.4, 1.2],
            file_write_entropy=4.1,
            new_admin_process=False,
            phishing_url_score=0.05,
            label="credential_stuffing",
        )
    )

    # 4. Threat 3: Phishing & Malicious URL Delivery
    events.append(
        TelemetryEvent(
            event_id="EVT-2003",
            timestamp_epoch=1700000700.0,
            user_hash=pseudonymize_user("ops_analyst"),
            src_ip="10.20.2.19",
            dst_ip="198.51.100.77",
            dst_domain="login-microsoft-verify-secure-update.xyz",
            bytes_out=4200,
            bytes_in=18000,
            failed_logins_5m=2,
            geo_distance_km=5.0,
            beacon_intervals_sec=[30.0, 85.0, 12.0, 44.0, 95.0],
            file_write_entropy=4.4,
            new_admin_process=False,
            phishing_url_score=0.94,
            label="phishing",
        )
    )

    # 5. Threat 4: Lateral Movement & Privilege Escalation
    events.append(
        TelemetryEvent(
            event_id="EVT-2004",
            timestamp_epoch=1700000800.0,
            user_hash=pseudonymize_user("dev_intern"),
            src_ip="10.20.3.88",
            dst_ip="10.20.0.2",
            dst_domain="dc01.company.internal",
            bytes_out=95000,
            bytes_in=42000,
            failed_logins_5m=7,
            geo_distance_km=1.0,
            beacon_intervals_sec=[4.0, 9.0, 15.0, 22.0, 31.0],
            file_write_entropy=5.1,
            new_admin_process=True,
            phishing_url_score=0.05,
            label="lateral_movement",
        )
    )

    # 6. Threat 5: C2 Beaconing & Data Exfiltration
    events.append(
        TelemetryEvent(
            event_id="EVT-2005",
            timestamp_epoch=1700000900.0,
            user_hash=pseudonymize_user("eng_lead"),
            src_ip="10.20.5.12",
            dst_ip="203.0.113.99",
            dst_domain="x9k2m8q4v7p1.cdn-telemetry-sync.ru",
            bytes_out=8500000,
            bytes_in=12000,
            failed_logins_5m=0,
            geo_distance_km=3.0,
            beacon_intervals_sec=[60.0, 60.1, 59.9, 60.0, 60.2],
            file_write_entropy=6.3,
            new_admin_process=False,
            phishing_url_score=0.1,
            label="c2_exfiltration",
        )
    )

    return events
