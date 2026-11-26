"""Unit tests for the AI-Based Threat Detection & Prevention System."""

import unittest

from src.ingestion import generate_enterprise_stream, pseudonymize_user
from src.features import extract_features, shannon_entropy
from src.detector import detect_threat, sanitize_features
from src.xai import explain_to_stakeholder
from src.response import route_response


class TestThreatDetectionPipeline(unittest.TestCase):
    def test_pseudonymization_hides_pii(self) -> None:
        hashed = pseudonymize_user("riya.vashistha")
        self.assertTrue(hashed.startswith("usr_"))
        self.assertNotIn("riya", hashed)
        self.assertEqual(hashed, pseudonymize_user("riya.vashistha"))

    def test_shannon_entropy_distinguishes_dga(self) -> None:
        normal_ent = shannon_entropy("portal")
        dga_ent = shannon_entropy("x9k2m8q4v7p1z")
        self.assertGreater(dga_ent, normal_ent)

    def test_all_five_threats_detected_and_benign_clean(self) -> None:
        events = generate_enterprise_stream(seed=42)
        detected_labels = []
        false_positives = 0

        for evt in events:
            feats = extract_features(evt)
            res = detect_threat(feats)
            if evt.label == "benign" and res.is_malicious:
                false_positives += 1
            elif evt.label != "benign":
                self.assertTrue(res.is_malicious, f"Missed threat {evt.label} (score={res.risk_score})")
                detected_labels.append(res.predicted_threat)

        self.assertEqual(false_positives, 0)
        self.assertEqual(len(detected_labels), 5)

    def test_adversarial_feature_squeezing_clamps_extremes(self) -> None:
        spoofed = {
            "dns_subdomain_entropy": 99.0,
            "bytes_out_in_ratio": -50.0,
            "log_bytes_out": 4.0,
            "beacon_regularity": 0.5,
            "failed_logins_5m": 0.0,
            "geo_distance_km": 10.0,
            "file_write_entropy": 4.0,
            "new_admin_process": 0.0,
            "phishing_url_score": 0.1,
        }
        sanitized, flags = sanitize_features(spoofed)
        self.assertEqual(sanitized["dns_subdomain_entropy"], 6.0)
        self.assertEqual(sanitized["bytes_out_in_ratio"], 0.0)
        self.assertEqual(len(flags), 2)

    def test_xai_and_soar_routing(self) -> None:
        events = generate_enterprise_stream(seed=42)
        c2_evt = [e for e in events if e.label == "c2_exfiltration"][0]
        res = detect_threat(extract_features(c2_evt))
        ticket = route_response(c2_evt.event_id, res)
        brief = explain_to_stakeholder(c2_evt.event_id, c2_evt.user_hash, res, ticket.response_playbook)

        self.assertIn(ticket.severity, ("HIGH", "CRITICAL"))
        self.assertIn("Affected Account (Pseudonymized):", brief)
        self.assertIn("Why the AI flagged this activity:", brief)


if __name__ == "__main__":
    unittest.main()
