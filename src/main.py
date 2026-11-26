"""End-to-End Pipeline Demonstration.

Author: Riya Vashistha (Roll No: 2301730345)
"""

from .ingestion import generate_enterprise_stream
from .features import extract_features
from .detector import detect_threat
from .response import route_response
from .xai import explain_to_stakeholder


def run_demo() -> None:
    """Execute the full ingestion -> feature -> ML -> XAI -> SOAR pipeline."""
    print("=" * 72)
    print("AI-Based Threat Detection & Prevention System (TDPS)")
    print("Author: Riya Vashistha | Roll No: 2301730345")
    print("=" * 72)

    events = generate_enterprise_stream(seed=42)
    malicious_count = 0
    benign_count = 0

    for evt in events:
        feats = extract_features(evt)
        result = detect_threat(feats)
        ticket = route_response(evt.event_id, result)

        if result.is_malicious:
            malicious_count += 1
            print(
                f"\n[ALERT] {ticket.event_id} | {ticket.severity} | "
                f"{ticket.threat_type} | MITRE: {ticket.mitre_technique}"
            )
            print(explain_to_stakeholder(evt.event_id, evt.user_hash, result, ticket.response_playbook))
        else:
            benign_count += 1

    print("=" * 72)
    print(f"Summary: Processed {len(events)} events -> {malicious_count} alerts raised, {benign_count} benign.")
    print("=" * 72)


if __name__ == "__main__":
    run_demo()
