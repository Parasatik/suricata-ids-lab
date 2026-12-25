"""Send a mixed batch of benign and malicious HTTP traffic to populate eve.json."""

import json
import os
import time
from datetime import datetime, timezone

import requests

TARGET_URL = os.getenv("TARGET_URL", "http://target:8080")
EVE_LOG_PATH = os.getenv("EVE_LOG_PATH", "/var/log/suricata/eve.json")
REPORTS_DIR = os.getenv("REPORTS_DIR", "/app/reports")

BENIGN_HEADERS = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) IDS-Demo-Client/1.0"}

BENIGN_REQUESTS = [
    ("/", None),
    ("/search", {"q": "laptop"}),
    ("/search", {"q": "network security"}),
    ("/login", {"user": "student"}),
    ("/login", {"user": "alice"}),
    ("/health", None),
]

ATTACK_REQUESTS = [
    ("/search", {"q": "1 UNION SELECT 1,2,3"}, BENIGN_HEADERS, 1000001),
    ("/login", {"user": "' OR 1=1"}, BENIGN_HEADERS, 1000001),
    ("/search", {"q": "<script>alert('xss')</script>"}, BENIGN_HEADERS, 1000002),
    ("/search", {"q": "../../../etc/passwd"}, BENIGN_HEADERS, 1000003),
    ("/", None, {"User-Agent": "sqlmap/1.8"}, 1000004),
    ("/", None, {"User-Agent": "Nikto/2.5.0"}, 1000004),
]


def main() -> None:
    """Execute 3 rounds of mixed traffic and record ground truth for log analysis."""
    os.makedirs(REPORTS_DIR, exist_ok=True)
    start_offset = os.path.getsize(EVE_LOG_PATH) if os.path.exists(EVE_LOG_PATH) else 0
    started_at = datetime.now(timezone.utc).isoformat()

    expected_by_sid: dict[str, int] = {}
    benign_count = 0
    attack_count = 0
    rounds = 3

    print(f"Sending mixed traffic to {TARGET_URL} ({rounds} rounds)...")

    for round_idx in range(1, rounds + 1):
        for path, params in BENIGN_REQUESTS:
            resp = requests.get(
                f"{TARGET_URL}{path}", params=params, headers=BENIGN_HEADERS, timeout=5
            )
            resp.raise_for_status()
            benign_count += 1
            time.sleep(0.25)

        for path, params, headers, expected_sid in ATTACK_REQUESTS:
            resp = requests.get(
                f"{TARGET_URL}{path}", params=params, headers=headers, timeout=5
            )
            resp.raise_for_status()
            attack_count += 1
            sid_key = str(expected_sid)
            expected_by_sid[sid_key] = expected_by_sid.get(sid_key, 0) + 1
            time.sleep(0.35)

        print(f"  Completed round {round_idx}/{rounds}")

    # Allow Suricata time to flush the final alerts to eve.json
    time.sleep(2.0)
    end_offset = os.path.getsize(EVE_LOG_PATH) if os.path.exists(EVE_LOG_PATH) else 0

    ground_truth = {
        "started_at": started_at,
        "eve_start_offset": start_offset,
        "eve_end_offset": end_offset,
        "benign_requests": benign_count,
        "attack_requests": attack_count,
        "expected_by_sid": expected_by_sid,
    }
    gt_path = os.path.join(REPORTS_DIR, "ground_truth.json")
    with open(gt_path, "w", encoding="utf-8") as handle:
        json.dump(ground_truth, handle, indent=2)

    print(
        f"Traffic run complete: {benign_count} benign, {attack_count} attack requests. "
        f"Ground truth saved to {gt_path}"
    )


if __name__ == "__main__":
    main()
