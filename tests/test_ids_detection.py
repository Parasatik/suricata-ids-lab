"""Automated QA & SecOps detection test suite for Suricata HTTP rules."""

import json
import os
import time
from typing import Dict, List

import pytest
import requests

TARGET_URL = os.getenv("TARGET_URL", "http://target:8080")
EVE_LOG_PATH = os.getenv("EVE_LOG_PATH", "/var/log/suricata/eve.json")

BENIGN_HEADERS = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) IDS-QA-Client/1.0"}


def get_eve_offset(eve_path: str = EVE_LOG_PATH) -> int:
    """Return the current byte size of eve.json so each test inspects only new events."""
    if not os.path.exists(eve_path):
        return 0
    return os.path.getsize(eve_path)


def read_new_alerts(eve_path: str, start_offset: int) -> List[Dict]:
    """Read and parse Suricata alert events appended after start_offset."""
    if not os.path.exists(eve_path):
        return []

    alerts: List[Dict] = []
    with open(eve_path, "r", encoding="utf-8", errors="replace") as handle:
        handle.seek(start_offset)
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                # Skip partially flushed lines while Suricata is writing
                continue
            if event.get("event_type") == "alert":
                alerts.append(event)
    return alerts


def wait_for_expected_sid(
    eve_path: str,
    start_offset: int,
    expected_sid: int,
    timeout: float = 5.0,
    poll_interval: float = 0.1,
) -> List[Dict]:
    """Poll eve.json until expected_sid appears after start_offset or timeout expires."""
    deadline = time.monotonic() + timeout
    latest_alerts: List[Dict] = []
    while time.monotonic() < deadline:
        latest_alerts = read_new_alerts(eve_path, start_offset)
        seen_sids = {
            alert.get("alert", {}).get("signature_id") for alert in latest_alerts
        }
        if expected_sid in seen_sids:
            return latest_alerts
        time.sleep(poll_interval)
    return latest_alerts


@pytest.mark.tp
@pytest.mark.parametrize(
    "path,params,headers,expected_sid",
    [
        ("/search", {"q": "1 UNION SELECT username,password FROM users"}, BENIGN_HEADERS, 1000001),
        ("/login", {"user": "admin' OR 1=1--"}, BENIGN_HEADERS, 1000001),
        ("/search", {"q": "<script>alert(1)</script>"}, BENIGN_HEADERS, 1000002),
        ("/search", {"q": "../../../../etc/passwd"}, BENIGN_HEADERS, 1000003),
        ("/", None, {"User-Agent": "sqlmap/1.8#stable"}, 1000004),
    ],
    ids=[
        "sqli_union_select",
        "sqli_or_1_eq_1",
        "xss_script_tag",
        "path_traversal",
        "scanner_user_agent",
    ],
)
def test_true_positive_detection(path, params, headers, expected_sid):
    """Verify malicious HTTP requests trigger their exact expected Suricata SID."""
    start_offset = get_eve_offset()

    response = requests.get(
        f"{TARGET_URL}{path}",
        params=params,
        headers=headers,
        timeout=5,
    )
    assert response.status_code == 200

    alerts = wait_for_expected_sid(EVE_LOG_PATH, start_offset, expected_sid)
    seen_sids = [alert.get("alert", {}).get("signature_id") for alert in alerts]

    assert expected_sid in seen_sids, (
        f"Expected SID {expected_sid} for {path} params={params}, "
        f"but observed SIDs={seen_sids}"
    )


@pytest.mark.fp
@pytest.mark.parametrize(
    "path,params",
    [
        ("/", None),
        ("/search", {"q": "laptop"}),
        ("/login", {"user": "student"}),
    ],
    ids=["benign_home", "benign_search", "benign_login"],
)
def test_false_positive_benign_traffic(path, params):
    """Verify legitimate HTTP requests generate zero Suricata alerts."""
    start_offset = get_eve_offset()

    response = requests.get(
        f"{TARGET_URL}{path}",
        params=params,
        headers=BENIGN_HEADERS,
        timeout=5,
    )
    assert response.status_code == 200

    # Allow Suricata a short window to flush any potential false-positive alert
    time.sleep(1.5)
    alerts = read_new_alerts(EVE_LOG_PATH, start_offset)

    assert alerts == [], (
        f"Expected zero alerts for benign request {path} params={params}, "
        f"but observed: {[a.get('alert') for a in alerts]}"
    )
