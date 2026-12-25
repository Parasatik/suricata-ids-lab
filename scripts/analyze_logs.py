"""Parse Suricata eve.json logs, compute IDS metrics, and generate thesis charts."""

import argparse
import json
import os
from typing import Any, Dict, List, Optional

import matplotlib

# Use headless Agg backend so chart rendering works inside Docker containers
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd


def resolve_default_eve_path() -> str:
    """Select container eve.json path if present, otherwise fallback to local ./logs."""
    container_path = "/var/log/suricata/eve.json"
    if os.path.exists(container_path):
        return container_path
    return os.path.join(".", "logs", "eve.json")


def resolve_default_reports_dir() -> str:
    """Select container reports path if /app/reports exists, otherwise ./reports."""
    if os.path.isdir("/app/reports"):
        return "/app/reports"
    return os.path.join(".", "reports")


def load_eve_events(
    eve_path: str, start_offset: int = 0, end_offset: Optional[int] = None
) -> List[Dict[str, Any]]:
    """Read Suricata JSON lines from eve.json within an optional byte range."""
    if not os.path.exists(eve_path):
        raise FileNotFoundError(f"Suricata log not found at: {eve_path}")

    events: List[Dict[str, Any]] = []
    with open(eve_path, "r", encoding="utf-8", errors="replace") as handle:
        handle.seek(start_offset)
        while True:
            if end_offset is not None and handle.tell() >= end_offset:
                break
            line = handle.readline()
            if not line:
                break
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return events


def compute_metrics(
    alerts_df: pd.DataFrame, ground_truth: Optional[Dict[str, Any]]
) -> Dict[str, Any]:
    """Compute TP, FP, FN, Precision, and Recall against ground truth if available."""
    total_alerts = len(alerts_df)
    if ground_truth is None:
        return {
            "total_alerts": total_alerts,
            "expected_attacks": None,
            "tp": None,
            "fp": None,
            "fn": None,
            "precision": None,
            "recall": None,
        }

    expected_by_sid = {
        int(sid): int(cnt) for sid, cnt in ground_truth.get("expected_by_sid", {}).items()
    }
    expected_attacks = sum(expected_by_sid.values())

    observed_counts = (
        alerts_df["signature_id"].value_counts().to_dict() if total_alerts > 0 else {}
    )

    tp = sum(
        min(int(observed_counts.get(sid, 0)), expected_cnt)
        for sid, expected_cnt in expected_by_sid.items()
    )
    fp = max(0, total_alerts - tp)
    fn = max(0, expected_attacks - tp)

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0

    return {
        "total_alerts": total_alerts,
        "expected_attacks": expected_attacks,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": precision,
        "recall": recall,
    }


def save_alerts_by_signature_chart(alerts_df: pd.DataFrame, output_path: str) -> None:
    """Save a horizontal bar chart of alert counts grouped by SID and signature."""
    fig, ax = plt.subplots(figsize=(9, 4.8))
    if alerts_df.empty:
        ax.text(0.5, 0.5, "No Suricata alerts recorded", ha="center", va="center")
        ax.set_axis_off()
    else:
        summary = (
            alerts_df.groupby(["signature_id", "signature"])
            .size()
            .reset_index(name="count")
            .sort_values("count", ascending=True)
        )
        labels = [
            f"SID {row.signature_id}\n{row.signature}" for row in summary.itertuples()
        ]
        bars = ax.barh(labels, summary["count"], color="#2b6cb0", edgecolor="#1a365d")
        ax.set_xlabel("Alert Count")
        ax.set_title("Suricata Alerts by Signature")
        ax.grid(axis="x", linestyle="--", alpha=0.4)
        for bar in bars:
            width = bar.get_width()
            ax.text(
                width + 0.1,
                bar.get_y() + bar.get_height() / 2,
                f"{int(width)}",
                va="center",
                fontsize=9,
            )
    plt.tight_layout()
    fig.savefig(output_path, dpi=150)
    plt.close(fig)


def save_alerts_timeline_chart(alerts_df: pd.DataFrame, output_path: str) -> None:
    """Save a time-series chart of Suricata alerts over time."""
    fig, ax = plt.subplots(figsize=(9, 4.5))
    if alerts_df.empty:
        ax.text(0.5, 0.5, "No Suricata alerts recorded", ha="center", va="center")
        ax.set_axis_off()
    else:
        timestamps = pd.to_datetime(alerts_df["timestamp"], utc=True, errors="coerce")
        valid_ts = timestamps.dropna()
        span_seconds = (valid_ts.max() - valid_ts.min()).total_seconds()
        freq = "1s" if span_seconds <= 180 else "1min"

        counts = (
            pd.Series(1, index=valid_ts)
            .resample(freq)
            .sum()
            .fillna(0)
        )
        ax.plot(counts.index, counts.values, marker="o", linewidth=2, color="#c53030")
        ax.fill_between(counts.index, counts.values, color="#feb2b2", alpha=0.35)
        ax.set_xlabel("UTC Time")
        ax.set_ylabel(f"Alerts per {freq}")
        ax.set_title("Suricata Alerts Timeline")
        ax.grid(True, linestyle="--", alpha=0.4)
        fig.autofmt_xdate()
    plt.tight_layout()
    fig.savefig(output_path, dpi=150)
    plt.close(fig)


def main() -> None:
    parser = argparse.ArgumentParser(description="Analyze Suricata eve.json logs.")
    parser.add_argument(
        "--eve",
        default=os.getenv("EVE_LOG_PATH", resolve_default_eve_path()),
        help="Path to Suricata eve.json",
    )
    parser.add_argument(
        "--reports",
        default=os.getenv("REPORTS_DIR", resolve_default_reports_dir()),
        help="Output directory for charts",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Analyze entire eve.json instead of scoping to ground_truth.json byte range",
    )
    args = parser.parse_args()

    os.makedirs(args.reports, exist_ok=True)
    gt_path = os.path.join(args.reports, "ground_truth.json")
    ground_truth: Optional[Dict[str, Any]] = None
    start_offset = 0
    end_offset: Optional[int] = None

    if not args.all and os.path.exists(gt_path):
        with open(gt_path, "r", encoding="utf-8") as handle:
            ground_truth = json.load(handle)
        start_offset = int(ground_truth.get("eve_start_offset", 0))
        end_offset = ground_truth.get("eve_end_offset")

    events = load_eve_events(args.eve, start_offset=start_offset, end_offset=end_offset)

    alert_rows = []
    for event in events:
        if event.get("event_type") != "alert":
            continue
        alert = event.get("alert", {})
        alert_rows.append(
            {
                "timestamp": event.get("timestamp"),
                "signature_id": alert.get("signature_id", 0),
                "signature": alert.get("signature", "Unknown"),
                "category": alert.get("category", "Uncategorized"),
            }
        )

    alerts_df = pd.DataFrame(
        alert_rows, columns=["timestamp", "signature_id", "signature", "category"]
    )
    metrics = compute_metrics(alerts_df, ground_truth)

    sig_chart = os.path.join(args.reports, "alerts_by_signature.png")
    tl_chart = os.path.join(args.reports, "alerts_timeline.png")
    save_alerts_by_signature_chart(alerts_df, sig_chart)
    save_alerts_timeline_chart(alerts_df, tl_chart)

    print("\n=== Suricata IDS Detection Summary ===")
    print(f"Total EVE events analyzed : {len(events)}")
    print(f"Total Alert events        : {metrics['total_alerts']}")
    if metrics["tp"] is not None:
        print(f"Expected Attack Requests  : {metrics['expected_attacks']}")
        print(f"True Positives (TP)       : {metrics['tp']}")
        print(f"False Positives (FP)      : {metrics['fp']}")
        print(f"False Negatives (FN)      : {metrics['fn']}")
        print(f"Precision                 : {metrics['precision']:.2%}")
        print(f"Recall                    : {metrics['recall']:.2%}")
    else:
        print("Ground truth not found (run scripts/run_demo_traffic.py for TP/FP/Precision/Recall).")

    if not alerts_df.empty:
        print("\nAlerts by SID & Category:")
        grouped = (
            alerts_df.groupby(["signature_id", "category", "signature"])
            .size()
            .reset_index(name="count")
            .sort_values("signature_id")
        )
        print(grouped.to_string(index=False))

    print(f"\nCharts saved to:\n  - {sig_chart}\n  - {tl_chart}\n")


if __name__ == "__main__":
    main()
