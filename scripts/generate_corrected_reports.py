#!/usr/bin/env python3
"""Generate statistical evidence and plots from the verified corrected 600-run CSV."""

import csv
import math
import statistics
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt


PROJECT_ROOT = Path(
    os.environ.get("PQC_TLS_STUDY_ROOT", str(Path(__file__).resolve().parents[1]))
)
DATASET_DIR = PROJECT_ROOT / "data" / "exact_slhdsa_600_openssl_4_1_1"
CSV_PATH = DATASET_DIR / "benchmark_results.csv"
SUMMARY_DIR = DATASET_DIR / "summaries"
FIGURES_DIR = DATASET_DIR / "figures"
EXPECTED_CONFIGS = ("classical", "hybrid", "pure_pqc", "code_based")
EXPECTED_PROFILES = ("clean_lan", "normal_4g_wifi", "congested_mobile")


def percentile(values, p):
    ordered = sorted(values)
    if not ordered:
        return None
    index = max(0, math.ceil(p * len(ordered)) - 1)
    return ordered[index]


def main():
    if not CSV_PATH.exists():
        raise RuntimeError("Corrected benchmark CSV is missing")

    verification = subprocess.run(
        [
            sys.executable,
            str(PROJECT_ROOT / "scripts" / "verify_corrected_dataset.py"),
        ],
        capture_output=True,
        text=True,
        cwd=str(PROJECT_ROOT),
    )
    if verification.returncode != 0:
        raise RuntimeError(
            "Dataset verification failed before report generation:\n"
            + verification.stdout
            + verification.stderr
        )
    print(verification.stdout, end="")

    with open(CSV_PATH, "r", newline="") as f:
        rows = list(csv.DictReader(f))
    if len(rows) != 600:
        raise RuntimeError(f"Expected 600 benchmark rows, found {len(rows)}")
    run_ids = [row["run_id"] for row in rows]
    if len(run_ids) != len(set(run_ids)):
        raise RuntimeError("Benchmark CSV contains duplicate run IDs")
    if any(row["status"] != "success" for row in rows):
        raise RuntimeError("Refusing to summarize a dataset with unsuccessful runs")
    group_counts = Counter((row["config_name"], row["network_profile"]) for row in rows)
    expected_groups = {
        (config, profile)
        for config in EXPECTED_CONFIGS
        for profile in EXPECTED_PROFILES
    }
    if set(group_counts) != expected_groups or any(
        group_counts[group] != 50 for group in expected_groups
    ):
        raise RuntimeError("Benchmark CSV does not contain the complete 4 x 3 x 50 matrix")

    SUMMARY_DIR.mkdir(parents=True, exist_ok=True)
    FIGURES_DIR.mkdir(parents=True, exist_ok=True)

    groups = defaultdict(list)
    packet_groups = defaultdict(list)
    for row in rows:
        if row["status"] != "success":
            continue
        key = (row["config_name"], row["network_profile"])
        latency = float(row["handshake_latency_ms"])
        groups[key].append(latency)
        packet_groups[key].append({
            "tcp_segments": int(row["tcp_segments"]),
            "retransmissions": int(row["retransmissions"]),
            "packet_volume_bytes": int(row["packet_volume_bytes"]),
        })

    summary_path = SUMMARY_DIR / "statistical_summary.csv"
    fields = [
        "config", "profile", "n_total", "n_success", "n_failed", "success_rate",
        "median_latency_ms", "mean_latency_ms", "p95_latency_ms", "p99_latency_ms",
        "min_latency_ms", "max_latency_ms",
        "median_tcp_segments", "median_retransmissions", "median_packet_volume_bytes",
    ]
    with open(summary_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for key in sorted(groups):
            latencies = groups[key]
            packets = packet_groups[key]
            writer.writerow({
                "config": key[0],
                "profile": key[1],
                "n_total": len(latencies),
                "n_success": len(latencies),
                "n_failed": 0,
                "success_rate": 1.0,
                "median_latency_ms": round(statistics.median(latencies), 3),
                "mean_latency_ms": round(statistics.mean(latencies), 3),
                "p95_latency_ms": round(percentile(latencies, 0.95), 3),
                "p99_latency_ms": round(percentile(latencies, 0.99), 3),
                "min_latency_ms": round(min(latencies), 3),
                "max_latency_ms": round(max(latencies), 3),
                "median_tcp_segments": round(statistics.median([p["tcp_segments"] for p in packets]), 3),
                "median_retransmissions": round(statistics.median([p["retransmissions"] for p in packets]), 3),
                "median_packet_volume_bytes": round(statistics.median([p["packet_volume_bytes"] for p in packets]), 3),
            })

    configs = list(EXPECTED_CONFIGS)
    profiles = list(EXPECTED_PROFILES)
    labels = {
        "classical": "Classical",
        "hybrid": "Hybrid",
        "pure_pqc": "Pure PQC",
        "code_based": "HQC + SLH-DSA",
    }

    fig, axes = plt.subplots(1, 3, figsize=(16, 5))
    for ax, profile in zip(axes, profiles):
        medians = [statistics.median(groups[(config, profile)]) for config in configs]
        bars = ax.bar([labels[c] for c in configs], medians)
        ax.set_title(profile.replace("_", " ").title())
        ax.set_ylabel("Median TLS client transaction duration (ms)")
        ax.tick_params(axis="x", rotation=35)
        for bar, value in zip(bars, medians):
            ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height(), f"{value:.1f}",
                    ha="center", va="bottom", fontsize=8)
    fig.tight_layout()
    fig.savefig(FIGURES_DIR / "corrected_median_latency.png", dpi=150)
    plt.close(fig)

    packet_metrics = (
        ("tcp_segments", "Median TCP segments"),
        ("retransmissions", "Median retransmissions"),
        ("packet_volume_bytes", "Median captured bytes"),
    )
    fig, axes = plt.subplots(1, len(packet_metrics), figsize=(18, 5))
    bar_width = 0.24
    positions = list(range(len(configs)))
    for ax, (metric, ylabel) in zip(axes, packet_metrics):
        zero_only = True
        for profile_index, profile in enumerate(profiles):
            values = [
                statistics.median(
                    item[metric] for item in packet_groups[(config, profile)]
                )
                for config in configs
            ]
            if any(value != 0 for value in values):
                zero_only = False
            offset = (profile_index - (len(profiles) - 1) / 2) * bar_width
            ax.bar(
                [position + offset for position in positions],
                values,
                width=bar_width,
                label=profile.replace("_", " "),
            )
        if metric == "retransmissions" and zero_only:
            ax.set_ylim(0, 1)
            ax.text(
                0.5,
                0.8,
                "Median = 0 across all groups",
                transform=ax.transAxes,
                ha="center",
                fontsize=9,
            )
        ax.set_xticks(positions)
        ax.set_xticklabels([labels[config] for config in configs], rotation=30)
        ax.set_ylabel(ylabel)
        ax.legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(FIGURES_DIR / "corrected_pcap_metrics.png", dpi=150)
    plt.close(fig)

    print(f"Wrote {summary_path}")
    print(f"Wrote {FIGURES_DIR / 'corrected_median_latency.png'}")
    print(f"Wrote {FIGURES_DIR / 'corrected_pcap_metrics.png'}")


if __name__ == "__main__":
    main()
