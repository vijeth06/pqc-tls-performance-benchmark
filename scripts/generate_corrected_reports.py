#!/usr/bin/env python3
"""Generate statistical evidence and plots from the verified corrected 600-run CSV."""

import argparse
import csv
import math
import statistics
import subprocess
import sys
from collections import Counter, defaultdict
import os
from pathlib import Path, PureWindowsPath

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt


PROJECT_ROOT = Path(
    os.environ.get("PQC_TLS_STUDY_ROOT", str(Path(__file__).resolve().parents[1]))
)
DATASET_NAME = "exact_slhdsa_600_openssl_4_1_1"
DATASET_DIR = PROJECT_ROOT / "data" / DATASET_NAME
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
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", default=DATASET_NAME)
    args = parser.parse_args()
    if (
        not args.dataset
        or args.dataset in {".", ".."}
        or Path(args.dataset).name != args.dataset
        or PureWindowsPath(args.dataset).name != args.dataset
    ):
        parser.error("--dataset must be a single directory name")

    global DATASET_DIR, CSV_PATH, SUMMARY_DIR, FIGURES_DIR
    DATASET_DIR = PROJECT_ROOT / "data" / args.dataset
    CSV_PATH = DATASET_DIR / "benchmark_results.csv"
    SUMMARY_DIR = DATASET_DIR / "summaries"
    FIGURES_DIR = DATASET_DIR / "figures"

    if not CSV_PATH.exists():
        raise RuntimeError("Corrected benchmark CSV is missing")

    verification = subprocess.run(
        [
            sys.executable,
            str(PROJECT_ROOT / "scripts" / "verify_corrected_dataset.py"),
            "--dataset",
            args.dataset,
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
    unexpected_statuses = sorted({
        row["status"] for row in rows
        if row["status"] not in {"success", "failed", "interrupted"}
    })
    if unexpected_statuses:
        raise RuntimeError(f"Dataset contains invalid run statuses: {unexpected_statuses}")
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
    total_groups = Counter()
    success_groups = Counter()
    for row in rows:
        key = (row["config_name"], row["network_profile"])
        total_groups[key] += 1
        if row["status"] != "success":
            continue
        success_groups[key] += 1
        tls_handshake = row.get("tls_handshake_ms")
        if tls_handshake:
            latency = float(tls_handshake)
        else:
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
        "min_latency_ms", "max_latency_ms", "stdev_latency_ms",
        "median_tcp_connect_ms", "mean_tcp_connect_ms", "p95_tcp_connect_ms", "stdev_tcp_connect_ms",
        "median_tls_handshake_ms", "mean_tls_handshake_ms", "p95_tls_handshake_ms", "stdev_tls_handshake_ms",
        "median_application_transaction_ms", "mean_application_transaction_ms", "p95_application_transaction_ms", "stdev_application_transaction_ms",
        "median_total_process_ms", "mean_total_process_ms", "p95_total_process_ms", "stdev_total_process_ms",
        "median_tcp_segments", "median_retransmissions", "median_packet_volume_bytes",
    ]
    with open(summary_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for key in sorted(expected_groups):
            latencies = groups[key]
            packets = packet_groups[key]
            matching_rows = [
                row for row in rows
                if (row["config_name"], row["network_profile"]) == key
            ]
            successful_rows = [
                row for row in matching_rows if row["status"] == "success"
            ]
            metric_groups = {}
            for metric in (
                "tcp_connect_ms",
                "tls_handshake_ms",
                "application_transaction_ms",
                "total_process_ms",
            ):
                metric_groups[metric] = [
                    float(row[metric])
                    for row in successful_rows
                    if row.get(metric) not in ("", None)
                ]
            writer.writerow({
                "config": key[0],
                "profile": key[1],
                "n_total": total_groups[key],
                "n_success": success_groups[key],
                "n_failed": total_groups[key] - success_groups[key],
                "success_rate": success_groups[key] / total_groups[key],
                "median_latency_ms": round(statistics.median(latencies), 3) if latencies else "",
                "mean_latency_ms": round(statistics.mean(latencies), 3) if latencies else "",
                "p95_latency_ms": round(percentile(latencies, 0.95), 3) if latencies else "",
                "p99_latency_ms": round(percentile(latencies, 0.99), 3) if latencies else "",
                "min_latency_ms": round(min(latencies), 3) if latencies else "",
                "max_latency_ms": round(max(latencies), 3) if latencies else "",
                "stdev_latency_ms": round(statistics.stdev(latencies), 3) if len(latencies) > 1 else "",
                "median_tcp_connect_ms": round(statistics.median(metric_groups["tcp_connect_ms"]), 3) if metric_groups["tcp_connect_ms"] else "",
                "mean_tcp_connect_ms": round(statistics.mean(metric_groups["tcp_connect_ms"]), 3) if metric_groups["tcp_connect_ms"] else "",
                "p95_tcp_connect_ms": round(percentile(metric_groups["tcp_connect_ms"], 0.95), 3) if metric_groups["tcp_connect_ms"] else "",
                "stdev_tcp_connect_ms": round(statistics.stdev(metric_groups["tcp_connect_ms"]), 3) if len(metric_groups["tcp_connect_ms"]) > 1 else "",
                "median_tls_handshake_ms": round(statistics.median(metric_groups["tls_handshake_ms"]), 3) if metric_groups["tls_handshake_ms"] else "",
                "mean_tls_handshake_ms": round(statistics.mean(metric_groups["tls_handshake_ms"]), 3) if metric_groups["tls_handshake_ms"] else "",
                "p95_tls_handshake_ms": round(percentile(metric_groups["tls_handshake_ms"], 0.95), 3) if metric_groups["tls_handshake_ms"] else "",
                "stdev_tls_handshake_ms": round(statistics.stdev(metric_groups["tls_handshake_ms"]), 3) if len(metric_groups["tls_handshake_ms"]) > 1 else "",
                "median_application_transaction_ms": round(statistics.median(metric_groups["application_transaction_ms"]), 3) if metric_groups["application_transaction_ms"] else "",
                "mean_application_transaction_ms": round(statistics.mean(metric_groups["application_transaction_ms"]), 3) if metric_groups["application_transaction_ms"] else "",
                "p95_application_transaction_ms": round(percentile(metric_groups["application_transaction_ms"], 0.95), 3) if metric_groups["application_transaction_ms"] else "",
                "stdev_application_transaction_ms": round(statistics.stdev(metric_groups["application_transaction_ms"]), 3) if len(metric_groups["application_transaction_ms"]) > 1 else "",
                "median_total_process_ms": round(statistics.median(metric_groups["total_process_ms"]), 3) if metric_groups["total_process_ms"] else "",
                "mean_total_process_ms": round(statistics.mean(metric_groups["total_process_ms"]), 3) if metric_groups["total_process_ms"] else "",
                "p95_total_process_ms": round(percentile(metric_groups["total_process_ms"], 0.95), 3) if metric_groups["total_process_ms"] else "",
                "stdev_total_process_ms": round(statistics.stdev(metric_groups["total_process_ms"]), 3) if len(metric_groups["total_process_ms"]) > 1 else "",
                "median_tcp_segments": round(statistics.median([p["tcp_segments"] for p in packets]), 3) if packets else "",
                "median_retransmissions": round(statistics.median([p["retransmissions"] for p in packets]), 3) if packets else "",
                "median_packet_volume_bytes": round(statistics.median([p["packet_volume_bytes"] for p in packets]), 3) if packets else "",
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
        medians = [
            statistics.median(groups[(config, profile)])
            if groups[(config, profile)]
            else 0
            for config in configs
        ]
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

    percentile_metrics = (
        ("median", "Median"),
        ("p95", "P95"),
        ("p99", "P99"),
    )
    fig, axes = plt.subplots(1, len(profiles), figsize=(18, 5))
    for ax, profile in zip(axes, profiles):
        x_positions = list(range(len(configs)))
        bar_width = 0.24
        for metric_index, (metric, label) in enumerate(percentile_metrics):
            values = [
                statistics.median(groups[(config, profile)])
                if metric == "median"
                and groups[(config, profile)]
                else percentile(groups[(config, profile)], 0.95 if metric == "p95" else 0.99)
                if groups[(config, profile)]
                else 0
                for config in configs
            ]
            offset = (metric_index - 1) * bar_width
            bars = ax.bar(
                [position + offset for position in x_positions],
                values,
                width=bar_width,
                label=label,
            )
            for bar, value in zip(bars, values):
                ax.text(
                    bar.get_x() + bar.get_width() / 2,
                    bar.get_height(),
                    f"{value:.1f}",
                    ha="center",
                    va="bottom",
                    fontsize=7,
                )
        ax.set_xticks(x_positions)
        ax.set_xticklabels([labels[config] for config in configs], rotation=30)
        ax.set_title(profile.replace("_", " ").title())
        ax.set_ylabel("TLS client transaction duration (ms)")
        ax.legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(FIGURES_DIR / "corrected_latency_percentiles.png", dpi=150)
    plt.close(fig)

    fig, axes = plt.subplots(1, len(profiles), figsize=(18, 5))
    for ax, profile in zip(axes, profiles):
        distributions = [
            groups[(config, profile)] if groups[(config, profile)] else [0]
            for config in configs
        ]
        ax.boxplot(
            distributions,
            showfliers=True,
        )
        ax.set_xticks(range(1, len(configs) + 1))
        ax.set_xticklabels([labels[config] for config in configs])
        ax.set_title(profile.replace("_", " ").title())
        ax.set_ylabel("TLS client transaction duration (ms)")
        ax.tick_params(axis="x", rotation=30)
    fig.tight_layout()
    fig.savefig(FIGURES_DIR / "corrected_latency_distribution.png", dpi=150)
    plt.close(fig)

    fig, ax = plt.subplots(figsize=(12, 5))
    success_values = [
        success_groups[(config, profile)] / total_groups[(config, profile)] * 100
        for profile in profiles
        for config in configs
    ]
    success_labels = [
        f"{labels[config]}\n{profile.replace('_', ' ')}"
        for profile in profiles
        for config in configs
    ]
    bars = ax.bar(list(range(len(success_values))), success_values)
    ax.set_xticks(list(range(len(success_labels))))
    ax.set_xticklabels(success_labels, rotation=35, ha="right")
    ax.set_ylim(0, 105)
    ax.set_ylabel("Successful TLS transactions (%)")
    ax.set_title("Benchmark success rate by configuration and profile")
    for bar, value in zip(bars, success_values):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height(),
            f"{value:.0f}%",
            ha="center",
            va="bottom",
            fontsize=8,
        )
    fig.tight_layout()
    fig.savefig(FIGURES_DIR / "corrected_success_rate.png", dpi=150)
    plt.close(fig)

    packet_metrics = (
        ("tcp_segments", "Median TCP frames per transaction"),
        ("retransmissions", "Median retransmissions"),
        ("packet_volume_bytes", "Median captured frame bytes"),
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
                if packet_groups[(config, profile)]
                else 0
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

    metric_specs = (
        ("tcp_connect_ms", "TCP connect duration (ms)", "corrected_tcp_connect.png"),
        ("tls_handshake_ms", "TLS handshake duration (ms)", "corrected_tls_handshake.png"),
        ("application_transaction_ms", "Application transaction duration (ms)", "corrected_application_transaction.png"),
        ("total_process_ms", "Total process duration (ms)", "corrected_total_process.png"),
    )
    for metric, ylabel, filename in metric_specs:
        fig, axes = plt.subplots(1, len(profiles), figsize=(18, 5))
        for ax, profile in zip(axes, profiles):
            medians = []
            for config in configs:
                values = [
                    float(row[metric])
                    for row in rows
                    if row["status"] == "success"
                    and row["config_name"] == config
                    and row["network_profile"] == profile
                    and row.get(metric) not in ("", None)
                ]
                medians.append(statistics.median(values) if values else 0)
            bars = ax.bar([labels[config] for config in configs], medians)
            ax.set_title(profile.replace("_", " ").title())
            ax.set_ylabel(ylabel)
            ax.tick_params(axis="x", rotation=30)
            for bar, value in zip(bars, medians):
                ax.text(
                    bar.get_x() + bar.get_width() / 2,
                    bar.get_height(),
                    f"{value:.2f}",
                    ha="center",
                    va="bottom",
                    fontsize=8,
                )
        fig.tight_layout()
        fig.savefig(FIGURES_DIR / filename, dpi=150)
        plt.close(fig)

    statistical = subprocess.run(
        [
            sys.executable,
            str(PROJECT_ROOT / "scripts" / "statistical_analysis.py"),
            "--dataset",
            args.dataset,
        ],
        capture_output=True,
        text=True,
        cwd=str(PROJECT_ROOT),
    )
    if statistical.returncode != 0:
        raise RuntimeError(
            "Statistical analysis failed:\n"
            + statistical.stdout
            + statistical.stderr
        )
    print(statistical.stdout, end="")

    print(f"Wrote {summary_path}")
    print(f"Wrote {FIGURES_DIR / 'corrected_median_latency.png'}")
    print(f"Wrote {FIGURES_DIR / 'corrected_pcap_metrics.png'}")


if __name__ == "__main__":
    main()
