#!/usr/bin/env python3
"""Generate confidence intervals and configuration comparisons for a benchmark dataset."""

import argparse
import csv
import itertools
import os
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from scipy import stats


PROJECT_ROOT = Path(
    os.environ.get("PQC_TLS_STUDY_ROOT", str(Path(__file__).resolve().parents[1]))
)
CONFIGS = ("classical", "hybrid", "pure_pqc", "code_based")
PROFILES = ("clean_lan", "normal_4g_wifi", "congested_mobile")
LABELS = {
    "classical": "Classical",
    "hybrid": "Hybrid",
    "pure_pqc": "Pure PQC",
    "code_based": "HQC + SLH-DSA",
}


def bootstrap_ci(values, statistic, seed, confidence=0.95, resamples=5000):
    values = np.asarray(values, dtype=float)
    if len(values) == 0:
        return (None, None)
    if len(values) == 1:
        estimate = statistic(values)
        return (float(estimate), float(estimate))
    rng = np.random.default_rng(seed)
    estimates = []
    for _ in range(resamples):
        sample = rng.choice(values, size=len(values), replace=True)
        estimates.append(statistic(sample))
    alpha = (1.0 - confidence) / 2.0
    low = np.quantile(estimates, alpha)
    high = np.quantile(estimates, 1.0 - alpha)
    return (float(low), float(high))


def cliffs_delta(a, b):
    a = np.asarray(a)
    b = np.asarray(b)
    if len(a) == 0 or len(b) == 0:
        return None
    greater = sum(np.sum(x > b) for x in a)
    less = sum(np.sum(x < b) for x in a)
    return float((greater - less) / (len(a) * len(b)))


def holm_adjust(pvalues):
    m = len(pvalues)
    order = sorted(range(m), key=lambda index: pvalues[index])
    adjusted = [0.0] * m
    running = 0.0
    for rank, index in enumerate(order):
        value = pvalues[index] * (m - rank)
        running = max(running, value)
        adjusted[index] = min(1.0, running)
    return adjusted


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", required=True)
    args = parser.parse_args()

    dataset_dir = PROJECT_ROOT / "data" / args.dataset
    csv_path = dataset_dir / "benchmark_results.csv"
    summary_dir = dataset_dir / "summaries"
    figures_dir = dataset_dir / "figures"
    summary_dir.mkdir(parents=True, exist_ok=True)
    figures_dir.mkdir(parents=True, exist_ok=True)

    if not csv_path.is_file():
        raise RuntimeError(f"Missing benchmark CSV: {csv_path}")

    with csv_path.open("r", newline="", encoding="utf-8") as file:
        rows = list(csv.DictReader(file))

    grouped = {}
    success_counts = {}
    for config in CONFIGS:
        for profile in PROFILES:
            key = (config, profile)
            matching = [
                row for row in rows
                if row["config_name"] == config
                and row["network_profile"] == profile
            ]
            successful = [
                row for row in matching if row["status"] == "success"
            ]
            success_counts[key] = (len(matching), len(successful), len(matching) - len(successful))
            values = []
            for row in successful:
                timing = row.get("tls_handshake_ms")
                if timing:
                    values.append(float(timing))
                elif row.get("handshake_latency_ms"):
                    values.append(float(row["handshake_latency_ms"]))
            grouped[key] = values

    ci_path = summary_dir / "confidence_intervals.csv"
    ci_fields = [
        "config", "profile", "metric", "n_success", "n_failed",
        "estimate", "ci_low", "ci_high", "confidence", "method",
    ]
    ci_rows = []
    seed_base = 1000
    for profile_index, profile in enumerate(PROFILES):
        for config_index, config in enumerate(CONFIGS):
            values = grouped[(config, profile)]
            n_total, n_success, n_failed = success_counts[(config, profile)]
            for metric, statistic in (
                ("mean_latency_ms", np.mean),
                ("median_latency_ms", np.median),
            ):
                if values:
                    estimate = float(statistic(values))
                    low, high = bootstrap_ci(
                        values,
                        statistic,
                        seed=seed_base + profile_index * 100 + config_index,
                    )
                else:
                    estimate = low = high = None
                ci_rows.append({
                    "config": config,
                    "profile": profile,
                    "metric": metric,
                    "n_success": n_success,
                    "n_failed": n_failed,
                    "estimate": "" if estimate is None else round(estimate, 6),
                    "ci_low": "" if low is None else round(low, 6),
                    "ci_high": "" if high is None else round(high, 6),
                    "confidence": 0.95,
                    "method": "bootstrap_percentile",
                })

    with ci_path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=ci_fields)
        writer.writeheader()
        writer.writerows(ci_rows)

    comparisons = []
    raw_pvalues = []
    pair_keys = []
    for profile in PROFILES:
        for config_a, config_b in itertools.combinations(CONFIGS, 2):
            a = grouped[(config_a, profile)]
            b = grouped[(config_b, profile)]
            if len(a) < 2 or len(b) < 2:
                comparisons.append({
                    "profile": profile,
                    "config_a": config_a,
                    "config_b": config_b,
                    "n_a": len(a),
                    "n_b": len(b),
                    "test": "mann_whitney_u",
                    "u_statistic": "",
                    "p_value": "",
                    "holm_adjusted_p": "",
                    "cliffs_delta": "" if cliffs_delta(a, b) is None else round(cliffs_delta(a, b), 6),
                    "effect_interpretation": "insufficient_samples",
                })
                continue
            u_statistic, p_value = stats.mannwhitneyu(
                a, b, alternative="two-sided", method="asymptotic"
            )
            delta = cliffs_delta(a, b)
            comparisons.append({
                "profile": profile,
                "config_a": config_a,
                "config_b": config_b,
                "n_a": len(a),
                "n_b": len(b),
                "test": "mann_whitney_u",
                "u_statistic": round(float(u_statistic), 6),
                "p_value": float(p_value),
                "holm_adjusted_p": "",
                "cliffs_delta": "" if delta is None else round(delta, 6),
                "effect_interpretation":
                    "negligible" if delta is None or abs(delta) < 0.147
                    else "small" if abs(delta) < 0.33
                    else "medium" if abs(delta) < 0.474
                    else "large",
            })
            raw_pvalues.append(float(p_value))
            pair_keys.append(len(comparisons) - 1)

    adjusted = holm_adjust(raw_pvalues) if raw_pvalues else []
    for adjusted_value, index in zip(adjusted, pair_keys):
        comparisons[index]["p_value"] = round(comparisons[index]["p_value"], 12)
        comparisons[index]["holm_adjusted_p"] = round(adjusted_value, 12)

    comparison_path = summary_dir / "statistical_comparisons.csv"
    comparison_fields = [
        "profile", "config_a", "config_b", "n_a", "n_b", "test",
        "u_statistic", "p_value", "holm_adjusted_p", "cliffs_delta",
        "effect_interpretation",
    ]
    with comparison_path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=comparison_fields)
        writer.writeheader()
        writer.writerows(comparisons)

    fig, axes = plt.subplots(1, len(PROFILES), figsize=(18, 5))
    for ax, profile in zip(axes, PROFILES):
        means = []
        low_errors = []
        high_errors = []
        labels = []
        for config in CONFIGS:
            row = next(
                row for row in ci_rows
                if row["config"] == config
                and row["profile"] == profile
                and row["metric"] == "mean_latency_ms"
            )
            mean = row["estimate"]
            means.append(float(mean) if mean != "" else 0)
            low_errors.append(
                float(mean) - float(row["ci_low"])
                if mean != "" and row["ci_low"] != ""
                else 0
            )
            high_errors.append(
                float(row["ci_high"]) - float(mean)
                if mean != "" and row["ci_high"] != ""
                else 0
            )
            labels.append(LABELS[config])
        ax.errorbar(
            labels,
            means,
            yerr=[low_errors, high_errors],
            fmt="o",
            capsize=5,
        )
        ax.set_title(profile.replace("_", " ").title())
        ax.set_ylabel("Mean TLS transaction duration (ms)")
        ax.tick_params(axis="x", rotation=30)
    fig.tight_layout()
    ci_figure = figures_dir / "bootstrap_mean_ci.png"
    fig.savefig(ci_figure, dpi=150)
    plt.close(fig)

    print(f"Wrote {ci_path}")
    print(f"Wrote {comparison_path}")
    print(f"Wrote {ci_figure}")


if __name__ == "__main__":
    main()
