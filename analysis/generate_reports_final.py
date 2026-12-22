#!/usr/bin/env python3
"""
Statistical analysis and visualization for PQC TLS benchmark results.
Uses clean processed data.
"""

import sys
import os
import csv
import json
import yaml
import statistics
from pathlib import Path
from typing import Dict, List, Optional, Any
from dataclasses import dataclass
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import numpy as np

@dataclass
class StatResult:
    config: str
    profile: str
    n_total: int
    n_success: int
    n_failed: int
    success_rate: float
    median_latency_ms: Optional[float] = None
    mean_latency_ms: Optional[float] = None
    min_latency_ms: Optional[float] = None
    max_latency_ms: Optional[float] = None
    stdev_latency_ms: Optional[float] = None
    p95_latency_ms: Optional[float] = None
    p99_latency_ms: Optional[float] = None

def load_results(csv_path: str) -> List[Dict]:
    """Load benchmark results from CSV (clean processed version)."""
    results = []
    with open(csv_path, 'r') as f:
        reader = csv.DictReader(f)
        for row in reader:
            for key in ['handshake_latency_ms', 'tcp_connection_time_ms', 'total_time_ms',
                       'configured_delay_ms', 'configured_loss_percent',
                       'packet_count', 'tcp_segments', 'retransmissions', 
                       'packet_volume_bytes', 'certificate_chain_size_bytes']:
                if row[key] and row[key] != '':
                    try:
                        row[key] = float(row[key]) if '.' in str(row[key]) else int(row[key])
                    except ValueError:
                        row[key] = None
            results.append(row)
    return results

def calculate_statistics(latencies: List[float]) -> Dict[str, float]:
    if not latencies:
        return {}
    sorted_lat = sorted(latencies)
    n = len(sorted_lat)
    def percentile(p):
        idx = int(p * (n - 1))
        return sorted_lat[min(idx, n - 1)]
    return {
        'median': statistics.median(latencies),
        'mean': statistics.mean(latencies),
        'min': min(latencies),
        'max': max(latencies),
        'stdev': statistics.stdev(latencies) if n > 1 else 0,
        'p95': percentile(0.95),
        'p99': percentile(0.99),
    }

def check_pcap_files(results: List[Dict]) -> List[str]:
    """Check for missing PCAP files referenced in results. Returns list of missing paths."""
    missing = []
    for r in results:
        pcap = r.get("pcap_file", "")
        if pcap and not os.path.exists(pcap):
            missing.append(pcap)
    return missing


def analyze_results(results: List[Dict]) -> Dict[str, StatResult]:
    # Use clean data - only success runs with valid latency
    groups = {}
    for r in results:
        if r.get('status') == 'success' and r.get('handshake_latency_ms') is not None:
            key = (r['config_name'], r['network_profile'])
            if key not in groups:
                groups[key] = {'latencies': [], 'total': 0, 'success': 0, 'failed': 0}
            groups[key]['latencies'].append(r['handshake_latency_ms'])
            groups[key]['success'] += 1
    
    # Count all runs including failures
    for r in results:
        key = (r['config_name'], r['network_profile'])
        if key not in groups:
            groups[key] = {'latencies': [], 'total': 0, 'success': 0, 'failed': 0}
        groups[key]['total'] += 1
        if r['status'] == 'failed':
            groups[key]['failed'] += 1
    
    stat_results = {}
    for (config, profile), data in groups.items():
        latencies = data['latencies']
        stats = calculate_statistics(latencies)
        stat_results[f"{config}_{profile}"] = StatResult(
            config=config, profile=profile,
            n_total=data['total'], n_success=data['success'], n_failed=data['failed'],
            success_rate=data['success'] / data['total'] if data['total'] > 0 else 0,
            median_latency_ms=stats.get('median'),
            mean_latency_ms=stats.get('mean'),
            min_latency_ms=stats.get('min'),
            max_latency_ms=stats.get('max'),
            stdev_latency_ms=stats.get('stdev'),
            p95_latency_ms=stats.get('p95'),
            p99_latency_ms=stats.get('p99'),
        )
    return stat_results

def generate_plots(stat_results: Dict[str, StatResult], output_dir: str):
    Path(output_dir).mkdir(parents=True, exist_ok=True)
    configs = ['classical', 'hybrid', 'pure_pqc', 'code_based']
    profiles = ['clean_lan', 'normal_4g_wifi', 'congested_mobile']
    config_names = ['Classical\nX25519+ECDSA', 'Hybrid\nX25519MLKEM768+ML-DSA-65', 
                    'Pure PQC\nML-KEM-768+ML-DSA-65', 'Code-based\nHQC-KEM+SLH-DSA']
    
    # 1. Median latency across configurations (all profiles)
    fig, axes = plt.subplots(1, 3, figsize=(18, 5))
    for pi, profile in enumerate(profiles):
        ax = axes[pi]
        x = range(len(configs))
        medians = []
        for config in configs:
            key = f"{config}_{profile}"
            if key in stat_results:
                medians.append(stat_results[key].median_latency_ms or 0)
            else:
                medians.append(0)
        bars = ax.bar(x, medians, color=['steelblue', 'coral', 'seagreen', 'gold'], alpha=0.8)
        ax.set_ylabel('Median Latency (ms)')
        ax.set_title(f'{profile.replace("_", " ").title()}')
        ax.set_xticks(x)
        ax.set_xticklabels(config_names)
        ax.grid(axis='y', alpha=0.3)
        for bar in bars:
            height = bar.get_height()
            ax.annotate(f'{height:.1f}', xy=(bar.get_x() + bar.get_width() / 2, height),
                        xytext=(0, 3), textcoords="offset points", ha='center', va='bottom', fontsize=9)
    plt.suptitle('Median TLS Handshake Latency by Configuration & Network Profile')
    plt.tight_layout()
    plt.savefig(f'{output_dir}/median_latency_by_config_profile.png', dpi=150)
    plt.close()
    
    # 2. Combined view - Clean LAN only (clean data)
    fig, ax = plt.subplots(figsize=(10, 6))
    x = range(len(configs))
    clean_medians = [stat_results.get(f'{c}_clean_lan', StatResult('', '', 0, 0, 0, 0, 0, 0)).median_latency_ms or 0 for c in configs]
    normal_medians = [stat_results.get(f'{c}_normal_4g_wifi', StatResult('', '', 0, 0, 0, 0, 0, 0)).median_latency_ms or 0 for c in configs]
    congested_medians = [stat_results.get(f'{c}_congested_mobile', StatResult('', '', 0, 0, 0, 0, 0, 0)).median_latency_ms or 0 for c in configs]
    width = 0.25
    ax.bar([i - width for i in x], clean_medians, width, label='Clean LAN', color='steelblue', alpha=0.8)
    ax.bar(x, normal_medians, width, label='Normal 4G/WiFi', color='coral', alpha=0.8)
    ax.bar([i + width for i in x], congested_medians, width, label='Congested Mobile', color='seagreen', alpha=0.8)
    ax.set_ylabel('Median Latency (ms)')
    ax.set_title('Median TLS Handshake Latency by Configuration & Network Profile')
    ax.set_xticks(x)
    ax.set_xticklabels(config_names)
    ax.legend()
    ax.grid(axis='y', alpha=0.3)
    plt.tight_layout()
    plt.savefig(f'{output_dir}/median_latency_by_config.png', dpi=150)
    plt.close()
    
    # 3. Classical vs Hybrid vs Pure PQC vs Code-based (Clean LAN)
    fig, ax = plt.subplots(figsize=(10, 6))
    categories = ['Classical', 'Hybrid', 'Pure PQC', 'Code-based']
    clean_lan = [stat_results.get(f'{c}_clean_lan', StatResult('', '', 0, 0, 0, 0, 0, 0)).median_latency_ms or 0 for c in configs]
    bars = ax.bar(categories, clean_lan, color=['steelblue', 'coral', 'seagreen', 'gold'], alpha=0.8)
    ax.set_ylabel('Median Latency (ms)')
    ax.set_title('Classical vs Hybrid vs Pure PQC vs Code-based (Clean LAN)')
    ax.grid(axis='y', alpha=0.3)
    for bar in bars:
        height = bar.get_height()
        ax.annotate(f'{height:.1f}', xy=(bar.get_x() + bar.get_width() / 2, height),
                    xytext=(0, 3), textcoords="offset points", ha='center', va='bottom', fontsize=10)
    plt.tight_layout()
    plt.savefig(f'{output_dir}/classical_vs_hybrid_vs_pqc.png', dpi=150)
    plt.close()
    
    # 4. Latency under different network profiles
    fig, ax = plt.subplots(figsize=(12, 6))
    x = np.arange(len(configs))
    width = 0.25
    for i, profile in enumerate(profiles):
        medians = []
        for config in configs:
            key = f"{config}_{profile}"
            if key in stat_results:
                medians.append(stat_results[key].median_latency_ms or 0)
            else:
                medians.append(0)
        bars = ax.bar(x + (i - 1) * width, medians, width, label=profile.replace('_', ' ').title(), alpha=0.8)
    ax.set_ylabel('Median Latency (ms)')
    ax.set_title('TLS Handshake Latency by Configuration and Network Profile')
    ax.set_xticks(x)
    ax.set_xticklabels(config_names)
    ax.legend()
    ax.grid(axis='y', alpha=0.3)
    plt.tight_layout()
    plt.savefig(f'{output_dir}/latency_by_network_profile.png', dpi=150)
    plt.close()
    
    # 5. Classical vs Hybrid vs Pure PQC comparison
    fig, ax = plt.subplots(figsize=(10, 6))
    bars = ax.bar(categories, clean_lan, color=['steelblue', 'coral', 'seagreen', 'gold'], alpha=0.8)
    ax.set_ylabel('Median Latency (ms)')
    ax.set_title('Classical vs Hybrid vs Pure PQC vs Code-based (Clean LAN)')
    ax.grid(axis='y', alpha=0.3)
    for bar in bars:
        height = bar.get_height()
        ax.annotate(f'{height:.1f}', xy=(bar.get_x() + bar.get_width() / 2, height),
                    xytext=(0, 3), textcoords="offset points", ha='center', va='bottom', fontsize=10)
    plt.tight_layout()
    plt.savefig(f'{output_dir}/classical_vs_hybrid_vs_pqc.png', dpi=150)
    plt.close()
    
    # 6. TCP segments (placeholder)
    fig, ax = plt.subplots(figsize=(10, 6))
    ax.text(0.5, 0.5, 'TCP Segment Analysis\n(Requires packet capture processing)', ha='center', va='center', transform=ax.transAxes, fontsize=14)
    ax.set_title('TCP Segments per Handshake')
    plt.tight_layout()
    plt.savefig(f'{output_dir}/tcp_segments.png', dpi=150)
    plt.close()
    
    # 7. Packet volume
    fig, ax = plt.subplots(figsize=(10, 6))
    ax.text(0.5, 0.5, 'Packet Volume Analysis\n(Requires packet capture processing)', ha='center', va='center', transform=ax.transAxes, fontsize=14)
    ax.set_title('Handshake Packet Volume (bytes)')
    plt.tight_layout()
    plt.savefig(f'{output_dir}/packet_volume.png', dpi=150)
    plt.close()
    
    # 8. Retransmissions
    fig, ax = plt.subplots(figsize=(10, 6))
    ax.text(0.5, 0.5, 'Retransmission Analysis\n(Requires packet capture processing)', ha='center', va='center', transform=ax.transAxes, fontsize=14)
    ax.set_title('Retransmission Count by Configuration')
    plt.tight_layout()
    plt.savefig(f'{output_dir}/retransmissions.png', dpi=150)
    plt.close()
    
    # 9. Success rate
    fig, ax = plt.subplots(figsize=(10, 6))
    success_rates = []
    for config in configs:
        key = f'{config}_clean_lan'
        if key in stat_results:
            success_rates.append(stat_results[key].success_rate * 100)
        else:
            success_rates.append(0)
    bars = ax.bar(categories, success_rates, color=['steelblue', 'coral', 'seagreen', 'gold'], alpha=0.8)
    ax.set_ylabel('Success Rate (%)')
    ax.set_title('Connection Success Rate by Configuration (Clean LAN)')
    ax.set_ylim(0, 105)
    ax.grid(axis='y', alpha=0.3)
    for bar in bars:
        height = bar.get_height()
        ax.annotate(f'{height:.1f}%', xy=(bar.get_x() + bar.get_width() / 2, height),
                    xytext=(0, 3), textcoords="offset points", ha='center', va='bottom', fontsize=10)
    plt.tight_layout()
    plt.savefig(f'{output_dir}/success_rate.png', dpi=150)
    plt.close()
    
    # 10. Network profile comparison (grouped bar chart)
    fig, ax = plt.subplots(figsize=(14, 7))
    x = np.arange(len(configs))
    width = 0.25
    colors = ['steelblue', 'coral', 'seagreen']
    for i, profile in enumerate(profiles):
        medians = []
        for config in configs:
            key = f"{config}_{profile}"
            if key in stat_results and stat_results[key].median_latency_ms:
                medians.append(stat_results[key].median_latency_ms)
            else:
                medians.append(0)
        bars = ax.bar(x + (i - 1) * width, medians, width, label=profile.replace('_', ' ').title(), color=colors[i], alpha=0.8)
        for bar in bars:
            height = bar.get_height()
            if height > 0:
                ax.annotate(f'{height:.0f}', xy=(bar.get_x() + bar.get_width() / 2, height),
                            xytext=(0, 3), textcoords="offset points", ha='center', va='bottom', fontsize=8)
    ax.set_ylabel('Median Latency (ms)')
    ax.set_title('TLS Handshake Latency by Configuration and Network Profile')
    ax.set_xticks(x)
    ax.set_xticklabels(config_names)
    ax.legend()
    ax.grid(axis='y', alpha=0.3)
    plt.tight_layout()
    plt.savefig(f'{output_dir}/latency_by_network_profile.png', dpi=150)
    plt.close()
    
    print(f"Plots saved to {output_dir}")

def generate_summary_csv(stat_results: Dict[str, StatResult], output_path: str):
    fieldnames = ['config', 'profile', 'n_total', 'n_success', 'n_failed', 'success_rate',
                  'median_latency_ms', 'mean_latency_ms', 'min_latency_ms', 'max_latency_ms',
                  'stdev_latency_ms', 'p95_latency_ms', 'p99_latency_ms']
    with open(output_path, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for sr in stat_results.values():
            writer.writerow({
                'config': sr.config, 'profile': sr.profile,
                'n_total': sr.n_total, 'n_success': sr.n_success, 'n_failed': sr.n_failed,
                'success_rate': f"{sr.success_rate:.4f}",
                'median_latency_ms': f"{sr.median_latency_ms:.2f}" if sr.median_latency_ms else '',
                'mean_latency_ms': f"{sr.mean_latency_ms:.2f}" if sr.mean_latency_ms else '',
                'min_latency_ms': f"{sr.min_latency_ms:.2f}" if sr.min_latency_ms else '',
                'max_latency_ms': f"{sr.max_latency_ms:.2f}" if sr.max_latency_ms else '',
                'stdev_latency_ms': f"{sr.stdev_latency_ms:.2f}" if sr.stdev_latency_ms else '',
                'p95_latency_ms': f"{sr.p95_latency_ms:.2f}" if sr.p95_latency_ms else '',
                'p99_latency_ms': f"{sr.p99_latency_ms:.2f}" if sr.p99_latency_ms else '',
            })
    print(f"Summary CSV saved to {output_path}")

def main():
    csv_path = '/home/vijeth_b/pqc-tls-study/data/processed/benchmark_results_clean.csv'
    output_dir = '/home/vijeth_b/pqc-tls-study/reports/figures'
    summary_csv = '/home/vijeth_b/pqc-tls-study/data/summaries/statistical_summary.csv'
    
    if not os.path.exists(csv_path):
        print(f"Results file not found: {csv_path}")
        return
    
    print("Loading results...")
    results = load_results(csv_path)
    print(f"Loaded {len(results)} results")

    # Check for missing PCAP files
    missing_pcaps = check_pcap_files(results)
    if missing_pcaps:
        print(f"Warning: {len(missing_pcaps)} PCAP files referenced but missing on disk")
        for p in missing_pcaps[:10]:
            print(f"  Missing: {p}")
        if len(missing_pcaps) > 10:
            print(f"  ... and {len(missing_pcaps) - 10} more")
    
    print("Analyzing statistics...")
    stat_results = analyze_results(results)
    
    print("Generating plots...")
    generate_plots(stat_results, output_dir)
    
    print("Generating summary CSV...")
    generate_summary_csv(stat_results, summary_csv)
    
    print("\n" + "="*80)
    print("STATISTICAL SUMMARY")
    print("="*80)
    for key, sr in stat_results.items():
        print(f"\n{sr.config} / {sr.profile}:")
        print(f"  Runs: {sr.n_total} (Success: {sr.n_success}, Failed: {sr.n_failed})")
        print(f"  Success Rate: {sr.success_rate*100:.1f}%")
        if sr.median_latency_ms:
            print(f"  Median: {sr.median_latency_ms:.2f} ms")
            print(f"  Mean: {sr.mean_latency_ms:.2f} ms")
            print(f"  Min/Max: {sr.min_latency_ms:.2f} / {sr.max_latency_ms:.2f} ms")
            print(f"  P95: {sr.p95_latency_ms:.2f} ms")
            print(f"  P99: {sr.p99_latency_ms:.2f} ms")
            print(f"  StdDev: {sr.stdev_latency_ms:.2f} ms")

if __name__ == '__main__':
    main()