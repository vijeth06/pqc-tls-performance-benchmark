with open('/home/vijeth_b/pqc-tls-study/analysis/generate_reports_final.py', 'r') as f:
    content = f.read()

old = """def generate_summary_csv(stat_results: Dict[str, StatResult], output_path: str):
    \"\"\"Generate CSV summary of statistics.\"\"\"
    fieldnames = ['config', 'profile', 'n_total', 'n_success', 'n_failed', 'success_rate',
                  'median_latency_ms', 'mean_latency_ms', 'min_latency_ms', 'max_latency_ms',
                  'stdev_latency_ms', 'p95_latency_ms', 'p99_latency_ms']
    
    with open(output_path, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for sr in stat_results.values():
            writer.writerow({
                'config': sr.config,
                'profile': sr.profile,
                'n_total': sr.n_total,
                'n_success': sr.n_success,
                'n_failed': sr.n_failed,
                'success_rate': f\"{sr.success_rate:.4f}\",
                'median_latency_ms': f\"{sr.median_latency_ms:.2f}\" if sr.median_latency_ms else '',
                'mean_latency_ms': f\"{sr.mean_latency_ms:.2f}\" if sr.mean_latency_ms else '',
                'min_latency_ms': f\"{sr.min_latency_ms:.2f}\" if sr.min_latency_ms else '',
                'max_latency_ms': f\"{sr.max_latency_ms:.2f}\" if sr.max_latency_ms else '',
                'stdev_latency_ms': f\"{sr.stdev_latency_ms:.2f}\" if sr.stdev_latency_ms else '',
                'p95_latency_ms': f\"{sr.p95_latency_ms:.2f}\" if sr.p95_latency_ms else '',
                'p99_latency_ms': f\"{sr.p99_latency_ms:.2f}\" if sr.p99_latency_ms else '',
            })
    print(f\"Summary CSV saved to {output_path}\")"""

new = """def generate_summary_csv(stat_results: Dict[str, StatResult], output_path: str):
    \"\"\"Generate CSV summary of statistics.\"\"\"
    fieldnames = ['config', 'profile', 'n_total', 'n_success', 'n_failed', 'success_rate',
                  'median_latency_ms', 'mean_latency_ms', 'min_latency_ms', 'max_latency_ms',
                  'stdev_latency_ms', 'p95_latency_ms', 'p99_latency_ms',
                  'median_tcp_segments', 'median_packet_volume_bytes', 'median_retransmissions',
                  'mean_tcp_segments', 'mean_packet_volume_bytes', 'mean_retransmissions']
    
    with open(output_path, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for sr in stat_results.values():
            writer.writerow({
                'config': sr.config,
                'profile': sr.profile,
                'n_total': sr.n_total,
                'n_success': sr.n_success,
                'n_failed': sr.n_failed,
                'success_rate': f\"{sr.success_rate:.4f}\",
                'median_latency_ms': f\"{sr.median_latency_ms:.2f}\" if sr.median_latency_ms else '',
                'mean_latency_ms': f\"{sr.mean_latency_ms:.2f}\" if sr.mean_latency_ms else '',
                'min_latency_ms': f\"{sr.min_latency_ms:.2f}\" if sr.min_latency_ms else '',
                'max_latency_ms': f\"{sr.max_latency_ms:.2f}\" if sr.max_latency_ms else '',
                'stdev_latency_ms': f\"{sr.stdev_latency_ms:.2f}\" if sr.stdev_latency_ms else '',
                'p95_latency_ms': f\"{sr.p95_latency_ms:.2f}\" if sr.p95_latency_ms else '',
                'p99_latency_ms': f\"{sr.p99_latency_ms:.2f}\" if sr.p99_latency_ms else '',
                'median_tcp_segments': f\"{sr.median_tcp_segments:.1f}\" if sr.median_tcp_segments is not None else '',
                'median_packet_volume_bytes': f\"{sr.median_packet_volume_bytes:.1f}\" if sr.median_packet_volume_bytes is not None else '',
                'median_retransmissions': f\"{sr.median_retransmissions:.1f}\" if sr.median_retransmissions is not None else '',
                'mean_tcp_segments': f\"{sr.mean_tcp_segments:.1f}\" if sr.mean_tcp_segments is not None else '',
                'mean_packet_volume_bytes': f\"{sr.mean_packet_volume_bytes:.1f}\" if sr.mean_packet_volume_bytes is not None else '',
                'mean_retransmissions': f\"{sr.mean_retransmissions:.1f}\" if sr.mean_retransmissions is not None else '',
            })
    print(f\"Summary CSV saved to {output_path}\")"""

with open('/home/vijeth_b/pqc-tls-study/analysis/generate_reports_final.py', 'r') as f:
    content = f.read()

old = '''def generate_summary_csv(stat_results: Dict[str, StatResult], output_path: str):
    """Generate CSV summary of statistics."""
    fieldnames = ['config', 'profile', 'n_total', 'n_success', 'n_failed', 'success_rate',
                  'median_latency_ms', 'mean_latency_ms', 'min_latency_ms', 'max_latency_ms',
                  'stdev_latency_ms', 'p95_latency_ms', 'p99_latency_ms']
    
    with open(output_path, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for sr in stat_results.values():
            writer.writerow({
                'config': sr.config,
                'profile': sr.profile,
                'n_total': sr.n_total,
                'n_success': sr.n_success,
                'n_failed': sr.n_failed,
                'success_rate': f"{sr.success_rate:.4f}",
                'median_latency_ms': f"{sr.median_latency_ms:.2f}" if sr.median_latency_ms else '',
                'mean_latency_ms': f"{sr.mean_latency_ms:.2f}" if sr.mean_latency_ms else '',
                'min_latency_ms': f"{sr.min_latency_ms:.2f}" if sr.min_latency_ms else '',
                'max_latency_ms': f"{sr.max_latency_ms:.2f}" if sr.max_latency_ms else '',
                'stdev_latency_ms': f"{sr.stdev_latency_ms:.2f}" if sr.stdev_latency_ms else '',
                'p95_latency_ms': f"{sr.p95_latency_ms:.2f}" if sr.p95_latency_ms else '',
                'p99_latency_ms': f"{sr.p99_latency_ms:.2f}" if sr.p99_latency_ms else '',
            })
    print(f"Summary CSV saved to {output_path}")'''

new = '''def generate_summary_csv(stat_results: Dict[str, StatResult], output_path: str):
    """Generate CSV summary of statistics."""
    fieldnames = ['config', 'profile', 'n_total', 'n_success', 'n_failed', 'success_rate',
                  'median_latency_ms', 'mean_latency_ms', 'min_latency_ms', 'max_latency_ms',
                  'stdev_latency_ms', 'p95_latency_ms', 'p99_latency_ms',
                  'median_tcp_segments', 'median_packet_volume_bytes', 'median_retransmissions',
                  'mean_tcp_segments', 'mean_packet_volume_bytes', 'mean_retransmissions']
    
    with open(output_path, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for sr in stat_results.values():
            writer.writerow({
                'config': sr.config,
                'profile': sr.profile,
                'n_total': sr.n_total,
                'n_success': sr.n_success,
                'n_failed': sr.n_failed,
                'success_rate': f"{sr.success_rate:.4f}",
                'median_latency_ms': f"{sr.median_latency_ms:.2f}" if sr.median_latency_ms else '',
                'mean_latency_ms': f"{sr.mean_latency_ms:.2f}" if sr.mean_latency_ms else '',
                'min_latency_ms': f"{sr.min_latency_ms:.2f}" if sr.min_latency_ms else '',
                'max_latency_ms': f"{sr.max_latency_ms:.2f}" if sr.max_latency_ms else '',
                'stdev_latency_ms': f"{sr.stdev_latency_ms:.2f}" if sr.stdev_latency_ms else '',
                'p95_latency_ms': f"{sr.p95_latency_ms:.2f}" if sr.p95_latency_ms else '',
                'p99_latency_ms': f"{sr.p99_latency_ms:.2f}" if sr.p99_latency_ms else '',
                'median_tcp_segments': f"{sr.median_tcp_segments:.1f}" if sr.median_tcp_segments is not None else '',
                'median_packet_volume_bytes': f"{sr.median_packet_volume_bytes:.1f}" if sr.median_packet_volume_bytes is not None else '',
                'median_retransmissions': f"{sr.median_retransmissions:.1f}" if sr.median_retransmissions is not None else '',
                'mean_tcp_segments': f"{sr.mean_tcp_segments:.1f}" if sr.mean_tcp_segments is not None else '',
                'mean_packet_volume_bytes': f"{sr.mean_packet_volume_bytes:.1f}" if sr.mean_packet_volume_bytes is not None else '',
                'mean_retransmissions': f"{sr.mean_retransmissions:.1f}" if sr.mean_retransmissions is not None else '',
            })
    print(f"Summary CSV saved to {output_path}")'''

with open('/home/vijeth_b/pqc-tls-study/analysis/generate_reports_final.py', 'r') as f:
    content = f.read()

if old in content:
    content = content.replace(old, new)
    with open('/home/vijeth_b/pqc-tls-study/analysis/generate_reports_final.py', 'w') as f:
        f.write(content)
    print('Updated generate_summary_csv')
else:
    print('Old function not found')
