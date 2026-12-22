with open('/home/vijeth_b/pqc-tls-study/analysis/generate_reports_final.py', 'rb') as f:
    content = f.read()

old = b'class StatResult:\n    """Statistical result for a config/profile combination."""\n    config: str\n    profile: str\n    n_total: int\n    n_success: int\n    n_failed: int\n    success_rate: float\n    median_latency_ms: Optional[float] = None\n    mean_latency_ms: Optional[float] = None\n    min_latency_ms: Optional[float] = None\n    max_latency_ms: Optional[float] = None\n    stdev_latency_ms: Optional[float] = None\n    p95_latency_ms: Optional[float] = None\n    p99_latency_ms: Optional[float] = None\n'

new = b'@dataclass\nclass StatResult:\n    """Statistical result for a config/profile combination."""\n    config: str\n    profile: str\n    n_total: int\n    n_success: int\n    n_failed: int\n    success_rate: float\n    median_latency_ms: Optional[float] = None\n    mean_latency_ms: Optional[float] = None\n    min_latency_ms: Optional[float] = None\n    max_latency_ms: Optional[float] = None\n    stdev_latency_ms: Optional[float] = None\n    p95_latency_ms: Optional[float] = None\n    p99_latency_ms: Optional[float] = None\n    # PCAP analysis fields\n    median_tcp_segments: Optional[float] = None\n    median_packet_volume_bytes: Optional[float] = None\n    median_retransmissions: Optional[float] = None\n    mean_tcp_segments: Optional[float] = None\n    mean_packet_volume_bytes: Optional[float] = None\n    mean_retransmissions: Optional[float] = None\n'

if old in content:
    content = content.replace(old, new)
    with open('/home/vijeth_b/pqc-tls-study/analysis/generate_reports_final.py', 'wb') as f:
        f.write(content)
    print('Updated StatResult')
else:
    print('Old StatResult not found')
