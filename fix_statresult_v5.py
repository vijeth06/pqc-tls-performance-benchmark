with open('/home/vijeth_b/pqc-tls-study/analysis/generate_reports_final.py', 'r') as f:
    content = f.read()

old = '''class StatResult:
    """Statistical result for a config/profile combination."""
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
    p99_latency_ms: Optional[float] = None'''

new = '''@dataclass
class StatResult:
    """Statistical result for a config/profile combination."""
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
    # PCAP analysis fields
    median_tcp_segments: Optional[float] = None
    median_packet_volume_bytes: Optional[float] = None
    median_retransmissions: Optional[float] = None
    mean_tcp_segments: Optional[float] = None
    mean_packet_volume_bytes: Optional[float] = None
    mean_retransmissions: Optional[float] = None'''

if old in content:
    content = content.replace(old, new)
    with open('/home/vijeth_b/pqc-tls-study/analysis/generate_reports_final.py', 'w') as f:
        f.write(content)
    print('Updated StatResult')
else:
    print('Old StatResult not found')
