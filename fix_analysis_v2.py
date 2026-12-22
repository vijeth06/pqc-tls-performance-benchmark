import re

with open('/home/vijeth_b/pqc-tls-study/analysis/generate_reports_final.py', 'r') as f:
    content = f.read()

# 1. Update StatResult dataclass
old_statresult = '''@dataclass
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
    p99_latency_ms: Optional[float] = None'''

new_statresult = '''@dataclass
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
    # PCAP analysis fields
    median_tcp_segments: Optional[float] = None
    median_packet_volume_bytes: Optional[float] = None
    median_retransmissions: Optional[float] = None
    mean_tcp_segments: Optional[float] = None
    mean_packet_volume_bytes: Optional[float] = None
    mean_retransmissions: Optional[float] = None'''

content = content.replace(old_statresult, new_statresult)

# 2. Add calculate_pcap_statistics function after calculate_statistics
old_calc = '''def calculate_statistics(latencies: List[float]) -> Dict[str, float]:
    """Calculate comprehensive statistics."""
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
    }'''

new_calc = '''def calculate_statistics(latencies: List[float]) -> Dict[str, float]:
    if not latencies:
        return {}
    return {
        'median': statistics.median(latencies),
        'mean': statistics.mean(latencies),
        'min': min(latencies),
        'max': max(latencies),
        'stdev': statistics.stdev(latencies) if len(latencies) > 1 else 0,
        'p95': np.percentile(latencies, 95),
        'p99': np.percentile(latencies, 99),
    }

def calculate_pcap_statistics(values: List[float]) -> Dict[str, float]:
    """Calculate statistics for PCAP analysis fields."""
    if not values:
        return {}
    return {
        'median': statistics.median(values),
        'mean': statistics.mean(values),
        'min': min(values),
        'max': max(values),
        'stdev': statistics.stdev(values) if len(values) > 1 else 0,
    }'''

content = content.replace(old_calc, new_calc)

# 3. Replace analyze_results function
old_analyze = '''def analyze_results(results: List[Dict]) -> Dict[str, StatResult]:
    """Group results by config and profile, calculate statistics."""
    # Group by config and profile
    groups = {}
    for r in results:
        if r['status'] != 'success' or r['handshake_latency_ms'] is None:
            continue
        key = (r['config_name'], r['network_profile'])
        if key not in groups:
            groups[key] = {'latencies': [], 'total': 0, 'success': 0, 'failed': 0}
        groups[key]['latencies'].append(r['handshake_latency_ms'])
        groups[key]['success'] += 1
    
    # Count total runs per group (including failures)
    for r in results:
        key = (r['config_name'], r['network_profile'])
        if key not in groups:
            groups[key] = {'latencies': [], 'total': 0, 'success': 0, 'failed': 0}
        groups[key]['total'] += 1
        if r['status'] == 'failed':
            groups[key]['failed'] += 1
    
    # Calculate statistics
    stat_results = {}
    for (config, profile), data in groups.items():
        latencies = data['latencies']
        stats = calculate_statistics(latencies)
        
        stat_results[f"{config}_{profile}"] = StatResult(
            config=config,
            profile=profile,
            n_total=data['total'],
            n_success=data['success'],
            n_failed=data['failed'],
            success_rate=data['success'] / data['total'] if data['total'] > 0 else 0,
            median_latency_ms=stats.get('median'),
            mean_latency_ms=stats.get('mean'),
            min_latency_ms=stats.get('min'),
            max_latency_ms=stats.get('max'),
            stdev_latency_ms=stats.get('stdev'),
            p95_latency_ms=stats.get('p95'),
            p99_latency_ms=stats.get('p99'),
        )
    
    return stat_results'''

new_analyze = '''def analyze_results(results: List[Dict]) -> Dict[str, StatResult]:
    # Use clean data - only success runs with valid latency
    groups = {}
    pcap_groups = {}
    for r in results:
        if r.get('status') == 'success' and r.get('handshake_latency_ms') is not None:
            key = (r['config_name'], r['network_profile'])
            if key not in groups:
                groups[key] = {'latencies': [], 'total': 0, 'success': 0, 'failed': 0}
                pcap_groups[key] = {'tcp_segments': [], 'packet_volume_bytes': [], 'retransmissions': []}
            groups[key]['latencies'].append(r['handshake_latency_ms'])
            groups[key]['success'] += 1
            # Collect PCAP data
            if r.get('tcp_segments') is not None:
                pcap_groups[key]['tcp_segments'].append(r['tcp_segments'])
            if r.get('packet_volume_bytes') is not None:
                pcap_groups[key]['packet_volume_bytes'].append(r['packet_volume_bytes'])
            if r.get('retransmissions') is not None:
                pcap_groups[key]['retransmissions'].append(r['retransmissions'])
    
    # Count all runs including failures
    for r in results:
        key = (r['config_name'], r['network_profile'])
        if key not in groups:
            groups[key] = {'latencies': [], 'total': 0, 'success': 0, 'failed': 0}
            pcap_groups[key] = {'tcp_segments': [], 'packet_volume_bytes': [], 'retransmissions': []}
        groups[key]['total'] += 1
        if r['status'] == 'failed':
            groups[key]['failed'] += 1
    
    stat_results = {}
    for (config, profile), data in groups.items():
        latencies = data['latencies']
        stats = calculate_statistics(latencies)
        pcap_stats = {}
        if key in pcap_groups:
            pcap_stats = {
                'tcp_segments': calculate_pcap_statistics(pcap_groups[key]['tcp_segments']),
                'packet_volume_bytes': calculate_pcap_statistics(pcap_groups[key]['packet_volume_bytes']),
                'retransmissions': calculate_pcap_statistics(pcap_groups[key]['retransmissions']),
            }
        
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
            median_tcp_segments=pcap_stats.get('tcp_segments', {}).get('median'),
            median_packet_volume_bytes=pcap_stats.get('packet_volume_bytes', {}).get('median'),
            median_retransmissions=pcap_stats.get('retransmissions', {}).get('median'),
            mean_tcp_segments=pcap_stats.get('tcp_segments', {}).get('mean'),
            mean_packet_volume_bytes=pcap_stats.get('packet_volume_bytes', {}).get('mean'),
            mean_retransmissions=pcap_stats.get('retransmissions', {}).get('mean'),
        )
    return stat_results'''

content = content.replace(old_analyze, new_analyze)

with open('/home/vijeth_b/pqc-tls-study/analysis/generate_reports_final.py', 'w') as f:
    f.write(content)
print('Updated')
