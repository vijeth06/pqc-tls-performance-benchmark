import re
with open('/home/vijeth_b/pqc-tls-study/analysis/generate_reports_final.py', 'r') as f:
    content = f.read()

old = '''def analyze_results(results: List[Dict]) -> Dict[str, StatResult]:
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
            mean_latency_ms=stats.get('mean'),'''

new = '''def analyze_results(results: List[Dict]) -> Dict[str, StatResult]:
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
            mean_retransmissions=pcap_stats.get('retransmissions', {}).get('mean'),'''

with open('/home/vijeth_b/pqc-tls-study/analysis/generate_reports_final.py', 'r') as f:
    content = f.read()

if old in content:
    content = content.replace(old, new)
    with open('/home/vijeth_b/pqc-tls-study/analysis/generate_reports_final.py', 'w') as f:
        f.write(content)
    print('Updated analyze_results function')
else:
    print('Old analyze_results not found')
