import sys
import argparse
import logging
from pathlib import Path

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)

sys.path.insert(0, '/home/vijeth_b/pqc-tls-study')

from benchmark.core import BenchmarkCore, save_result
import csv
import yaml
from datetime import datetime

def main():
    parser = argparse.ArgumentParser(description='Run single PQC TLS benchmark test')
    parser.add_argument('--config', required=True, choices=['classical', 'hybrid', 'pure_pqc', 'code_based'])
    parser.add_argument('--profile', required=True, choices=['clean_lan', 'normal_4g_wifi', 'congested_mobile'])
    parser.add_argument('--repetition', type=int, required=True)
    parser.add_argument('--port', type=int, required=True)
    args = parser.parse_args()

    runner = BenchmarkCore()
    result = runner.run_single_test(args.config, args.profile, args.repetition, args.port)
    
    print(f"DEBUG single_test_runner: result.status={result.status}, latency={result.handshake_latency_ms}, packets={result.packet_count}, segments={result.tcp_segments}, retrans={result.retransmissions}, volume={result.packet_volume_bytes}", flush=True)
    
    csv_file = Path('/home/vijeth_b/pqc-tls-study/data/raw/benchmark_results.csv')
    csv_file.parent.mkdir(parents=True, exist_ok=True)

    row = {
        'run_id': result.run_id,
        'timestamp': result.timestamp,
        'config_name': result.config_name,
        'kem_algorithm': result.kem_algorithm,
        'sig_algorithm': result.sig_algorithm,
        'network_profile': result.network_profile,
        'configured_delay_ms': result.configured_delay_ms,
        'configured_loss_percent': result.configured_loss_percent,
        'handshake_latency_ms': result.handshake_latency_ms if result.handshake_latency_ms else '',
        'total_time_ms': result.total_time_ms if result.total_time_ms else '',
        'packet_count': result.packet_count,
        'tcp_segments': result.tcp_segments,
        'retransmissions': result.retransmissions,
        'packet_volume_bytes': result.packet_volume_bytes,
        'certificate_chain_size_bytes': result.certificate_chain_size_bytes,
        'status': result.status,
        'error_message': result.error_message,
        'pcap_file': result.pcap_file,
    }

    csv_file = Path('/home/vijeth_b/pqc-tls-study/data/raw/benchmark_results.csv')
    csv_file.parent.mkdir(parents=True, exist_ok=True)
    file_exists = csv_file.exists()
    fieldnames = list(row.keys())

    with open(csv_file, 'a', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        if not file_exists:
            writer.writeheader()
        writer.writerow(row)

    if result.status == 'success':
        print(f"SUCCESS: {result.handshake_latency_ms:.2f} ms")
        print(f"  PCAP analysis: packets={result.packet_count}, tcp_segments={result.tcp_segments}, retransmissions={result.retransmissions}, volume={result.packet_volume_bytes} bytes")
        sys.exit(0)
    else:
        print(f"FAILED: {result.error_message}")
        sys.exit(1)

if __name__ == '__main__':
    import yaml
    import csv
    from datetime import datetime
    main()
