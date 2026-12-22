import sys
import logging
logging.basicConfig(level=logging.DEBUG, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
sys.path.insert(0, '/home/vijeth_b/pqc-tls-study')
from benchmark.core import BenchmarkCore, save_result
from pathlib import Path
import csv
from datetime import datetime
import yaml

runner = BenchmarkCore()
result = runner.run_single_test('classical', 'clean_lan', 105, 8443)
print(f"Result: {result.status}, latency={result.handshake_latency_ms}")
print(f"PCAP: packets={result.packet_count}, segments={result.tcp_segments}, retrans={result.retransmissions}, volume={result.packet_volume_bytes}")

# Now write to CSV like single_test_runner does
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

file_exists = csv_file.exists()
fieldnames = list(row.keys())

with open(csv_file, 'a', newline='') as f:
    writer = csv.DictWriter(f, fieldnames=fieldnames)
    if not file_exists:
        writer.writeheader()
    writer.writerow(row)

print("Written to CSV")
