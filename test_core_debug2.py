import sys
import logging
logging.basicConfig(level=logging.DEBUG, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
sys.path.insert(0, '/home/vijeth_b/pqc-tls-study')
from benchmark.core import BenchmarkCore
core = BenchmarkCore()
result = core.run_single_test('classical', 'clean_lan', 111, 8443)
print(f"Result: {result.status}, latency={result.handshake_latency_ms}")
print(f"PCAP: packets={result.packet_count}, segments={result.tcp_segments}, retrans={result.retransmissions}, volume={result.packet_volume_bytes}")
