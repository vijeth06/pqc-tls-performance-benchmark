import sys
sys.path.insert(0, '/home/vijeth_b/pqc-tls-study')
from benchmark.core import BenchmarkCore

# Monkey-patch the run_single_test method to add debug output
original_run_single_test = BenchmarkCore.run_single_test

def debug_run_single_test(self, config_name, network_profile, repetition, port):
    print(f"MONKEY: run_single_test called with config={config_name}, profile={network_profile}, rep={repetition}, port={port}", flush=True)
    result = original_run_single_test(self, config_name, network_profile, repetition, port)
    print(f"MONKEY: Result status={result.status}, latency={result.handshake_latency_ms}, packets={result.packet_count}", flush=True)
    return result

BenchmarkCore.run_single_test = debug_run_single_test

runner = BenchmarkCore()
result = runner.run_single_test('classical', 'clean_lan', 112, 8443)
print(f"Final result: status={result.status}, latency={result.handshake_latency_ms}, packets={result.packet_count}")
