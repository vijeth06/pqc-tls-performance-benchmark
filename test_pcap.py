import sys
sys.path.insert(0, '/home/vijeth_b/pqc-tls-study')
from benchmark.core import BenchmarkCore
core = BenchmarkCore()
result = core._analyze_pcap('/home/vijeth_b/pqc-tls-study/data/raw/classical_clean_lan_rep101.pcap')
print(result)
