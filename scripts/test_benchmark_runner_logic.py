#!/usr/bin/env python3
"""Test exact benchmark runner run_single_test logic"""

import subprocess
import os
import time
import sys
sys.path.insert(0, '/home/vijeth_b/pqc-tls-study')

# Copy the exact functions from benchmark_runner
import yaml
from pathlib import Path
from dataclasses import dataclass
from typing import Dict, Optional, Any

@dataclass
class BenchmarkResult:
    run_id: str
    timestamp: str
    config_name: str
    kem_algorithm: str
    sig_algorithm: str
    network_profile: str
    configured_delay_ms: int
    configured_loss_percent: int
    handshake_latency_ms: Optional[float] = None
    tcp_connection_time_ms: Optional[float] = None
    total_time_ms: Optional[float] = None
    packet_count: int = 0
    tcp_segments: int = 0
    retransmissions: int = 0
    packet_volume_bytes: int = 0
    certificate_chain_size_bytes: int = 0
    status: str = 'pending'
    error_message: str = ''
    pcap_file: str = ''

@dataclass
class TestCase:
    config_name: str
    network_profile: str
    repetition: int
    port: int

def get_cert_paths(config_name: str) -> Dict[str, str]:
    base = '/home/vijeth_b/pqc-tls-study/certificates'
    return {
        'server_cert': f"{base}/server/{config_name}/server.crt",
        'server_key': f"{base}/server/{config_name}/server.key",
        'ca_cert': f"{base}/root/{config_name}/ca.crt",
    }

def get_certificate_chain_size(config_name: str) -> int:
    certs = get_cert_paths(config_name)
    total = 0
    for key in ['server_cert', 'ca_cert']:
        path = certs[key]
        if os.path.exists(path):
            total += os.path.getsize(path)
    return total

def start_tls_server(config_name: str, port: int, crypto_profiles: Dict, openssl_conf: str, openssl_lib: str, openssl_bin: str):
    crypto_config = crypto_profiles[config_name]
    certs = get_cert_paths(config_name)
    
    env = os.environ.copy()
    env['OPENSSL_CONF'] = openssl_conf
    env['LD_LIBRARY_PATH'] = openssl_lib
    
    cmd = [
        openssl_bin, 's_server',
        '-cert', certs['server_cert'],
        '-key', certs['server_key'],
        '-accept', str(port),
        '-tls1_3',
        '-groups', crypto_config['tls']['groups'],
        '-www',
        '-quiet'
    ]
    
    print(f"  Starting server on port {port} with {crypto_config['tls']['groups']}")
    proc = subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    
    start_wait = time.time()
    while time.time() - start_wait < 10:
        if proc.poll() is not None:
            stdout, stderr = proc.communicate()
            raise RuntimeError(f"Server failed to start: {stderr.decode()[:200]}")
        result = subprocess.run(['ss', '-tlnp'], capture_output=True, text=True)
        if f':{port} ' in result.stdout:
            print(f"  Server listening on port {port}")
            return proc
        time.sleep(0.2)
    
    raise RuntimeError(f"Server didn't start listening on port {port} within 10 seconds")

def run_tls_client(config_name: str, port: int, pcap_file: str, crypto_profiles: Dict, openssl_conf: str, openssl_lib: str, openssl_bin: str):
    crypto_config = crypto_profiles[config_name]
    certs = get_cert_paths(config_name)
    
    env = os.environ.copy()
    env['OPENSSL_CONF'] = openssl_conf
    env['LD_LIBRARY_PATH'] = openssl_lib
    
    cmd = [
        openssl_bin, 's_client',
        '-connect', f'localhost:{port}',
        '-CAfile', certs['ca_cert'],
        '-groups', crypto_config['tls']['groups'],
        '-tls1_3',
        '-quiet'
    ]
    
    capture_proc = None
    if pcap_file:
        capture_cmd = [
            'tshark', '-i', 'lo', 
            '-f', f'port {port}',
            '-w', pcap_file,
            '-a', 'duration:20',
            '-Q'
        ]
        capture_proc = subprocess.Popen(capture_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1)
    
    start_time = time.perf_counter()
    try:
        client_result = subprocess.run(cmd, env=env, capture_output=True, text=True, 
                                     timeout=30, input="GET / HTTP/1.0\r\n\r\n")
        total_time = (time.perf_counter() - start_time) * 1000
        
        if capture_proc:
            capture_proc.wait(timeout=10)
        
        output = client_result.stdout + client_result.stderr
        success = (client_result.returncode == 0 and 
                  ('CONNECTED' in output or 'HTTP/1.0 200 ok' in output or 'Content-type: text/html' in output))
        
        return {
            'success': success,
            'total_time_ms': total_time,
            'handshake_latency_ms': total_time,
            'output': output,
            'returncode': client_result.returncode
        }
        
    except subprocess.TimeoutExpired:
        if capture_proc:
            capture_proc.terminate()
        return {
            'success': False,
            'total_time_ms': None,
            'handshake_latency_ms': None,
            'output': 'Timeout',
            'returncode': -1
        }
    except Exception as e:
        if capture_proc:
            capture_proc.terminate()
        return {
            'success': False,
            'total_time_ms': None,
            'handshake_latency_ms': None,
            'output': str(e),
            'returncode': -1
        }

# Load configs
with open('/home/vijeth_b/pqc-tls-study/config/crypto_profiles.yaml', 'r') as f:
    crypto = yaml.safe_load(f)

openssl_conf = '/home/vijeth_b/pqc-tls-study/openssl/openssl_pqc.cnf'
openssl_lib = '/home/vijeth_b/pqc-tls-study/openssl_pqc.cnf'  # This is wrong in benchmark runner!
openssl_lib = '/usr/local/ssl-3.5.0/lib64'
openssl_bin = '/usr/bin/openssl'

# Run single test
test_case = TestCase(config_name='classical', network_profile='clean_lan', repetition=1, port=8443)
crypto_config = crypto['crypto_profiles'][test_case.config_name]
network_profile_config = {'delay_ms': 0, 'loss_percent': 0}

run_id = f"{test_case.config_name}_{test_case.network_profile}_rep{test_case.repetition:03d}"
print(f"Run: {run_id}")

certs = get_cert_paths(test_case.config_name)
print(f"Server cert: {certs['server_cert']}")
print(f"Server key: {certs['server_key']}")
print(f"CA cert: {certs['ca_cert']}")

# Start server
server_process = start_tls_server(test_case.config_name, test_case.port, crypto['crypto_profiles'], openssl_conf, openssl_lib, openssl_bin)

# Run client
pcap_dir = Path('/home/vijeth_b/pqc-tls-study/data/raw')
pcap_dir.mkdir(parents=True, exist_ok=True)
pcap_file = str(pcap_dir / f"{run_id}.pcap")

client_result = run_tls_client(test_case.config_name, test_case.port, pcap_file, 
                               crypto['crypto_profiles'], openssl_conf, openssl_lib, openssl_bin)

# Kill server
if server_process:
    server_process.terminate()
    try:
        server_process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        server_process.kill()
    server_process = None

print("Client result:", client_result)
print("Success:", client_result['success'])
if client_result['success']:
    print(f"Latency: {client_result['handshake_latency_ms']:.2f} ms")
else:
    print("Error:", client_result['output'][:500])