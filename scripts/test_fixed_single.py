#!/usr/bin/env python3
"""Test single run with fixed benchmark runner logic"""

import subprocess
import os
import time
import sys
sys.path.insert(0, '/home/vijeth_b/pqc-tls-study')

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

# Load configs
with open('/home/vijeth_b/pqc-tls-study/config/crypto_profiles.yaml', 'r') as f:
    crypto = yaml.safe_load(f)

openssl_conf = '/home/vijeth_b/pqc-tls-study/openssl/openssl_pqc.cnf'
openssl_lib = '/usr/local/ssl-3.5.0/lib64'
openssl_bin = '/usr/bin/openssl'

def get_cert_paths(config_name: str) -> Dict[str, str]:
    base = '/home/vijeth_b/pqc-tls-study/certificates'
    return {
        'server_cert': f"{base}/server/{config_name}/server.crt",
        'server_key': f"{base}/server/{config_name}/server.key",
        'ca_cert': f"{base}/root/{config_name}/ca.crt",
    }

def start_tls_server(config_name: str, port: int, crypto_profiles: Dict):
    crypto_config = crypto_profiles[config_name]
    certs = get_cert_paths(config_name)
    
    env = os.environ.copy()
    env['OPENSSL_CONF'] = '/home/vijeth_b/pqc-tls-study/openssl/openssl_pqc.cnf'
    env['LD_LIBRARY_PATH'] = '/usr/local/ssl-3.5.0/lib64'
    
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
    proc = subprocess.Popen(cmd, env=env, 
                           stdout=subprocess.DEVNULL, 
                           stderr=subprocess.DEVNULL)
    
    start_wait = time.time()
    while time.time() - start_wait < 10:
        if proc.poll() is not None:
            raise RuntimeError(f"Server failed to start (exit code: {proc.returncode})")
        result = subprocess.run(['ss', '-tlnp'], capture_output=True, text=True)
        if f':{port} ' in result.stdout:
            print(f"  Server listening on port {port}")
            return proc
        time.sleep(0.2)
    
    raise RuntimeError(f"Server didn't start listening on port {port} within 10 seconds")

def run_tls_client(config_name: str, port: int, crypto_profiles: Dict):
    crypto_config = crypto_profiles[config_name]
    certs = get_cert_paths(config_name)
    
    env = os.environ.copy()
    env['OPENSSL_CONF'] = '/home/vijeth_b/pqc-tls-study/openssl/openssl_pqc.cnf'
    env['LD_LIBRARY_PATH'] = '/usr/local/ssl-3.5.0/lib64'
    
    cmd = [
        openssl_bin, 's_client',
        '-connect', f'localhost:{port}',
        '-CAfile', certs['ca_cert'],
        '-groups', crypto_config['tls']['groups'],
        '-tls1_3',
        '-quiet'
    ]
    
    start_time = time.perf_counter()
    try:
        client_result = subprocess.run(cmd, env=env, capture_output=True, text=True, 
                                     timeout=30, input="GET / HTTP/1.0\r\n\r\n")
        total_time = (time.perf_counter() - start_time) * 1000
        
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
        return {
            'success': False,
            'total_time_ms': None,
            'handshake_latency_ms': None,
            'output': 'Timeout',
            'returncode': -1
        }
    except Exception as e:
        return {
            'success': False,
            'total_time_ms': None,
            'handshake_latency_ms': None,
            'output': str(e),
            'returncode': -1
        }

# Run test
test_case = TestCase(config_name='classical', network_profile='clean_lan', repetition=1, port=8443)

print(f"Run: classical_clean_lan_rep001")

# Start server
server_process = start_tls_server('classical', 8443, crypto['crypto_profiles'])

# Run client
client_result = run_tls_client('classical', 8443, crypto['crypto_profiles'])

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