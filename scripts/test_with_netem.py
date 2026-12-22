#!/usr/bin/env python3
"""Test benchmark runner with network profile application"""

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
class TestCase:
    config_name: str
    network_profile: str
    repetition: int
    port: int

with open('/home/vijeth_b/pqc-tls-study/config/crypto_profiles.yaml', 'r') as f:
    crypto = yaml.safe_load(f)

with open('/home/vijeth_b/pqc-tls-study/config/network_profiles.yaml', 'r') as f:
    network = yaml.safe_load(f)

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

def _restore_network():
    """Restore network to default state."""
    try:
        subprocess.run(['sudo', 'tc', 'qdisc', 'del', 'dev', 'eth0', 'root'], 
                     capture_output=True, timeout=10)
    except Exception:
        pass

def _apply_network_profile(profile_name: str) -> bool:
    """Apply network impairment profile using sudo."""
    profile = network['network_profiles'].get(profile_name)
    if not profile:
        print(f"Unknown network profile: {profile_name}")
        return False
    
    # First restore
    _restore_network()
    
    if profile['delay_ms'] == 0 and profile['loss_percent'] == 0:
        print(f"  Network: Clean LAN (no impairment)")
        return True
    
    return True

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
    
    proc = subprocess.Popen(cmd, env=env, 
                           stdout=subprocess.DEVNULL, 
                           stderr=subprocess.DEVNULL)
    
    start_wait = time.time()
    while time.time() - start_wait < 10:
        if proc.poll() is not None:
            raise RuntimeError(f"Server failed to start (exit code: {proc.returncode})")
        result = subprocess.run(['ss', '-tlnp'], capture_output=True, text=True)
        if f':{port} ' in result.stdout:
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

def get_cert_paths(config_name: str) -> Dict[str, str]:
    base = '/home/vijeth_b/pqc-tls-study/certificates'
    return {
        'server_cert': f"{base}/server/{config_name}/server.crt",
        'server_key': f"{base}/server/{config_name}/server.key",
        'ca_cert': f"{base}/root/{config_name}/ca.crt",
    }

# Run 3 times with network profile application each time (like benchmark runner)
for i in range(3):
    print(f"\n=== Run {i+1} ===")
    
    # Apply network profile (like benchmark runner)
    _apply_network_profile('clean_lan')
    
    # Kill any existing server
    subprocess.run(['pkill', '-f', 'openssl.*s_server'], capture_output=True)
    time.sleep(0.5)
    
    print(f"Run {i+1}: Starting server...")
    server_process = start_tls_server('classical', 8443, crypto['crypto_profiles'])
    
    print(f"Run {i+1}: Running client...")
    client_result = run_tls_client('classical', 8443, crypto['crypto_profiles'])
    
    # Kill server
    if server_process:
        server_process.terminate()
        try:
            server_process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            server_process.kill()
        server_process = None
        time.sleep(0.5)
    
    print(f"Run {i+1}: Success:", client_result['success'])
    if client_result['success']:
        print(f"Run {i+1}: Latency: {client_result['handshake_latency_ms']:.2f} ms")
    else:
        print(f"Run {i+1}: Error:", client_result['output'][:500])
    
    time.sleep(1)