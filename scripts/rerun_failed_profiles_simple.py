#!/usr/bin/env python3
"""Re-run only failed network profiles (normal_4g_wifi, congested_mobile)"""

import subprocess
import os
import time
import csv
import yaml
import sys
from datetime import datetime
from pathlib import Path
from typing import Dict, Optional, Any
from dataclasses import dataclass, asdict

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
    total_time_ms: Optional[float] = None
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
        'server_cert': f"/home/vijeth_b/pqc-tls-study/certificates/server/{config_name}/server.crt",
        'server_key': f"/home/vijeth_b/pqc-tls-study/certificates/server/{config_name}/server.key",
        'ca_cert': f"/home/vijeth_b/pqc-tls-study/certificates/root/{config_name}/ca.crt",
    }

def apply_netem(profile_name: str) -> bool:
    profiles = {
        'clean_lan': {'delay_ms': 0, 'loss_percent': 0},
        'normal_4g_wifi': {'delay_ms': 50, 'loss_percent': 1},
        'congested_mobile': {'delay_ms': 100, 'loss_percent': 3},
    }
    profile = {'clean_lan': {'delay_ms': 0, 'loss_percent': 0},
               'normal_4g_wifi': {'delay_ms': 50, 'loss_percent': 1},
               'congested_mobile': {'delay_ms': 100, 'loss_percent': 3}}.get(profile_name)
    if not profile:
        return False
    
    # Restore first
    subprocess.run(["sudo", "tc", "qdisc", "del", "dev", "lo", "root"], capture_output=True, timeout=10)
    
    if profile['delay_ms'] == 0 and profile['loss_percent'] == 0:
        return True
    
    cmd = ["sudo", "tc", "qdisc", "add", "dev", "lo", "root", "netem"]
    if profile['delay_ms'] > 0:
        cmd.extend(['delay', f"{profile['delay_ms']}ms"])
    if profile['loss_percent'] > 0:
        cmd.extend(['loss', 'random', f"{profile['loss_percent']}%"])
    cmd.extend(['limit', '1000'])
    
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if result.returncode != 0:
            subprocess.run(["sudo", "tc", "qdisc", "del", "dev", "lo", "root"], capture_output=True)
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            if result.returncode != 0:
                return False
        return True
    except Exception:
        return False

def restore_network():
    subprocess.run(["sudo", "tc", "qdisc", "del", "dev", "lo", "root"], capture_output=True, timeout=10)

def get_cert_paths(config_name: str):
    base = '/home/vijeth_b/pqc-tls-study/certificates'
    return {
        'server_cert': f"/home/vijeth_b/pqc-tls-study/certificates/server/{config_name}/server.crt",
        'server_key': f"/home/vijeth_b/pqc-tls-study/certificates/server/{config_name}/server.key",
        'ca_cert': f"/home/vijeth_b/pqc-tls-study/certificates/root/{config_name}/ca.crt",
    }

def run_test(config_name, network_profile, repetition, port):
    run_id = f"{config_name}_{network_profile}_rep{repetition:03d}"
    timestamp = datetime.now().isoformat()
    
    print(f"\n{'='*60}")
    print(f"Run: {run_id}")
    print(f"{'='*60}")
    
    # Apply netem
    if not apply_netem(network_profile):
        print(f"  Failed to apply netem for {network_profile}")
        return None
    
    # Kill existing servers
    subprocess.run(['pkill', '-f', 'openssl.*s_server'], capture_output=True)
    time.sleep(0.5)
    
    certs = {
        'server_cert': f"/home/vijeth_b/pqc-tls-study/certificates/server/{config_name}/server.crt",
        'server_key': f"/home/vijeth_b/pqc-tls-study/certificates/server/{config_name}/server.key",
        'ca_cert': f"/home/vijeth_b/pqc-tls-study/certificates/root/{config_name}/ca.crt",
    }
    
    groups = {'classical': 'X25519', 'hybrid': 'X25519MLKEM768', 
              'pure_pqc': 'mlkem768', 'code_based': 'hqc1'}
    
    env = os.environ.copy()
    env['OPENSSL_CONF'] = '/home/vijeth_b/pqc-tls-study/openssl/openssl_pqc.cnf'
    env['LD_LIBRARY_PATH'] = '/usr/local/ssl-3.5.0/lib64'
    
    # Start server
    server_proc = subprocess.Popen(
        ['/usr/bin/openssl', 's_server',
         '-cert', f"/home/vijeth_b/pqc-tls-study/certificates/server/{config_name}/server.crt",
         '-key', f"/home/vijeth_b/pqc-tls-study/certificates/server/{config_name}/server.key",
         '-accept', str(port),
         '-tls1_3', '-groups', groups[config_name], '-www', '-quiet'],
        env={'OPENSSL_CONF': '/home/vijeth_b/pqc-tls-study/openssl/openssl_pqc.cnf',
             'LD_LIBRARY_PATH': '/usr/local/ssl-3.5.0/lib64'},
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    
    # Wait for server
    start_wait = time.time()
    while time.time() - start_wait < 10:
        if server_proc.poll() is not None:
            return None
        result = subprocess.run(['ss', '-tlnp'], capture_output=True, text=True)
        if f':{port} ' in result.stdout:
            break
        time.sleep(0.2)
    else:
        return None
    
    # Start packet capture
    pcap_file = f"/home/vijeth_b/pqc-tls-study/data/raw/{config_name}_{network_profile}_rep{repetition:03d}.pcap"
    capture_proc = subprocess.Popen(['tshark', '-i', 'lo', '-f', f'port {port}', '-w', f"/home/vijeth_b/pqc-tls-study/data/raw/{config_name}_{network_profile}_rep{repetition:03d}.pcap", '-a', 'duration:10', '-Q'], 
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1)
    
    # Run client
    client_cmd = [
        "/usr/bin/openssl", "s_client",
        "-connect", f"localhost:{port}",
        "-CAfile", f"/home/vijeth_b/pqc-tls-study/certificates/root/{config_name}/ca.crt",
        "-groups", {'classical': 'X25519', 'hybrid': 'X25519MLKEM768', 
                    'pure_pqc': 'mlkem768', 'code_based': 'hqc1'}[config_name],
        "-tls1_3", "-quiet"
    ]
    
    client_env = {'OPENSSL_CONF': '/home/vijeth_b/pqc-tls-study/openssl/openssl_pqc.cnf',
                  'LD_LIBRARY_PATH': '/usr/local/ssl-3.5.0/lib64'}
    
    start_time = time.perf_counter()
    try:
        client_result = subprocess.run(
            ['/usr/bin/openssl', 's_client',
             '-connect', f'localhost:{port}',
             '-CAfile', f"/home/vijeth_b/pqc-tls-study/certificates/root/{config_name}/ca.crt",
             '-groups', {'classical': 'X25519', 'hybrid': 'X25519MLKEM768', 
                         'pure_pqc': 'mlkem768', 'code_based': 'hqc1'}[config_name],
             '-tls1_3', '-quiet'],
        env={'OPENSSL_CONF': '/home/vijeth_b/pqc-tls-study/openssl/openssl_pqc.cnf',
             'LD_LIBRARY_PATH': '/usr/local/ssl-3.5.0/lib64'},
        capture_output=True, text=True, timeout=60, input="GET / HTTP/1.0\r\n\r\n")
        total_time = (time.perf_counter() - start_time) * 1000
        
        output = client_result.stdout + client_result.stderr
        success = (client_result.returncode == 0 and 
                  ('CONNECTED' in output or 'HTTP/1.0 200 ok' in output or 'Content-type: text/html' in output))
        
        client_data = {'success': success, 'total_time_ms': total_time,
                      'handshake_latency_ms': total_time, 'output': output}
    except Exception as e:
        client_data = {'success': False, 'total_time_ms': None, 'output': str(e)}
    
    # Kill server
    subprocess.run(['pkill', '-f', 'openssl.*s_server'], capture_output=True)
    time.sleep(0.5)
    time.sleep(2)  # Wait for capture
    
    if client_data['success']:
        print(f"  Success: {total_time:.2f} ms")
        return {'success': True, 'latency': client_data['handshake_latency_ms']}
    else:
        print(f"  Failed")
        return None

def main():
    # Load configs
    with open('/home/vijeth_b/pqc-tls-study/config/benchmark_config.yaml', 'r') as f:
        config = yaml.safe_load(f)
    with open('/home/vijeth_b/pqc-tls-study/config/crypto_profiles.yaml', 'r') as f:
        crypto = yaml.safe_load(f)
    with open('/home/vijeth_b/pqc-tls-study/config/network_profiles.yaml', 'r') as f:
        network = yaml.safe_load(f)
    
    configs = ['classical', 'hybrid', 'pure_pqc', 'code_based']
    profiles = ['normal_4g_wifi', 'congested_mobile']
    repetitions = 50
    config_ports = {'classical': 8443, 'hybrid': 8444, 'pure_pqc': 8445, 'code_based': 8446}
    
    print("Re-running failed network profiles...")
    print(f"Configs: {configs}")
    print(f"Profiles: {profiles}")
    print(f"Repetitions: {repetitions}")
    print(f"Total runs: {len(configs) * len(profiles) * repetitions}")
    
    # CSV setup
    csv_file = Path('/home/vijeth_b/pqc-tls-study/data/processed/benchmark_results_clean.csv')
    csv_file.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = ['run_id', 'timestamp', 'config_name', 'kem_algorithm', 'sig_algorithm',
                  'network_profile', 'configured_delay_ms', 'configured_loss_percent',
                  'handshake_latency_ms', 'total_time_ms', 'packet_count', 'tcp_segments',
                  'retransmissions', 'packet_volume_bytes', 'certificate_chain_size_bytes',
                  'status', 'error_message', 'pcap_file']
    if not csv_file.exists():
        with open(csv_file, 'w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
    
    crypto_profiles = {
        'classical': {'kem': 'X25519', 'sig': 'ECDSA', 'groups': 'X25519'},
        'hybrid': {'kem': 'X25519MLKEM768', 'sig': 'ML-DSA-65', 'groups': 'X25519MLKEM768'},
        'pure_pqc': {'kem': 'ML-KEM-768', 'sig': 'ML-DSA-65', 'groups': 'mlkem768'},
        'code_based': {'kem': 'HQC', 'sig': 'Falcon-512', 'groups': 'hqc1'},
    }
    
    for config in ['classical', 'hybrid', 'pure_pqc', 'code_based']:
        for profile in ['normal_4g_wifi', 'congested_mobile']:
            for rep in range(1, 51):
                port = {'classical': 8443, 'hybrid': 8444, 'pure_pqc': 8445, 'code_based': 8446}[config]
                profile = profile
                
                run_id = f"{config}_{profile}_rep{rep:03d}"
                timestamp = datetime.now().isoformat()
                
                print(f"\n{'='*60}")
                print(f"Run: {run_id}")
                print(f"{'='*60}")
                
                if not apply_netem(profile):
                    print(f"  Failed to apply netem")
                    continue
                
                # Kill existing
                subprocess.run(['pkill', '-f', 'openssl.*s_server'], capture_output=True)
                time.sleep(0.5)
                
                certs = {
                    'server_cert': f"/home/vijeth_b/pqc-tls-study/certificates/server/{config}/server.crt",
                    'server_key': f"/home/vijeth_b/pqc-tls-study/certificates/server/{config}/server.key",
                    'ca_cert': f"/home/vijeth_b/pqc-tls-study/certificates/root/{config}/ca.crt",
                }
                
                groups = {'classical': 'X25519', 'hybrid': 'X25519MLKEM768', 
                          'pure_pqc': 'mlkem768', 'code_based': 'hqc1'}
                
                env = os.environ.copy()
                env['OPENSSL_CONF'] = '/home/vijeth_b/pqc-tls-study/openssl/openssl_pqc.cnf'
                env['LD_LIBRARY_PATH'] = '/usr/local/ssl-3.5.0/lib64'
                
                server_proc = subprocess.Popen(
                    ['/usr/bin/openssl', 's_server',
                     '-cert', f"/home/vijeth_b/pqc-tls-study/certificates/server/{config}/server.crt",
                     '-key', f"/home/vijeth_b/pqc-tls-study/certificates/server/{config}/server.key",
                     '-accept', str(port), '-tls1_3', '-groups', groups[config], '-www', '-quiet'],
                    env={'OPENSSL_CONF': '/home/vijeth_b/pqc-tls-study/openssl/openssl_pqc.cnf',
                         'LD_LIBRARY_PATH': '/usr/local/ssl-3.5.0/lib64'},
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
                )
                
                # Wait for server
                start_wait = time.time()
                while time.time() - start_wait < 10:
                    if server_proc.poll() is not None:
                        break
                    result = subprocess.run(['ss', '-tlnp'], capture_output=True, text=True)
                    if f':{port} ' in result.stdout:
                        break
                    time.sleep(0.2)
                else:
                    subprocess.run(['pkill', '-f', 'openssl.*s_server'], capture_output=True)
                    continue
                
                # PCAP
                pcap_file = f"/home/vijeth_b/pqc-tls-study/data/raw/{config}_{profile}_rep{rep:03d}.pcap"
                capture_proc = subprocess.Popen(['tshark', '-i', 'lo', '-f', f'port {port}', '-w', pcap_file, '-a', 'duration:10', '-Q'],
                                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                time.sleep(1)
                
                # Run client
                client_cmd = [
                    "/usr/bin/openssl", "s_client",
                    "-connect", f"localhost:{port}",
                    "-CAfile", f"/home/vijeth_b/pqc-tls-study/certificates/root/{config}/ca.crt",
                    "-groups", groups[config], "-tls1_3", "-quiet"
                ]
                client_env = {'OPENSSL_CONF': '/home/vijeth_b/pqc-tls-study/openssl/openssl_pqc.cnf',
                              'LD_LIBRARY_PATH': '/usr/local/ssl-3.5.0/lib64'}
                
                start_time = time.perf_counter()
                try:
                    client_result = subprocess.run(client_cmd, env=client_env, capture_output=True, text=True, 
                                                 timeout=60, input="GET / HTTP/1.0\r\n\r\n")
                    total_time = (time.perf_counter() - start_time) * 1000
                    output = client_result.stdout + client_result.stderr
                    success = (client_result.returncode == 0 and 
                              ('CONNECTED' in output or 'HTTP/1.0 200 ok' in output or 'Content-type: text/html' in output))
                except Exception as e:
                    success = False
                    total_time = None
                    output = str(e)
                
                # Kill server
                subprocess.run(['pkill', '-f', 'openssl.*s_server'], capture_output=True)
                time.sleep(0.5)
                time.sleep(2)  # Wait for capture
                
                if success and total_time:
                    result_row = {
                        'run_id': f"{config}_{profile}_rep{rep:03d}",
                        'timestamp': datetime.now().isoformat(),
                        'config_name': config,
                        'kem_algorithm': {'classical': 'X25519', 'hybrid': 'X25519MLKEM768', 
                                         'pure_pqc': 'ML-KEM-768', 'code_based': 'HQC'}[config],
                        'sig_algorithm': {'classical': 'ECDSA', 'hybrid': 'ML-DSA-65', 
                                         'pure_pqc': 'ML-DSA-65', 'code_based': 'Falcon-512'}[config],
                        'network_profile': profile,
                        'configured_delay_ms': {'clean_lan': 0, 'normal_4g_wifi': 50, 'congested_mobile': 100}[profile],
                        'configured_loss_percent': {'clean_lan': 0, 'normal_4g_wifi': 1, 'congested_mobile': 3}[profile],
                        'handshake_latency_ms': total_time,
                        'total_time_ms': total_time,
                        'packet_count': 0, 'tcp_segments': 0, 'retransmissions': 0,
                        'packet_volume_bytes': 0,
                        'certificate_chain_size_bytes': sum(os.path.getsize(f) for f in [f"/home/vijeth_b/pqc-tls-study/certificates/server/{config}/server.crt", f"/home/vijeth_b/pqc-tls-study/certificates/root/{config}/ca.crt"] if os.path.exists(f)),
                        'status': 'success',
                        'error_message': '',
                        'pcap_file': pcap_file,
                    }
                    print(f"  Success: {total_time:.2f} ms")
                else:
                    result_row = {
                        'run_id': f"{config}_{profile}_rep{rep:03d}",
                        'timestamp': datetime.now().isoformat(),
                        'config_name': config,
                        'kem_algorithm': {'classical': 'X25519', 'hybrid': 'X25519MLKEM768', 
                                         'pure_pqc': 'ML-KEM-768', 'code_based': 'HQC'}[config],
                        'sig_algorithm': {'classical': 'ECDSA', 'hybrid': 'ML-DSA-65', 
                                         'pure_pqc': 'ML-DSA-65', 'code_based': 'Falcon-512'}[config],
                        'network_profile': profile,
                        'configured_delay_ms': {'clean_lan': 0, 'normal_4g_wifi': 50, 'congested_mobile': 100}[profile],
                        'configured_loss_percent': {'clean_lan': 0, 'normal_4g_wifi': 1, 'congested_mobile': 3}[profile],
                        'handshake_latency_ms': '',
                        'total_time_ms': '',
                        'packet_count': 0, 'tcp_segments': 0, 'retransmissions': 0,
                        'packet_volume_bytes': 0,
                        'certificate_chain_size_bytes': sum(os.path.getsize(f) for f in [f"/home/vijeth_b/pqc-tls-study/certificates/server/{config}/server.crt", f"/home/vijeth_b/pqc-tls-study/certificates/root/{config}/ca.crt"] if os.path.exists(f)),
                        'status': 'failed',
                        'error_message': 'Connection failed',
                        'pcap_file': pcap_file,
                    }
                    print(f"  Failed")
                
                # Write to CSV
                csv_file = Path('/home/vijeth_b/pqc-tls-study/data/processed/benchmark_results_clean.csv')
                file_exists = csv_file.exists()
                with open(csv_file, 'a', newline='') as f:
                    writer = csv.DictWriter(f, fieldnames=result_row.keys())
                    if not file_exists:
                        writer.writeheader()
                    writer.writerow(result_row)
                
                time.sleep(0.5)

    # Restore network
    subprocess.run(["sudo", "tc", "qdisc", "del", "dev", "lo", "root"], capture_output=True)
    print("\n=== Re-run Complete ===")

if __name__ == '__main__':
    main()