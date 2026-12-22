#!/usr/bin/env python3
"""Re-run only failed network profiles (normal_4g_wifi, congested_mobile)"""

import subprocess
import os
import time
import csv
import json
import yaml
import signal
import sys
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, asdict
import statistics

sys.path.insert(0, '/home/vijeth_b/pqc-tls-study')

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

class NetworkProfileRunner:
    """Runner for failed network profiles only."""
    
    def __init__(self):
        with open('/home/vijeth_b/pqc-tls-study/config/benchmark_config.yaml', 'r') as f:
            self.config = yaml.safe_load(f)
        
        with open('/home/vijeth_b/pqc-tls-study/config/crypto_profiles.yaml', 'r') as f:
            self.crypto = yaml.safe_load(f)
        
        with open('/home/vijeth_b/pqc-tls-study/config/network_profiles.yaml', 'r') as f:
            self.network = yaml.safe_load(f)
        
        self.results: List[BenchmarkResult] = []
        self._shutdown = False
        
        # Use SYSTEM OpenSSL for server/client (proven working)
        self.openssl_bin = '/usr/bin/openssl'
        self.openssl_lib = '/usr/local/ssl-3.5.0/lib64'
        self.openssl_conf = '/home/vijeth_b/pqc-tls-study/openssl/openssl_pqc.cnf'
        
        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)
    
    def _signal_handler(self, signum, frame):
        print("\nShutdown signal received, cleaning up...")
        self._shutdown = True
        self._cleanup()
        sys.exit(1)
    
    def _cleanup(self):
        subprocess.run(['pkill', '-f', 'openssl.*s_server'], capture_output=True)
        self._restore_network()
    
    def _restore_network(self):
        try:
            subprocess.run(['sudo', 'tc', 'qdisc', 'del', 'dev', 'lo', 'root'], 
                         capture_output=True, timeout=10)
        except Exception:
            pass
    
    def _apply_network_profile(self, profile_name: str) -> bool:
        profile = self.network['network_profiles'].get(profile_name)
        if not profile:
            return False
        
        # Restore first
        subprocess.run(["sudo", "tc", "qdisc", "del", "dev", "lo", "root"], 
                       capture_output=True, timeout=10)
        
        if profile['delay_ms'] == 0 and profile['loss_percent'] == 0:
            return True
        
        cmd = ["sudo", "tc", "qdisc", "add", "dev", "lo", "root", "netem"]
        
        if profile['delay_ms'] > 0:
            cmd.extend(['delay', f"{profile['delay_ms']}ms"])
        
        if profile['loss_percent'] > 0:
            cmd.extend(['loss', 'random', f"{profile['loss_percent']}%"])
        
        cmd.extend(['limit', str(profile.get('limit_packets', 1000))])
        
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
    
    def _get_cert_paths(self, config_name: str) -> Dict[str, str]:
        base = '/home/vijeth_b/pqc-tls-study/certificates'
        return {
            'server_cert': f"/home/vijeth_b/pqc-tls-study/certificates/server/{config_name}/server.crt",
            'server_key': f"/home/vijeth_b/pqc-tls-study/certificates/server/{config_name}/server.key",
            'ca_cert': f"/home/vijeth_b/pqc-tls-study/certificates/root/{config_name}/ca.crt",
        }
    
    def _get_certificate_chain_size(self, config_name: str) -> int:
        certs = self._get_cert_paths(config_name)
        total = 0
        for key in ['server_cert', 'ca_cert']:
            path = certs[key]
            if os.path.exists(path):
                total += os.path.getsize(path)
        return total
    
    def _run_single_test(self, config_name: str, network_profile: str, repetition: int, port: int):
        run_id = f"{config_name}_{network_profile}_rep{repetition:03d}"
        timestamp = datetime.now().isoformat()
        
        crypto_config = self.crypto['crypto_profiles'][config_name]
        network_profile_config = self.network['network_profiles'][network_profile]
        
        result = BenchmarkResult(
            run_id=run_id,
            timestamp=timestamp,
            config_name=config_name,
            kem_algorithm=self.crypto['crypto_profiles'][config_name]['key_exchange']['algorithm'],
            sig_algorithm=self.crypto['crypto_profiles'][config_name]['authentication']['algorithm'],
            network_profile=network_profile,
            configured_delay_ms=network_profile_config['delay_ms'],
            configured_loss_percent=network_profile_config['loss_percent'],
            certificate_chain_size_bytes=self._get_certificate_chain_size(config_name),
        )
        
        print(f"\n{'='*60}")
        print(f"Run: {run_id}")
        print(f"{'='*60}")
        
        # Apply network profile
        if not self._apply_network_profile(network_profile):
            result.status = 'failed'
            result.error_message = 'Failed to apply network profile'
            return result
        
        pcap_dir = Path('/home/vijeth_b/pqc-tls-study/data/raw')
        pcap_dir.mkdir(parents=True, exist_ok=True)
        pcap_file = str(Path('/home/vijeth_b/pqc-tls-study/data/raw') / f"{run_id}.pcap")
        result.pcap_file = pcap_file
        
        # Kill existing servers
        subprocess.run(['pkill', '-f', 'openssl.*s_server'], capture_output=True)
        time.sleep(0.5)
        
        certs = {
            'server_cert': f"/home/vijeth_b/pqc-tls-study/certificates/server/{config_name}/server.crt",
            'server_key': f"/home/vijeth_b/pqc-tls-study/certificates/server/{config_name}/server.key",
            'ca_cert': f"/home/vijeth_b/pqc-tls-study/certificates/root/{config_name}/ca.crt",
        }
        crypto_config = self.crypto['crypto_profiles'][config_name]
        
        env = os.environ.copy()
        env['OPENSSL_CONF'] = '/home/vijeth_b/pqc-tls-study/openssl/openssl_pqc.cnf'
        env['LD_LIBRARY_PATH'] = '/usr/local/ssl-3.5.0/lib64'
        
        # Start server
        server_proc = subprocess.Popen(
            ['/usr/bin/openssl', 's_server',
             '-cert', f"/home/vijeth_b/pqc-tls-study/certificates/server/{config_name}/server.crt",
             '-key', f"/home/vijeth_b/pqc-tls-study/certificates/server/{config_name}/server.key",
             '-accept', str(port),
             '-tls1_3',
             '-groups', crypto_config['tls']['groups'],
             '-www', '-quiet'],
            env={'OPENSSL_CONF': '/home/vijeth_b/pqc-tls-study/openssl/openssl_pqc.cnf',
                 'LD_LIBRARY_PATH': '/usr/local/ssl-3.5.0/lib64'},
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        
        # Wait for server
        start_wait = time.time()
        while time.time() - start_wait < 10:
            if server_proc.poll() is not None:
                return None
            result_check = subprocess.run(['ss', '-tlnp'], capture_output=True, text=True)
            if f':{port} ' in result_check.stdout:
                break
            time.sleep(0.2)
        else:
            server_proc.terminate()
            return None
        
        # PCAP file
        pcap_file = str(Path('/home/vijeth_b/pqc-tls-study/data/raw') / f"{config_name}_{network_profile}_rep{repetition:03d}.pcap")
        
        # Start packet capture
        capture_proc = subprocess.Popen([
            'tshark', '-i', 'lo', '-f', f'port {port}',
            '-w', pcap_file, '-a', 'duration:10', '-Q'
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1)
        
        # Run client
        client_cmd = [
            "/usr/bin/openssl", "s_client",
            "-connect", f"localhost:{port}",
            "-CAfile", f"/home/vijeth_b/pqc-tls-study/certificates/root/{config_name}/ca.crt",
            "-groups", self.crypto['crypto_profiles'][config_name]['tls']['groups'],
            "-tls1_3", "-quiet"
        ]
        
        client_env = os.environ.copy()
        client_env['OPENSSL_CONF'] = '/home/vijeth_b/pqc-tls-study/openssl/openssl_pqc.cnf'
        client_env['LD_LIBRARY_PATH'] = '/usr/local/ssl-3.5.0/lib64'
        
        start_time = time.perf_counter()
        try:
            client_result = subprocess.run(
                ['/usr/bin/openssl', 's_client',
                 '-connect', f'localhost:{port}',
                 '-CAfile', f"/home/vijeth_b/pqc-tls-study/certificates/root/{config_name}/ca.crt",
                 '-groups', self.crypto['crypto_profiles'][config_name]['tls']['groups'],
                 '-tls1_3', '-quiet'],
                env={'OPENSSL_CONF': '/home/vijeth_b/pqc-tls-study/openssl/openssl_pqc.cnf',
                     'LD_LIBRARY_PATH': '/usr/local/ssl-3.5.0/lib64'},
                capture_output=True, text=True, timeout=30, input="GET / HTTP/1.0\r\n\r\n")
            total_time = (time.perf_counter() - start_time) * 1000
            
            output = client_result.stdout + client_result.stderr
            success = (client_result.returncode == 0 and 
                      ('CONNECTED' in output or 'HTTP/1.0 200 ok' in output or 'Content-type: text/html' in output))
            
            client_data = {'success': success, 'total_time_ms': total_time,
                          'handshake_latency_ms': total_time, 'output': output}
            
        except subprocess.TimeoutExpired:
            client_data = {'success': False, 'total_time_ms': None, 'output': 'Timeout'}
        except Exception as e:
            client_data = {'success': False, 'total_time_ms': None, 'output': str(e)}
        
        # Kill server
        try:
            server_proc = None  # We need to track this properly
            subprocess.run(['pkill', '-f', 'openssl.*s_server'], capture_output=True)
            time.sleep(0.5)
        except:
            pass
        
        # Wait for capture
        time.sleep(2)
        
        if client_data['success']:
            result = BenchmarkResult(
                run_id=f"{config_name}_{network_profile}_rep{repetition:03d}",
                timestamp=datetime.now().isoformat(),
                config_name=config_name,
                kem_algorithm=self.crypto['crypto_profiles'][config_name]['key_exchange']['algorithm'],
                sig_algorithm=self.crypto['crypto_profiles'][config_name]['authentication']['algorithm'],
                network_profile=network_profile,
                configured_delay_ms=network['network_profiles'][network_profile]['delay_ms'],
                configured_loss_percent=network['network_profiles'][network_profile]['loss_percent'],
                handshake_latency_ms=client_data['handshake_latency_ms'],
                total_time_ms=client_data['total_time_ms'],
                certificate_chain_size_bytes=self._get_certificate_chain_size(config_name),
                status='success',
                pcap_file=f"/home/vijeth_b/pqc-tls-study/data/raw/{config_name}_{network_profile}_rep{repetition:03d}.pcap",
            )
        else:
            result = BenchmarkResult(
                run_id=f"{config_name}_{network_profile}_rep{repetition:03d}",
                timestamp=datetime.now().isoformat(),
                config_name=config_name,
                kem_algorithm=self.crypto['crypto_profiles'][config_name]['key_exchange']['algorithm'],
                sig_algorithm=self.crypto['crypto_profiles'][config_name]['authentication']['algorithm'],
                network_profile=network_profile,
                configured_delay_ms=network['network_profiles'][network_profile]['delay_ms'],
                configured_loss_percent=network['network_profiles'][network_profile]['loss_percent'],
                certificate_chain_size_bytes=self._get_certificate_chain_size(config_name),
                status='failed',
                error_message='Client connection failed',
                pcap_file=f"/home/vijeth_b/pqc-tls-study/data/raw/{config_name}_{network_profile}_rep{repetition:03d}.pcap",
            )
        
        # Save result
        csv_file = Path('/home/vijeth_b/pqc-tls-study/data/processed/benchmark_results_clean.csv')
        csv_file.parent.mkdir(parents=True, exist_ok=True)
        file_exists = csv_file.exists()
        fieldnames = [f.name for f in BenchmarkResult.__dataclass_fields__.values()]
        with open(csv_file, 'a', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            if not file_exists:
                writer.writeheader()
            writer.writerow(asdict(result))
        
        return result
    
    def run_failed_profiles(self):
        # Only run failed profiles: normal_4g_wifi and congested_mobile
        configs = ['classical', 'hybrid', 'pure_pqc', 'code_based']
        profiles = ['normal_4g_wifi', 'congested_mobile']
        repetitions = 50
        
        config_ports = {'classical': 8443, 'hybrid': 8444, 'pure_pqc': 8445, 'code_based': 8446}
        
        print("Re-running failed network profiles...")
        print(f"Configs: {configs}")
        print(f"Profiles: {profiles}")
        print(f"Repetitions: {repetitions}")
        print(f"Total runs: {len(configs) * len(profiles) * repetitions}")
        
        for config in configs:
            for profile in profiles:
                for rep in range(1, repetitions + 1):
                    port = config_ports[config]
                    result = self._run_single_test(config, profile, rep, port)
                    if result:
                        print(f"  {result.run_id}: {result.status}", end="")
                        if result.status == 'success':
                            print(f" ({result.handshake_latency_ms:.2f} ms)")
                        else:
                            print(f" ({result.error_message[:50]})")
                    
                    if self._shutdown:
                        break
                
                if self._shutdown:
                    break
            
            if self._shutdown:
                break
        
        # Restore network
        subprocess.run(["sudo", "tc", "qdisc", "del", "dev", "lo", "root"], capture_output=True)
        
        print("\n=== Re-run Complete ===")

if __name__ == '__main__':
    print("="*60)
    print("Re-running failed network profiles")
    print("="*60)
    runner = NetworkProfileRunner()
    runner.run_failed_profiles()