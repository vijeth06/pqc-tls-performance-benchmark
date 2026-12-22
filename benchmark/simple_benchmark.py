#!/usr/bin/env python3
"""
Simple TLS handshake benchmark without network emulation.
Tests all 4 configurations locally.
"""

import sys
import os
import subprocess
import time
import csv
import json
import yaml
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Any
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

class SimpleBenchmarkRunner:
    def __init__(self):
        with open('/home/vijeth_b/pqc-tls-study/config/crypto_profiles.yaml', 'r') as f:
            self.crypto = yaml.safe_load(f)
        self.results: List[BenchmarkResult] = []
    
    def _get_cert_paths(self, config_name: str) -> Dict[str, str]:
        base = '/home/vijeth_b/pqc-tls-study/certificates'
        return {
            'server_cert': f"{base}/server/{config_name}/fullchain.crt",
            'server_key': f"{base}/server/{config_name}/server.key",
            'ca_cert': f"{base}/root/{config_name}/ca.crt",
        }
    
    def _get_certificate_chain_size(self, config_name: str) -> int:
        certs = self._get_cert_paths(config_name)
        total = 0
        for key in ['server_cert', 'ca_cert']:
            path = certs[key]
            if os.path.exists(path):
                total += os.path.getsize(path)
        return total
    
    def run_tls_handshake(self, config_name: str, port: int, repetition: int) -> BenchmarkResult:
        """Run a single TLS handshake test."""
        run_id = f"{config_name}_clean_lan_rep{repetition:03d}"
        timestamp = datetime.now().isoformat()
        
        crypto_config = self.crypto['crypto_profiles'][config_name]
        
        result = BenchmarkResult(
            run_id=run_id,
            timestamp=timestamp,
            config_name=config_name,
            kem_algorithm=crypto_config['key_exchange']['algorithm'],
            sig_algorithm=crypto_config['authentication']['algorithm'],
            network_profile='clean_lan',
            configured_delay_ms=0,
            configured_loss_percent=0,
            certificate_chain_size_bytes=self._get_certificate_chain_size(config_name),
        )
        
        print(f"\n=== {run_id} ===")
        print(f"  Config: {crypto_config['name']}")
        print(f"  KEM: {crypto_config['key_exchange']['algorithm']}")
        print(f"  Sig: {crypto_config['authentication']['algorithm']}")
        print(f"  Groups: {crypto_config['tls']['groups']}")
        
        # PCAP file
        pcap_dir = Path('/home/vijeth_b/pqc-tls-study/data/raw')
        pcap_dir.mkdir(parents=True, exist_ok=True)
        pcap_file = str(pcap_dir / f"{run_id}.pcap")
        result.pcap_file = pcap_file
        
        # Start tshark capture
        capture_cmd = [
            'tshark', '-i', 'lo', 
            '-f', f'port {port}',
            '-w', pcap_file,
            '-a', 'duration:15',
            '-Q'
        ]
        capture_proc = subprocess.Popen(capture_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1)
        
        certs = self._get_cert_paths(config_name)
        env = os.environ.copy()
        env['OPENSSL_CONF'] = '/home/vijeth_b/pqc-tls-study/openssl/openssl_pqc.cnf'
        env['LD_LIBRARY_PATH'] = '/usr/local/ssl-3.5.0/lib64'
        
        # Start server
        server_cmd = [
            '/usr/local/ssl-3.5.0/bin/openssl', 's_server',
            '-cert', certs['server_cert'],
            '-key', certs['server_key'],
            '-accept', str(port),
            '-tls1_3',
            '-groups', crypto_config['tls']['groups'],
            '-www'
        ]
        
        server_proc = subprocess.Popen(server_cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        time.sleep(2)
        
        if server_proc.poll() is not None:
            stdout, stderr = server_proc.communicate()
            result.status = 'failed'
            result.error_message = f"Server failed: {stderr.decode()[:200]}"
            capture_proc.terminate()
            return result
        
        # Run client - use echo to send HTTP request and close
        client_cmd = [
            '/usr/local/ssl-3.5.0/bin/openssl', 's_client',
            '-connect', f'localhost:{port}',
            '-CAfile', certs['ca_cert'],
            '-groups', crypto_config['tls']['groups'],
            '-tls1_3'
        ]
        
        start_time = time.perf_counter()
        try:
            # Send HTTP GET request and close
            client_result = subprocess.run(client_cmd, env=env, capture_output=True, text=True, 
                                         timeout=20, input="GET / HTTP/1.0\r\n\r\n")
            total_time = (time.perf_counter() - start_time) * 1000
            
            output = client_result.stdout + client_result.stderr
            success = client_result.returncode == 0 and 'CONNECTED' in output
            
            if success:
                result.status = 'success'
                result.handshake_latency_ms = total_time
                result.total_time_ms = total_time
                print(f"  ✓ Success: {total_time:.2f} ms")
            else:
                result.status = 'failed'
                result.error_message = output[:500]
                print(f"  ✗ Failed: {output[:100]}")
                
        except subprocess.TimeoutExpired:
            result.status = 'failed'
            result.error_message = 'Timeout'
            print(f"  ✗ Timeout")
        except Exception as e:
            result.status = 'failed'
            result.error_message = str(e)
            print(f"  ✗ Error: {e}")
        finally:
            # Cleanup
            server_proc.terminate()
            try:
                server_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server_proc.kill()
            
            capture_proc.terminate()
            try:
                capture_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                capture_proc.kill()
        
        # Quick PCAP analysis
        if os.path.exists(pcap_file):
            try:
                cmd = ['tshark', '-r', pcap_file, '-Y', 'tcp', '-T', 'fields', 
                       '-e', 'frame.number', '-e', 'tcp.len', '-e', 'tcp.analysis.retransmission']
                pcap_result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
                
                packet_count = 0
                retransmissions = 0
                total_bytes = 0
                
                for line in pcap_result.stdout.strip().split('\n'):
                    if not line:
                        continue
                    parts = line.split('\t')
                    if len(parts) >= 2:
                        packet_count += 1
                        if parts[1]:
                            total_bytes += int(parts[1])
                        if len(parts) >= 3 and parts[2] == '1':
                            retransmissions += 1
                
                result.packet_count = packet_count
                result.tcp_segments = packet_count
                result.retransmissions = retransmissions
                result.packet_volume_bytes = total_bytes
            except Exception:
                pass
        
        self.results.append(result)
        self._save_result(result)
        return result
    
    def _save_result(self, result: BenchmarkResult):
        csv_file = Path('/home/vijeth_b/pqc-tls-study/data/raw/benchmark_results.csv')
        csv_file.parent.mkdir(parents=True, exist_ok=True)
        
        file_exists = csv_file.exists()
        fieldnames = [f.name for f in BenchmarkResult.__dataclass_fields__.values()]
        
        with open(csv_file, 'a', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            if not file_exists:
                writer.writeheader()
            writer.writerow(asdict(result))
    
    def run_smoke_test(self):
        """Run smoke test with 1 repetition per config."""
        configs = list(self.crypto['crypto_profiles'].keys())
        
        for i, config in enumerate(configs):
            port = 8443 + i
            self.run_tls_handshake(config, port, 1)
        
        # Summary
        print(f"\n{'='*60}")
        print("SMOKE TEST SUMMARY")
        print(f"{'='*60}")
        for r in self.results:
            status = "✓" if r.status == 'success' else "✗"
            latency = f"{r.handshake_latency_ms:.2f} ms" if r.handshake_latency_ms else "N/A"
            print(f"  {status} {r.config_name}: {latency}")

def main():
    runner = SimpleBenchmarkRunner()
    runner.run_smoke_test()

if __name__ == '__main__':
    main()