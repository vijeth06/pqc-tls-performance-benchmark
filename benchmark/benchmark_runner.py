#!/usr/bin/env python3
"""
Full benchmark runner for PQC TLS 1.3 Performance Study.
Fixed version - proper server cleanup between runs.
"""

import sys
import os
import subprocess
import time
import csv
import json
import yaml
import signal
import threading
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, asdict
import statistics

# Add project root to path
sys.path.insert(0, '/home/vijeth_b/pqc-tls-study')

@dataclass
class BenchmarkResult:
    """Single benchmark run result."""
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
    """A single test case configuration."""
    config_name: str
    network_profile: str
    repetition: int
    port: int

class BenchmarkRunner:
    """Main benchmark orchestrator."""
    
    def __init__(self, config_path: str = '/home/vijeth_b/pqc-tls-study/config/benchmark_config.yaml'):
        with open(config_path, 'r') as f:
            self.config = yaml.safe_load(f)
        
        with open('/home/vijeth_b/pqc-tls-study/config/crypto_profiles.yaml', 'r') as f:
            self.crypto = yaml.safe_load(f)
        
        with open('/home/vijeth_b/pqc-tls-study/config/network_profiles.yaml', 'r') as f:
            self.network = yaml.safe_load(f)
        
        self.results: List[BenchmarkResult] = []
        self.current_run = 0
        self.total_runs = 0
        self.server_process = None
        self.capture_process = None
        self._shutdown = False
        self.netem_applied = False
        
        # Use SYSTEM OpenSSL for server/client (proven working)
        self.openssl_bin = '/usr/bin/openssl'
        self.openssl_lib = '/usr/local/ssl-3.5.0/lib64'
        self.openssl_conf = '/home/vijeth_b/pqc-tls-study/openssl/openssl_pqc.cnf'
        
        # Setup signal handlers
        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)
    
    def _signal_handler(self, signum, frame):
        print("\nShutdown signal received, cleaning up...")
        self._shutdown = True
        self._cleanup()
        sys.exit(1)
    
    def _cleanup(self):
        """Clean up processes and network."""
        self._kill_server()
        
        if self.capture_process:
            self.capture_process.terminate()
            try:
                self.capture_process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.capture_process.kill()
        
        # Restore network
        if self.netem_applied:
            self._restore_network()
    
    def _kill_server(self):
        """Kill server process and ensure port is freed."""
        if self.server_process:
            self.server_process.terminate()
            try:
                self.server_process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.server_process.kill()
                try:
                    self.server_process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pass
            self.server_process = None
            # Ensure port is freed
            time.sleep(0.5)
    
    def _restore_network(self):
        """Restore network to default state."""
        try:
            subprocess.run(['sudo', 'tc', 'qdisc', 'del', 'dev', 'eth0', 'root'], 
                         capture_output=True, timeout=10)
            self.netem_applied = False
        except Exception:
            pass
    
    def _apply_network_profile(self, profile_name: str) -> bool:
        """Apply network impairment profile using sudo."""
        profile = self.network['network_profiles'].get(profile_name)
        if not profile:
            print(f"Unknown network profile: {profile_name}")
            return False
        
        # First restore
        self._restore_network()
        
        if profile['delay_ms'] == 0 and profile['loss_percent'] == 0:
            print(f"  Network: Clean LAN (no impairment)")
            return True
        
        # Build tc command
        cmd = ['sudo', 'tc', 'qdisc', 'add', 'dev', 'eth0', 'root', 'netem']
        
        if profile['delay_ms'] > 0:
            cmd.extend(['delay', f"{profile['delay_ms']}ms"])
            if profile.get('jitter_ms', 0) > 0:
                cmd.extend([f"{profile['jitter_ms']}ms"])
                if profile.get('correlation_percent', 0) > 0:
                    cmd.append(f"{profile['correlation_percent']}%")
        
        if profile['loss_percent'] > 0:
            cmd.extend(['loss', 'random', f"{profile['loss_percent']}%"])
            if profile.get('correlation_percent', 0) > 0:
                cmd.append(f"{profile.get('correlation_percent', 0)}%")
        
        if profile.get('reorder_percent', 0) > 0:
            cmd.extend(['reorder', f"{profile['reorder_percent']}%"])
            if profile.get('correlation_percent', 0) > 0:
                cmd.append(f"{profile.get('correlation_percent', 0)}%")
        
        cmd.extend(['limit', str(profile.get('limit_packets', 1000))])
        
        try:
            print(f"  Applying netem: {' '.join(cmd)}")
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            if result.returncode != 0:
                print(f"  Warning: netem apply failed: {result.stderr}")
                return False
            self.netem_applied = True
            print(f"  Network: {profile['name']} (delay={profile['delay_ms']}ms, loss={profile['loss_percent']}%)")
            return True
        except Exception as e:
            print(f"  Error applying network profile: {e}")
            return False
    
    def _get_cert_paths(self, config_name: str) -> Dict[str, str]:
        """Get certificate paths for a configuration."""
        base = '/home/vijeth_b/pqc-tls-study/certificates'
        return {
            'server_cert': f"{base}/server/{config_name}/server.crt",
            'server_key': f"{base}/server/{config_name}/server.key",
            'ca_cert': f"{base}/root/{config_name}/ca.crt",
        }
    
    def _get_certificate_chain_size(self, config_name: str) -> int:
        """Get total certificate chain size in bytes."""
        certs = self._get_cert_paths(config_name)
        total = 0
        for key in ['server_cert', 'ca_cert']:
            path = certs[key]
            if os.path.exists(path):
                total += os.path.getsize(path)
        return total
    
    def _start_tls_server(self, config_name: str, port: int) -> subprocess.Popen:
        """Start TLS server for the given configuration."""
        crypto_config = self.crypto['crypto_profiles'][config_name]
        certs = self._get_cert_paths(config_name)
        
        env = os.environ.copy()
        env['OPENSSL_CONF'] = self.openssl_conf
        env['LD_LIBRARY_PATH'] = self.openssl_lib
        
        cmd = [
            self.openssl_bin, 's_server',
            '-cert', certs['server_cert'],
            '-key', certs['server_key'],
            '-accept', str(port),
            '-tls1_3',
            '-groups', crypto_config['tls']['groups'],
            '-www',   # Handle HTTP request/response
            '-quiet'  # Reduce output
        ]
        
        print(f"  Starting server on port {port} with {crypto_config['tls']['groups']}")
        # FIX: Redirect stdout/stderr to DEVNULL to prevent pipe blocking
        proc = subprocess.Popen(cmd, env=env, 
                               stdout=subprocess.DEVNULL, 
                               stderr=subprocess.DEVNULL)
        
        # Wait for server to be ready - poll until socket appears
        start_wait = time.time()
        while time.time() - start_wait < 10:
            if proc.poll() is not None:
                raise RuntimeError(f"Server failed to start (exit code: {proc.returncode})")
            # Check if socket is listening
            result = subprocess.run(['ss', '-tlnp'], capture_output=True, text=True)
            if f':{port} ' in result.stdout:
                print(f"  Server listening on port {port}")
                return proc
            time.sleep(0.2)
        
        raise RuntimeError(f"Server didn't start listening on port {port} within 10 seconds")
    
    def _run_tls_client(self, config_name: str, port: int, pcap_file: str = '') -> Dict[str, Any]:
        """Run TLS client and measure handshake latency."""
        crypto_config = self.crypto['crypto_profiles'][config_name]
        certs = self._get_cert_paths(config_name)
        
        env = os.environ.copy()
        env['OPENSSL_CONF'] = self.openssl_conf
        env['LD_LIBRARY_PATH'] = self.openssl_lib
        
        cmd = [
            self.openssl_bin, 's_client',
            '-connect', f'localhost:{port}',
            '-CAfile', certs['ca_cert'],
            '-groups', crypto_config['tls']['groups'],
            '-tls1_3',
            '-quiet'
        ]
        
        # Start packet capture if requested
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
            # Send HTTP GET request and close - s_server with -www expects HTTP request
            client_result = subprocess.run(cmd, env=env, capture_output=True, text=True, 
                                         timeout=30, input="GET / HTTP/1.0\r\n\r\n")
            total_time = (time.perf_counter() - start_time) * 1000
            
            # Wait for capture to finish
            if capture_proc:
                capture_proc.wait(timeout=10)
            
            output = client_result.stdout + client_result.stderr
            # SUCCESS CHECK: With -www flag, client returns HTML page on success (returncode 0)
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
    
    def _analyze_pcap(self, pcap_file: str) -> Dict[str, int]:
        """Quick PCAP analysis for key metrics."""
        try:
            cmd = ['tshark', '-r', pcap_file, '-Y', 'tcp', '-T', 'fields', 
                   '-e', 'frame.number', '-e', 'tcp.len', '-e', 'tcp.analysis.retransmission']
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            packet_count = 0
            retransmissions = 0
            total_bytes = 0
            
            for line in result.stdout.strip().split('\n'):
                if not line:
                    continue
                parts = line.split('\t')
                if len(parts) >= 2:
                    packet_count += 1
                    if parts[1]:
                        total_bytes += int(parts[1])
                    if len(parts) >= 3 and parts[2] == '1':
                        retransmissions += 1
            
            return {
                'packet_count': packet_count,
                'tcp_segments': packet_count,
                'retransmissions': retransmissions,
                'packet_volume_bytes': total_bytes
            }
        except Exception:
            return {'packet_count': 0, 'tcp_segments': 0, 'retransmissions': 0, 'packet_volume_bytes': 0}
    
    def _save_result(self, result: BenchmarkResult):
        """Save single result to CSV."""
        csv_file = Path('/home/vijeth_b/pqc-tls-study/data/raw/benchmark_results.csv')
        csv_file.parent.mkdir(parents=True, exist_ok=True)
        
        file_exists = csv_file.exists()
        fieldnames = [f.name for f in BenchmarkResult.__dataclass_fields__.values()]
        
        with open(csv_file, 'a', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            if not file_exists:
                writer.writeheader()
            writer.writerow(asdict(result))
    
    def run_single_test(self, test_case: TestCase) -> BenchmarkResult:
        """Run a single benchmark test."""
        run_id = f"{test_case.config_name}_{test_case.network_profile}_rep{test_case.repetition:03d}"
        timestamp = datetime.now().isoformat()
        
        crypto_config = self.crypto['crypto_profiles'][test_case.config_name]
        network_profile_config = self.network['network_profiles'][test_case.network_profile]
        
        result = BenchmarkResult(
            run_id=run_id,
            timestamp=timestamp,
            config_name=test_case.config_name,
            kem_algorithm=crypto_config['key_exchange']['algorithm'],
            sig_algorithm=crypto_config['authentication']['algorithm'],
            network_profile=test_case.network_profile,
            configured_delay_ms=network_profile_config['delay_ms'],
            configured_loss_percent=network_profile_config['loss_percent'],
            certificate_chain_size_bytes=self._get_certificate_chain_size(test_case.config_name),
        )
        
        print(f"\n{'='*60}")
        print(f"Run {self.current_run + 1}/{self.total_runs}: {run_id}")
        print(f"{'='*60}")
        
        # Apply network profile
        if not self._apply_network_profile(test_case.network_profile):
            result.status = 'failed'
            result.error_message = 'Failed to apply network profile'
            return result
        
        # PCAP file for this run
        pcap_dir = Path('/home/vijeth_b/pqc-tls-study/data/raw')
        pcap_dir.mkdir(parents=True, exist_ok=True)
        pcap_file = str(pcap_dir / f"{run_id}.pcap")
        result.pcap_file = pcap_file
        
        try:
            # Start server (handles connections with -www -quiet, stays alive)
            self.server_process = self._start_tls_server(test_case.config_name, test_case.port)
            
            # Run client
            client_result = self._run_tls_client(test_case.config_name, test_case.port, pcap_file)
            
            # KILL the server immediately after client connects (server stays alive with -www)
            if self.server_process:
                self.server_process.terminate()
                try:
                    self.server_process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self.server_process.kill()
                    try:
                        self.server_process.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        pass
                self.server_process = None
                # Ensure port is freed
                time.sleep(0.5)
            
            # Process results
            if client_result['success']:
                result.status = 'success'
                result.handshake_latency_ms = client_result['handshake_latency_ms']
                result.total_time_ms = client_result['total_time_ms']
                
                # Analyze PCAP if available
                if os.path.exists(pcap_file):
                    pcap_analysis = self._analyze_pcap(pcap_file)
                    result.packet_count = pcap_analysis.get('packet_count', 0)
                    result.tcp_segments = pcap_analysis.get('tcp_segments', 0)
                    result.retransmissions = pcap_analysis.get('retransmissions', 0)
                    result.packet_volume_bytes = pcap_analysis.get('packet_volume_bytes', 0)
            else:
                result.status = 'failed'
                result.error_message = client_result['output'][:500]
            
        except Exception as e:
            result.status = 'failed'
            result.error_message = str(e)
            self._cleanup()
        
        # Save result
        self.results.append(result)
        self._save_result(result)
        
        print(f"  Status: {result.status}")
        if result.status == 'success':
            print(f"  Latency: {result.handshake_latency_ms:.2f} ms")
        else:
            print(f"  Error: {result.error_message[:100]}")
        
        return result
    
    def run_all_tests(self):
        """Run all test cases."""
        # Generate test matrix with fixed ports per config
        configs = list(self.crypto['crypto_profiles'].keys())
        profiles = list(self.network['network_profiles'].keys())
        repetitions = self.config['benchmark']['repetitions']
        
        # Fixed ports for each config to avoid conflicts
        config_ports = {
            'classical': 8443,
            'hybrid': 8444,
            'pure_pqc': 8445,
            'code_based': 8446,
        }
        
        test_cases = []
        for config in configs:
            for profile in profiles:
                for rep in range(1, repetitions + 1):
                    test_cases.append(TestCase(
                        config_name=config,
                        network_profile=profile,
                        repetition=rep,
                        port=config_ports[config]
                    ))
        
        self.total_runs = len(test_cases)
        print(f"Total test cases: {self.total_runs}")
        print(f"Configs: {configs}")
        print(f"Profiles: {profiles}")
        print(f"Repetitions: {repetitions}")
        
        # Run tests
        for test_case in test_cases:
            if self._shutdown:
                break
            
            self.current_run += 1
            self.run_single_test(test_case)
            
            # Restore network between profiles
            if self.netem_applied:
                self._restore_network()
            
            # Small delay between runs
            time.sleep(1)
        
        # Final cleanup
        self._cleanup()
        
        # Generate summary
        self._generate_summary()
        
        print(f"\n=== Benchmark Complete ===")
        print(f"Total runs: {len(self.results)}")
        successful = sum(1 for r in self.results if r.status == 'success')
        failed = sum(1 for r in self.results if r.status == 'failed')
        print(f"Successful: {successful}")
        print(f"Failed: {failed}")
    
    def _generate_summary(self):
        """Generate summary statistics."""
        summary_file = Path('/home/vijeth_b/pqc-tls-study/data/summaries/benchmark_summary.json')
        summary_file.parent.mkdir(parents=True, exist_ok=True)
        
        # Group by config and profile
        summary = {}
        for result in self.results:
            key = f"{result.config_name}_{result.network_profile}"
            if key not in summary:
                summary[key] = {
                    'config': result.config_name,
                    'profile': result.network_profile,
                    'runs': 0,
                    'successful': 0,
                    'failed': 0,
                    'latencies': [],
                }
            
            summary[key]['runs'] += 1
            if result.status == 'success':
                summary[key]['successful'] += 1
                if result.handshake_latency_ms:
                    summary[key]['latencies'].append(result.handshake_latency_ms)
            else:
                summary[key]['failed'] += 1
        
        # Calculate statistics
        for key, data in summary.items():
            if data['latencies']:
                data['median_latency_ms'] = statistics.median(data['latencies'])
                data['mean_latency_ms'] = statistics.mean(data['latencies'])
                data['min_latency_ms'] = min(data['latencies'])
                data['max_latency_ms'] = max(data['latencies'])
                data['stdev_latency_ms'] = statistics.stdev(data['latencies']) if len(data['latencies']) > 1 else 0
                sorted_lat = sorted(data['latencies'])
                idx = int(0.95 * len(sorted_lat))
                data['p95_latency_ms'] = sorted_lat[min(idx, len(sorted_lat) - 1)]
            else:
                data['median_latency_ms'] = None
                data['mean_latency_ms'] = None
                data['min_latency_ms'] = None
                data['max_latency_ms'] = None
                data['stdev_latency_ms'] = None
                data['p95_latency_ms'] = None
            
            data['success_rate'] = data['successful'] / data['runs'] if data['runs'] > 0 else 0
            del data['latencies']
        
        with open(summary_file, 'w') as f:
            json.dump(summary, f, indent=2)
        
        print(f"Summary written to {summary_file}")

def main():
    print("="*60)
    print("PQC TLS 1.3 Performance Study - Full Benchmark (CLEANUP FIX)")
    print("="*60)
    print("This will run 600 tests (4 configs × 3 profiles × 50 reps)")
    print("Requires sudo for network emulation (tc netem)")
    print("="*60)
    
    runner = BenchmarkRunner()
    runner.run_all_tests()

if __name__ == '__main__':
    main()