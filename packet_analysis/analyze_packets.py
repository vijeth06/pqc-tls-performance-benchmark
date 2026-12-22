#!/usr/bin/env python3
"""
Analyze TLS 1.3 handshake packets from pcap files.
Extracts: TCP segments, handshake messages, retransmissions, packet sizes.
"""

import sys
import os
import subprocess
import json
import csv
from pathlib import Path
from typing import Dict, List, Optional, Any

def run_tshark(pcap_file: str, display_filter: str, fields: List[str]) -> List[Dict[str, str]]:
    """Run tshark with given filter and fields, return list of dicts."""
    field_args = []
    for f in fields:
        field_args.extend(['-e', f])
    
    cmd = ['tshark', '-r', pcap_file, '-Y', display_filter, '-T', 'fields'] + field_args
    result = subprocess.run(cmd, capture_output=True, text=True)
    
    if result.returncode != 0:
        print(f"tshark error: {result.stderr}", file=sys.stderr)
        return []
    
    records = []
    for line in result.stdout.strip().split('\n'):
        if not line:
            continue
        values = line.split('\t')
        if len(values) == len(fields):
            records.append(dict(zip(fields, values)))
    return records

def analyze_tls_handshake(pcap_file: str) -> Dict[str, Any]:
    """Analyze TLS 1.3 handshake in a pcap file."""
    
    # TLS handshake types
    # 1 = ClientHello, 2 = ServerHello, 11 = EncryptedExtensions, 
    # 12 = Certificate, 13 = CertificateRequest, 14 = CertificateVerify,
    # 15 = Finished, 20 = NewSessionTicket
    
    results = {
        'file': pcap_file,
        'tcp': {},
        'tls': {},
        'retransmissions': 0,
        'packet_sizes': [],
    }
    
    # 1. TCP analysis
    tcp_fields = ['frame.number', 'frame.time_relative', 'ip.src', 'ip.dst', 
                  'tcp.srcport', 'tcp.dstport', 'tcp.seq', 'tcp.ack', 
                  'tcp.len', 'tcp.flags.syn', 'tcp.flags.ack', 'tcp.flags.push',
                  'tcp.flags.fin', 'tcp.flags.rst', 'tcp.analysis.retransmission',
                  'tcp.analysis.fast_retransmission', 'tcp.analysis.out_of_order',
                  'tcp.analysis.lost_segment']
    
    tcp_packets = run_tshark(pcap_file, "tcp", tcp_fields)
    
    # Count TCP segments for handshake (port 8443-8446)
    handshake_ports = ['8443', '8444', '8445', '8446']
    handshake_tcp = [p for p in tcp_packets if p['tcp.srcport'] in handshake_ports or p['tcp.dstport'] in handshake_ports]
    
    results['tcp']['total_packets'] = len(tcp_packets)
    results['tcp']['handshake_packets'] = len(handshake_tcp)
    results['tcp']['syn_count'] = sum(1 for p in handshake_tcp if p['tcp.flags.syn'] == '1')
    results['tcp']['syn_ack_count'] = sum(1 for p in handshake_tcp if p['tcp.flags.syn'] == '1' and p['tcp.flags.ack'] == '1')
    results['tcp']['retransmissions'] = sum(1 for p in handshake_tcp if p['tcp.analysis.retransmission'] == '1')
    results['tcp']['fast_retransmissions'] = sum(1 for p in handshake_tcp if p['tcp.analysis.fast_retransmission'] == '1')
    results['tcp']['out_of_order'] = sum(1 for p in handshake_tcp if p['tcp.analysis.out_of_order'] == '1')
    results['tcp']['lost_segments'] = sum(1 for p in handshake_tcp if p['tcp.analysis.lost_segment'] == '1')
    
    # Packet sizes for handshake traffic
    sizes = [int(p['tcp.len']) for p in handshake_tcp if p['tcp.len'] and int(p['tcp.len']) > 0]
    if sizes:
        results['packet_sizes'] = {
            'count': len(sizes),
            'min': min(sizes),
            'max': max(sizes),
            'avg': sum(sizes) / len(sizes),
            'total': sum(sizes)
        }
    
    # 2. TLS handshake analysis
    tls_fields = ['frame.number', 'frame.time_relative', 'tls.handshake.type', 
                  'tls.handshake.length', 'tls.handshake.extensions_supported_group',
                  'tls.record.version', 'tls.record.content_type']
    
    tls_packets = run_tshark(pcap_file, "tls.handshake", tls_fields)
    
    handshake_types = {
        '1': 'ClientHello',
        '2': 'ServerHello', 
        '11': 'EncryptedExtensions',
        '12': 'Certificate',
        '13': 'CertificateRequest',
        '14': 'CertificateVerify',
        '15': 'Finished',
        '20': 'NewSessionTicket',
    }
    
    results['tls']['total_handshake_messages'] = len(tls_packets)
    results['tls']['message_types'] = {}
    results['tls']['groups_negotiated'] = []
    results['tls']['certificate_messages'] = 0
    results['tls']['certificate_bytes'] = 0
    
    for pkt in tls_packets:
        msg_type = pkt.get('tls.handshake.type', '')
        msg_name = handshake_types.get(msg_type, f'Unknown({msg_type})')
        results['tls']['message_types'][msg_name] = results['tls']['message_types'].get(msg_name, 0) + 1
        
        # Extract supported groups from ClientHello
        if msg_type == '1' and 'tls.handshake.extensions_supported_group' in pkt:
            groups = pkt['tls.handshake.extensions_supported_group'].split(',')
            results['tls']['groups_negotiated'] = groups
        
        # Certificate message size
        if msg_type == '12':
            results['tls']['certificate_messages'] += 1
            if pkt.get('tls.handshake.length'):
                results['tls']['certificate_bytes'] += int(pkt['tls.handshake.length'])
    
    # 3. Connection timing
    if tcp_packets:
        first_time = float(tcp_packets[0]['frame.time_relative'])
        last_time = float(tcp_packets[-1]['frame.time_relative'])
        results['tcp']['duration_seconds'] = last_time - first_time
    
    # 4. Server/Client packet direction
    results['tcp']['client_to_server'] = sum(1 for p in handshake_tcp if p['tcp.dstport'] in handshake_ports)
    results['tcp']['server_to_client'] = sum(1 for p in handshake_tcp if p['tcp.srcport'] in handshake_ports)
    
    return results

def analyze_pcap_directory(pcap_dir: str, output_csv: str):
    """Analyze all pcap files in a directory and write summary CSV."""
    pcap_files = list(Path(pcap_dir).glob('*.pcap'))
    
    if not pcap_files:
        print(f"No pcap files found in {pcap_dir}")
        return
    
    print(f"Analyzing {len(pcap_files)} pcap files...")
    
    all_results = []
    for pcap_file in pcap_files:
        print(f"  Processing {pcap_file.name}...")
        try:
            result = analyze_tls_handshake(str(pcap_file))
            all_results.append(result)
        except Exception as e:
            print(f"  Error analyzing {pcap_file.name}: {e}")
    
    # Write CSV summary
    if all_results:
        fieldnames = [
            'file', 'tcp_total_packets', 'tcp_handshake_packets', 'tcp_syn_count',
            'tcp_syn_ack_count', 'tcp_retransmissions', 'tcp_fast_retransmissions',
            'tcp_out_of_order', 'tcp_lost_segments', 'tcp_client_to_server',
            'tcp_server_to_client', 'tcp_duration_seconds',
            'packet_count', 'packet_min', 'packet_max', 'packet_avg', 'packet_total',
            'tls_total_messages', 'tls_client_hello', 'tls_server_hello',
            'tls_encrypted_extensions', 'tls_certificate', 'tls_certificate_verify',
            'tls_finished', 'tls_new_session_ticket', 'tls_cert_messages', 'tls_cert_bytes'
        ]
        
        with open(output_csv, 'w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            
            for r in all_results:
                row = {
                    'file': r['file'],
                    'tcp_total_packets': r['tcp']['total_packets'],
                    'tcp_handshake_packets': r['tcp']['handshake_packets'],
                    'tcp_syn_count': r['tcp']['syn_count'],
                    'tcp_syn_ack_count': r['tcp']['syn_ack_count'],
                    'tcp_retransmissions': r['tcp']['retransmissions'],
                    'tcp_fast_retransmissions': r['tcp']['fast_retransmissions'],
                    'tcp_out_of_order': r['tcp']['out_of_order'],
                    'tcp_lost_segments': r['tcp']['lost_segments'],
                    'tcp_client_to_server': r['tcp']['client_to_server'],
                    'tcp_server_to_client': r['tcp']['server_to_client'],
                    'tcp_duration_seconds': r['tcp'].get('duration_seconds', 0),
                    'packet_count': r['packet_sizes'].get('count', 0),
                    'packet_min': r['packet_sizes'].get('min', 0),
                    'packet_max': r['packet_sizes'].get('max', 0),
                    'packet_avg': r['packet_sizes'].get('avg', 0),
                    'packet_total': r['packet_sizes'].get('total', 0),
                    'tls_total_messages': r['tls']['total_handshake_messages'],
                    'tls_client_hello': r['tls']['message_types'].get('ClientHello', 0),
                    'tls_server_hello': r['tls']['message_types'].get('ServerHello', 0),
                    'tls_encrypted_extensions': r['tls']['message_types'].get('EncryptedExtensions', 0),
                    'tls_certificate': r['tls']['message_types'].get('Certificate', 0),
                    'tls_certificate_verify': r['tls']['message_types'].get('CertificateVerify', 0),
                    'tls_finished': r['tls']['message_types'].get('Finished', 0),
                    'tls_new_session_ticket': r['tls']['message_types'].get('NewSessionTicket', 0),
                    'tls_cert_messages': r['tls']['certificate_messages'],
                    'tls_cert_bytes': r['tls']['certificate_bytes'],
                }
                writer.writerow(row)
        
        print(f"Summary written to {output_csv}")
    
    # Also write detailed JSON
    json_output = output_csv.replace('.csv', '.json')
    with open(json_output, 'w') as f:
        json.dump(all_results, f, indent=2)
    print(f"Detailed results written to {json_output}")

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("Usage: python3 analyze_packets.py <pcap_file_or_directory> [output_csv]")
        sys.exit(1)
    
    input_path = sys.argv[1]
    output_csv = sys.argv[2] if len(sys.argv) > 2 else '/home/vijeth_b/pqc-tls-study/data/processed/packet_analysis.csv'
    
    if os.path.isdir(input_path):
        analyze_pcap_directory(input_path, output_csv)
    else:
        result = analyze_tls_handshake(input_path)
        print(json.dumps(result, indent=2))