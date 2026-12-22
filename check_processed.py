import csv
rows = list(csv.DictReader(open('/home/vijeth_b/pqc-tls-study/data/processed/benchmark_results_clean.csv')))
print('Processed CSV rows:', len(rows))
non_zero = [r for r in rows if int(r['packet_count']) > 0 or int(r['tcp_segments']) > 0 or int(r['retransmissions']) > 0 or int(r['packet_volume_bytes']) > 0]
print(f'Rows with non-zero packet analysis: {len(non_zero)}')
for r in non_zero[:5]:
    print(f'  {r["run_id"]}: packet_count={r["packet_count"]}, tcp_segments={r["tcp_segments"]}, retransmissions={r["retransmissions"]}, packet_volume_bytes={r["packet_volume_bytes"]}')
