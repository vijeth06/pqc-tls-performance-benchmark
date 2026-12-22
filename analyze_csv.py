import csv
rows = list(csv.DictReader(open('/home/vijeth_b/pqc-tls-study/data/raw/benchmark_results.csv')))
print('Total rows:', len(rows))
print('Unique run_ids:', len(set(r['run_id'] for r in rows)))
from collections import Counter
c = Counter((r['config_name'], r['network_profile'], r['status']) for r in rows)
for k, v in sorted(c.items()):
    print(f'  {k}: {v}')

# Check packet analysis fields
print('\nPacket analysis fields (first 5 rows):')
for r in rows[:5]:
    print(f"  {r['run_id']}: packet_count={r['packet_count']}, tcp_segments={r['tcp_segments']}, retransmissions={r['retransmissions']}, packet_volume_bytes={r['packet_volume_bytes']}")

# Check for non-zero values in packet analysis fields
non_zero = [r for r in rows if int(r['packet_count']) > 0 or int(r['tcp_segments']) > 0 or int(r['retransmissions']) > 0 or int(r['packet_volume_bytes']) > 0]
print(f'\nRows with non-zero packet analysis: {len(non_zero)}')
