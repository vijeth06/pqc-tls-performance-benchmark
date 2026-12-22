import pandas as pd
df = pd.read_csv("/home/vijeth_b/pqc-tls-study/data/processed/benchmark_results_clean.csv")
print("Unique statuses:", df["status"].unique())
print()
print("Latency non-null:", df["handshake_latency_ms"].notna().sum())
print("Latency values:")
print(df[df["handshake_latency_ms"].notna()][["run_id", "status", "handshake_latency_ms"]].head(20))