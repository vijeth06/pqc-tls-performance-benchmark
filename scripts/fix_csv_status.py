import pandas as pd
df = pd.read_csv("/home/vijeth_b/pqc-tls-study/data/processed/benchmark_results_clean.csv")

# Fix status: where latency is present but status is NaN/empty, set to "success"
df.loc[df["handshake_latency_ms"].notna() & (df["status"].isna() | (df["status"] == "")), "status"] = "success"

# Also fix total_time_ms if empty but latency present
df.loc[df["handshake_latency_ms"].notna() & (df["total_time_ms"].isna() | (df["total_time_ms"] == "")), "total_time_ms"] = df["handshake_latency_ms"]

# Save fixed CSV
df.to_csv("/home/vijeth_b/pqc-tls-study/data/processed/benchmark_results_clean.csv", index=False)
print("Fixed CSV saved")
print("Status values:", df["status"].unique())
print("Success count:", (df["status"] == "success").sum())
print("Failed count:", (df["status"] == "failed").sum())