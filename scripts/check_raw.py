import pandas as pd

# Read raw CSV which has all the successful runs
raw_df = pd.read_csv("/home/vijeth_b/pqc-tls-study/data/raw/benchmark_results.csv")
print("Raw CSV rows:", len(raw_df))
print("Raw status values:", raw_df["status"].unique())
print()

# Check congested_mobile in raw
cm_raw = raw_df[raw_df["network_profile"] == "congested_mobile"]
print("Congested mobile in raw:")
print(cm_raw[["run_id", "config_name", "status", "handshake_latency_ms"]].head(10))
print()

# Check normal_4g_wifi in raw
n4g_raw = raw_df[raw_df["network_profile"] == "normal_4g_wifi"]
print("Normal 4G/WiFi in raw:")
print(n4g_raw[["run_id", "config_name", "status", "handshake_latency_ms"]].head(10))