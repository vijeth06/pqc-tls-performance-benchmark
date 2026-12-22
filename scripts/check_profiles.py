import pandas as pd
df = pd.read_csv("/home/vijeth_b/pqc-tls-study/data/processed/benchmark_results_clean.csv")
print("Congested mobile:")
cm = df[df["network_profile"] == "congested_mobile"]
print(cm[["run_id", "config_name", "status", "handshake_latency_ms"]].head(10))
print()
print("Normal 4G/WiFi:")
n4g = df[df["network_profile"] == "normal_4g_wifi"]
print(n4g[["run_id", "config_name", "status", "handshake_latency_ms"]].head(10))