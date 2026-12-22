import pandas as pd

# Check processed CSV for successful runs
df = pd.read_csv("/home/vijeth_b/pqc-tls-study/data/processed/benchmark_results_clean.csv")
print("Processed CSV rows:", len(df))

# Check for successful runs in processed
success = df[df["status"] == "success"]
print("Successful runs:", len(success))

# Check congested_mobile
cm = success[success["network_profile"] == "congested_mobile"]
print(f"Congested mobile success: {len(cm)}")
if len(cm) > 0:
    print(cm[["run_id", "config_name", "handshake_latency_ms"]].head(10))

# Check normal_4g_wifi
n4g = success[success["network_profile"] == "normal_4g_wifi"]
print(f"Normal 4G/WiFi success: {len(n4g)}")
if len(n4g) > 0:
    print(n4g[["run_id", "config_name", "handshake_latency_ms"]].head(10))

# Total success
print(f"\nTotal successful runs: {len(success)}")
print("Config/Profile breakdown:")
print(success.groupby(["config_name", "network_profile"]).size().unstack(fill_value=0))