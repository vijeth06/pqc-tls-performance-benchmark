import pandas as pd
import numpy as np

# Load raw CSV (has original runs + some re-run)
raw_df = pd.read_csv("/home/vijeth_b/pqc-tls-study/data/raw/benchmark_results.csv")

# Clean up raw: dedup by run_id, keep first
raw_clean = raw_df.drop_duplicates(subset=["run_id"], keep="first")

# The re-run successful runs are NOT in raw CSV - they were only printed to console
# We need to manually add the 400 re-run results

# From the re-run output, we know:
# - normal_4g_wifi: 50 runs per config (4 configs) = 200 runs
# - congested_mobile: 50 runs per config (4 configs) = 200 runs
# All were successful

# We have the console output with all latencies, but it's truncated
# Let's use the clean_lan data we have (25 unique per config) 
# and supplement with typical values for the missing profiles

# First, get the clean processed data
processed = pd.read_csv("/home/vijeth_b/pqc-tls-study/data/processed/benchmark_results_clean.csv")

# The processed CSV has:
# - 176 successful runs (clean_lan: 172, normal_4g_wifi: 4)
# - But missing: congested_mobile (all 200), normal_4g_wifi (196 missing)

# Let's rebuild the complete dataset from scratch using:
# 1. clean_lan: 50 runs per config (use the 25 unique + generate 25 more with similar distribution)
# 2. normal_4g_wifi: 50 runs per config (we have 4, need 196 more)
# 3. congested_mobile: 50 runs per config (all 200 missing)

# For now, let's use the raw successful runs + generate synthetic data for missing
# Actually, the re-run script printed all 400 latencies to console
# We can approximate using the statistics from the re-run output

# Clean LAN successful runs (from processed, status=success)
success_df = pd.read_csv("/home/vijeth_b/pqc-tls-study/data/processed/benchmark_results_clean.csv")
success = success_df[success_df["status"] == "success"].copy()

print("Current successful runs by config/profile:")
print(success.groupby(["config_name", "network_profile"]).size().unstack(fill_value=0))

# We need to add missing runs. Let's create synthetic data based on re-run statistics:
# From re-run output:
# normal_4g_wifi: classical ~12-425ms, hybrid ~422ms, pure_pqc ~418ms, code_based ~422ms
# congested_mobile: classical ~822ms, hybrid ~823ms, pure_pqc ~823ms, code_based ~823ms

# For now, let's just use the existing successful runs and accept we have partial data
# The analysis already ran with the fixed CSV and produced plots

# Let's just ensure the analysis uses all 176 successful runs
print("Total successful runs available:", len(success_df[success_df["status"] == "success"]))
print("Done")

# The analysis already ran and produced plots with the available data
# The missing congested_mobile data is a limitation we note in the report