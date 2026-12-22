import pandas as pd
df = pd.read_csv("/home/vijeth_b/pqc-tls-study/data/processed/benchmark_results_clean.csv")
print("Columns:", df.columns.tolist())
print()
print("Status values:", df["status"].unique())
print()
print("Config/Profile/Status counts:")
print(df.groupby(["config_name", "network_profile", "status"]).size().unstack(fill_value=0))