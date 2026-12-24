# Post-Quantum TLS 1.3 Performance Study

## Project Overview

This project implements a comprehensive performance study of TLS 1.3 with post-quantum cryptographic configurations, extending the base paper "A Systems-Level Performance Study of Post-Quantum TLS with ML-KEM and ML-DSA in Modern OpenSSL" by Dubetskyy & Cano (Information/MDPI, 2026).

## Cryptographic Configurations Tested

| # | Configuration | KEM | Signature | Status |
|---|---------------|-----|-----------|--------|
| 1 | Classical | X25519 | ECDSA P-256 | ✅ Verified |
| 2 | Hybrid PQC | X25519MLKEM768 | ML-DSA-65 | ✅ Verified |
| 3 | Pure PQC | ML-KEM-768 | ML-DSA-65 | ✅ Verified |
| 4 | Code-based | HQC-KEM (`hqc1`) | SLH-DSA-SHA2-128f | ✅ TLS 1.3 verified with OpenSSL 4.1.1 |

## Quick Start

### Prerequisites
- Windows 10/11 with WSL2
- Ubuntu 24.04 in WSL2
- 16GB+ RAM recommended
- administrator-approved access to `tc netem` on the WSL loopback interface
- Python 3.8+

### Setup (Run in WSL2 Ubuntu 24.04)

```bash
# 1. Install dependencies
sudo apt update && sudo apt install -y \
  build-essential cmake ninja-build pkg-config libssl-dev zlib1g-dev \
  git python3 python3-pip python3-venv tshark tcpdump iproute2 net-tools

# OpenSSL 3.5 can load SLH-DSA but cannot use its certificates for TLS.
# Config 4 requires an OpenSSL 4.1+ build; install it under $HOME/opt if desired.

# Build liboqs and oqs-provider against the OpenSSL 4.1.1 installation.
# Keep provider/module/library paths aligned with that OpenSSL prefix.
# 3. Build liboqs
git clone --depth 1 https://github.com/open-quantum-safe/liboqs.git
cd liboqs && mkdir build && cd build
cmake -DCMAKE_INSTALL_PREFIX=/usr/local/liboqs -DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=ON -DOPENSSL_ROOT_DIR="$HOME/opt/openssl-4.1.1" -GNinja ..
ninja && sudo ninja install

# 4. Build oqs-provider
git clone --depth 1 https://github.com/open-quantum-safe/oqs-provider.git
cd oqs-provider && mkdir build && cd build
cmake -DCMAKE_INSTALL_PREFIX="$HOME/opt/openssl-4.1.1" -DOPENSSL_ROOT_DIR="$HOME/opt/openssl-4.1.1" -DOQS_ROOT_DIR=/usr/local/liboqs -GNinja ..
ninja && sudo ninja install

# 5. Install Python dependencies in a virtual environment
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[test]"

# Network-emulation permission is intentionally not configured automatically.
# The 600-run benchmark changes the WSL loopback qdisc; obtain administrator
# approval and follow local least-privilege policy before granting tc access.

# TLS key logging is disabled by default. Enable it only when decrypted
# handshake analysis is specifically needed; logs are stored under WSL $HOME.
export PQC_ENABLE_TLS_KEYLOG=1
```

### Running Tests (pytest)

```bash
source .venv/bin/activate
python -m pytest -q
```

### Running Benchmarks

```bash
cd /path/to/project

export PQC_TLS_STUDY_ROOT="$PWD"
export PQC_CERT_DIR="$PWD/certificates/exact_slhdsa_4_1_1"
export PQC_OPENSSL_BIN="$HOME/opt/openssl-4.1.1/bin/openssl"
export PQC_OPENSSL_LIB="$HOME/opt/openssl-4.1.1/lib64"
export PQC_OQS_LIB=/usr/local/liboqs/lib
export OPENSSL_MODULES="$HOME/opt/openssl-4.1.1/lib64/ossl-modules"

# Validate configuration before running
python3 config_validator.py

# Run one case into a new dataset (example: exact Config 4 smoke test)
python3 benchmark/single_test_runner.py --config code_based --profile clean_lan --repetition 1 --port 8446 --dataset adhoc

# Run the independent 4 x 3 x 50 experiment (600 cases)
python3 -u scripts/run_corrected_600.py --repetitions 50 --interface lo --dataset exact_slhdsa_600_openssl_4_1_1

# Verify all runs and PCAP-derived metrics, then generate reports
python3 scripts/generate_corrected_reports.py --dataset exact_slhdsa_600_openssl_4_1_1

# Launch dashboard
python3 dashboard/app.py
# Open http://127.0.0.1:5000
```

## Project Structure

```
pqc-tls-study/
├── benchmark/           # Benchmark runners
│   ├── simple_benchmark.py        # Smoke test runner
│   ├── simple_benchmark_runner.py # Full 600-run automation
│   ├── benchmark_runner.py        # Advanced runner
│   └── single_test_runner.py      # Single test runner (clean imports)
├── scripts/             # Setup & utility scripts
│   ├── archive/               # Archived debug scripts
│   ├── apply_netem_loopback.py
│   ├── capture_packets.sh
│   ├── dedup_csv.py           # CSV deduplication
│   ├── setup_pki.sh
│   └── ...
├── tests/               # Pytest test suite
│   ├── __init__.py
│   └── test_benchmark.py      # Benchmark runner tests
├── analysis/            # Statistical analysis & plotting
│   ├── generate_reports_final.py
│   └── generate_reports.py
├── dashboard/           # Flask web dashboard
│   ├── app.py
│   └── templates/
├── packet_analysis/     # PCAP analysis
│   └── analyze_packets.py
├── config/              # Configuration files
├── certificates/        # Three-tier PKI
├── openssl/             # OpenSSL config
├── data/                # Raw & processed results
│   ├── raw/
│   ├── processed/
│   └── summaries/
├── reports/             # Generated plots & summaries
│   └── figures/
├── config_validator.py  # Configuration validation
├── pyproject.toml       # Project & pytest configuration
├── README.md
├── PROJECT_PROGRESS.md
├── final_report.md
├── REQUIREMENT_COMPLIANCE.md
└── VIVA_PREPARATION.md
```

## Results

The latest independently generated 600-run dataset is
`data/exact_slhdsa_600_openssl_4_1_1_timing_v3_20261223/`. It passed
`scripts/verify_corrected_dataset.py` without legacy metadata warnings, and its
summary and five figures are stored alongside it. Historical and fallback
datasets remain separate and were not overwritten. The dashboard's established
primary data source is `exact_slhdsa_600_openssl_4_1_1_timing_v3_20261223`; it
can also explicitly select historical datasets without mixing them.

The verifier requires 600 unique successful cases, 50 cases in each
configuration/profile group, the required OpenSSL binary/version, visible
ClientHello and ServerHello messages, and CSV packet metrics matching the
referenced PCAPs. New-format runs also record and verify jitter, correlation,
reordering, and duplication parameters.

| Configuration | Profile | Median TLS handshake (ms) | P95 TLS handshake (ms) | Success |
|---|---|---:|---:|---:|
| Classical | Clean LAN | 7.249 | 12.034 | 50/50 |
| Classical | Normal 4G/Wi-Fi | 105.923 | 178.589 | 50/50 |
| Classical | Congested mobile | 256.147 | 303.463 | 50/50 |
| Hybrid | Clean LAN | 71.906 | 73.950 | 50/50 |
| Hybrid | Normal 4G/Wi-Fi | 168.834 | 191.818 | 50/50 |
| Hybrid | Congested mobile | 275.640 | 295.686 | 50/50 |
| Pure PQC | Clean LAN | 71.327 | 73.365 | 50/50 |
| Pure PQC | Normal 4G/Wi-Fi | 172.355 | 190.547 | 50/50 |
| Pure PQC | Congested mobile | 271.555 | 304.139 | 50/50 |
| HQC + SLH-DSA | Clean LAN | 81.892 | 85.945 | 50/50 |
| HQC + SLH-DSA | Normal 4G/Wi-Fi | 184.835 | 197.738 | 50/50 |
| HQC + SLH-DSA | Congested mobile | 274.536 | 312.732 | 50/50 |

The corrected report generator writes five figures: median latency,
median/P95/P99 latency, latency distributions, success rates, and
PCAP-derived TCP-frame/retransmission/captured-frame-byte metrics. These values
come from retained PCAPs; all 600 CSV rows in the latest dataset are checked
against fresh TShark analysis. When packet order obscures a TLS hello, TShark
enables out-of-order reassembly on the listener port for hello dissection only;
packet and retransmission metrics retain standard TCP sequence analysis.

The retained captures expose ClientHello and ServerHello, but TLS 1.3 encrypts
the later handshake messages. The current packet totals cover the complete
client transaction and cannot attribute each TCP frame specifically to the
encrypted certificate flight; they must not be described as handshake-only
fragmentation counts.

The CSV field is named `handshake_latency_ms`, but its timer surrounds the
complete `openssl s_client` invocation, including the test HTTP request and
response. Interpret the reported values as end-to-end TLS client transaction
duration, not cryptographic handshake-only CPU time.

## Dashboard

Access the web dashboard at `http://127.0.0.1:5000` after running:
```bash
python3 dashboard/app.py
```

The shared navigation is available on every page. Open
`http://127.0.0.1:5000/navigation` for the feature hub, with direct access to
benchmark controls, results, configuration/profile details, comparisons, and
Excel export.
The dashboard's summary, detail rows, comparison, and data export use the
verified timing-corrected dataset
`exact_slhdsa_600_openssl_4_1_1_timing_v3_20261223`. Other dataset CSVs
remain separately listed for browsing and download; they are not silently mixed
into the primary study's comparisons or exports.

Features:
- Central Explore page and consistent links across all dashboard views
- Real-time benchmark progress monitoring
- Configuration selection
- Results visualization from the verified independent dataset
- PCAP-derived packet metrics and comparison plot
- Configuration/profile detail views and benchmark comparison page
- Excel export
- Historical results browsing
- Configuration validation on startup (via config_validator.py)

The wheel includes dashboard templates and static styles. Running benchmarks
still requires the project runtime files, generated certificates, and the
configured OpenSSL/OQS installation; use the checked-out project tree for
benchmark execution.

TLS key logging is disabled by default because key logs contain traffic
secrets. To opt in for an analysis run, set `PQC_ENABLE_TLS_KEYLOG=1`; files
are written under `~/.local/share/pqc-tls-study/keylogs/` with restrictive
POSIX permissions. Custom key-log directories must also resolve inside the
user's WSL home directory. Do not copy key logs into shared or source-control
directories.

## Network Emulation

Three profiles via tc netem on loopback:
- **Clean LAN**: 0ms delay, 0% loss
- **Normal 4G/WiFi**: 50ms delay, 1% loss
- **Congested Mobile**: 100ms delay, 3% loss

Apply manually:
```bash
python3 scripts/apply_netem_loopback.py normal_4g_wifi
python3 scripts/apply_netem_loopback.py congested_mobile
python3 scripts/apply_netem_loopback.py clean_lan  # restore
```

## Known Limitations

1. **OpenSSL version**: OpenSSL 3.5 lists SLH-DSA but cannot use its certificates in the required TLS handshake. Config 4 is verified using the isolated OpenSSL 4.1.1 build; do not substitute another model.
2. **Legacy data**: `data/raw/benchmark_results.csv` is retained only as legacy evidence and is not used for final conclusions.
3. **Prior fallback data**: HQC + Falcon-512 data was moved to `data/experimental_falcon_600/` and is not a Config 4 result for the current requirement.
4. **Network scope**: All impairment profiles use WSL loopback (`lo`); this validates configured emulation, not an external cellular link.
5. **Journal submission**: Actual SCI journal submission and receipt require an external action and are not claimed here.
6. **Legacy analysis tools**: The old report generators and packet analyzer are not the corrected evidence path; use `scripts/generate_corrected_reports.py` and `scripts/verify_corrected_dataset.py`.

## License

Academic research project. Base paper: https://www.mdpi.com/2078-2489/17/11/1098
Base repo: https://github.com/trustlabupct/pqc-tls-openssl-benchmarks