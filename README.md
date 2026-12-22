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
- sudo privileges for tc netem
- Python 3.8+

### Setup (Run in WSL2 Ubuntu 24.04)

```bash
# 1. Install dependencies
sudo apt update && sudo apt install -y \
  build-essential cmake ninja-build pkg-config libssl-dev zlib1g-dev \
  git python3 python3-pip python3-venv tshark tcpdump iproute2 net-tools

# OpenSSL 3.5 can load SLH-DSA but cannot use its certificates for TLS.
# Config 4 requires an OpenSSL 4.1+ build; the verified local binary is
# /home/vijeth_b/opt/openssl-4.1.1/bin/openssl.

# Build liboqs and oqs-provider against the OpenSSL 4.1.1 installation.
# Keep provider/module/library paths aligned with that OpenSSL prefix.
# 3. Build liboqs
git clone --depth 1 https://github.com/open-quantum-safe/liboqs.git
cd liboqs && mkdir build && cd build
cmake -DCMAKE_INSTALL_PREFIX=/usr/local/liboqs -DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=ON -DOPENSSL_ROOT_DIR=/home/vijeth_b/opt/openssl-4.1.1 -GNinja ..
ninja && sudo ninja install

# 4. Build oqs-provider
git clone --depth 1 https://github.com/open-quantum-safe/oqs-provider.git
cd oqs-provider && mkdir build && cd build
cmake -DCMAKE_INSTALL_PREFIX=/home/vijeth_b/opt/openssl-4.1.1 -DOPENSSL_ROOT_DIR=/home/vijeth_b/opt/openssl-4.1.1 -DOQS_ROOT_DIR=/usr/local/liboqs -GNinja ..
ninja && sudo ninja install

# 5. Python packages
pip3 install pandas numpy matplotlib flask pyyaml openpyxl --break-system-packages

# 6. Enable passwordless sudo for tc
echo "$USER ALL=(ALL) NOPASSWD: /usr/sbin/tc" | sudo tee /etc/sudoers.d/tc-netem
sudo chmod 440 /etc/sudoers.d/tc-netem

# 6. Add user to wireshark group
sudo usermod -a -G wireshark $USER
newgrp wireshark
```

### Running Tests (pytest)

```bash
# Install dev dependencies
pip install pytest

# Run all tests
pytest

# Run with coverage
pytest --cov=benchmark --cov=analysis
```

### Running Benchmarks

```bash
cd /mnt/d/sem8/project

export PQC_TLS_STUDY_ROOT=/mnt/d/sem8/project
export PQC_CERT_DIR=/mnt/d/sem8/project/certificates/exact_slhdsa_4_1_1
export PQC_OPENSSL_BIN=/home/vijeth_b/opt/openssl-4.1.1/bin/openssl
export PQC_OPENSSL_LIB=/home/vijeth_b/opt/openssl-4.1.1/lib64
export PQC_OQS_LIB=/usr/local/liboqs/lib
export OPENSSL_MODULES=/home/vijeth_b/opt/openssl-4.1.1/lib64/ossl-modules

# Validate configuration before running
python3 config_validator.py

# Run one case into a new dataset (example: exact Config 4 smoke test)
python3 benchmark/single_test_runner.py --config code_based --profile clean_lan --repetition 1 --port 8446 --dataset adhoc

# Run the independent 4 x 3 x 50 experiment (600 cases)
python3 -u scripts/run_corrected_600.py --repetitions 50 --interface lo --dataset exact_slhdsa_600_openssl_4_1_1

# Verify all runs and PCAP-derived metrics, then generate reports
python3 scripts/generate_corrected_reports.py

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
└── FINAL_REPORT.md
```

## Results

The final tables and plot are generated under
`data/exact_slhdsa_600_openssl_4_1_1/` only after the independent dataset passes
`scripts/verify_corrected_dataset.py`. Historical and fallback datasets are
retained separately and are not sources for Config 4 or corrected-run claims.
The verifier requires 600 unique successful cases, 50 cases in each
configuration/profile group, OpenSSL 4.1.1 evidence, and CSV packet metrics
matching the referenced PCAPs.

| Configuration | Profile | Median client duration (ms) | P95 client duration (ms) | Success |
|---|---|---:|---:|---:|
| Classical | Clean LAN | 19.140 | 25.600 | 50/50 |
| Classical | Normal 4G/Wi-Fi | 331.598 | 347.820 | 50/50 |
| Classical | Congested mobile | 629.649 | 684.452 | 50/50 |
| Hybrid | Clean LAN | 19.826 | 26.895 | 50/50 |
| Hybrid | Normal 4G/Wi-Fi | 342.149 | 360.630 | 50/50 |
| Hybrid | Congested mobile | 657.668 | 686.642 | 50/50 |
| Pure PQC | Clean LAN | 19.599 | 24.291 | 50/50 |
| Pure PQC | Normal 4G/Wi-Fi | 336.377 | 355.505 | 50/50 |
| Pure PQC | Congested mobile | 654.083 | 690.287 | 50/50 |
| HQC + SLH-DSA | Clean LAN | 26.355 | 84.639 | 50/50 |
| HQC + SLH-DSA | Normal 4G/Wi-Fi | 347.564 | 363.528 | 50/50 |
| HQC + SLH-DSA | Congested mobile | 661.607 | 698.247 | 50/50 |

`figures/corrected_pcap_metrics.png` compares median TCP segments,
retransmissions, and captured bytes. These values come from the retained PCAPs;
all 600 CSV rows were checked against fresh TShark analysis. The median
retransmission count was zero in each group.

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
JSON/Excel exports.
The dashboard's summary, detail rows, comparison, and data exports all use the
verified primary dataset `exact_slhdsa_600_openssl_4_1_1`. Other dataset CSVs
remain separately listed for browsing and download; they are not silently mixed
into the primary study's comparisons or exports.

Features:
- Central Explore page and consistent links across all dashboard views
- Real-time benchmark progress monitoring
- Configuration selection
- Results visualization from the verified independent dataset
- PCAP-derived packet metrics and comparison plot
- Configuration/profile detail views and benchmark comparison page
- JSON and Excel exports
- Historical results browsing
- Configuration validation on startup (via config_validator.py)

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

## License

Academic research project. Base paper: https://www.mdpi.com/2078-2489/17/11/1098
Base repo: https://github.com/trustlabupct/pqc-tls-openssl-benchmarks