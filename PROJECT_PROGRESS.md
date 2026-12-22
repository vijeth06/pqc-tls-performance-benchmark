# Project Progress — PQC TLS 1.3 Study

Updated: 2026-12-21

## Required cryptographic models

The project is constrained to these four models; no fallback algorithm is
included in the corrected experiment:

1. Classical: X25519 + ECDSA P-256
2. Hybrid: X25519MLKEM768 + ML-DSA-65
3. Pure PQC: ML-KEM-768 + ML-DSA-65
4. Code-based: HQC-KEM (`hqc1`) + SLH-DSA-SHA2-128f

## Verified implementation

- OpenSSL 4.1.1 at `/home/vijeth_b/opt/openssl-4.1.1/bin/openssl` is used for
  the required SLH-DSA TLS certificate and signature path. The provider and
  algorithm preflight verifies HQC TLS group support and performs a verified
  TLS 1.3 handshake with `hqc1` and `slhdsa_sha2_128f`.
- The isolated three-tier PKI is under
  `certificates/exact_slhdsa_4_1_1/`; all four chains validate.
- The single-case runner records the actual OpenSSL binary, negotiated group
  and signature, and PCAP-derived TCP packet count, retransmissions, and bytes.
- A live dashboard Config 4 / clean-LAN case completed successfully as one
  selected case. Its recorded 31 TCP packets, 69,996 bytes, and 0 retransmissions
  matched TShark analysis of its PCAP. Loopback was restored to `noqueue`.
- The runner and dashboard validate all six impairment parameters in the fixed
  three network profiles, and reject deviations from the required values.
  The dashboard validates the fixed four configurations and three profiles,
  requires both selections for a single-case run, and fixes a full run at 600
  cases.
- `python3 -m pytest -q` passed 19 tests; configuration validation and Python
  syntax checks passed.

## Independent 600-case experiment

The corrected experiment completed in the new, non-overwriting directory
`data/exact_slhdsa_600_openssl_4_1_1/`. It is the only dataset eligible for
final analysis. `scripts/verify_corrected_dataset.py` passed all acceptance
checks:

- 600 successful rows and 600 unique run IDs
- exactly 50 successful repetitions in each of 12 configuration/profile groups
- expected algorithms, TLS groups, and signatures recorded for every run
- OpenSSL 4.1.1 recorded in the manifest and all result rows
- 600 readable PCAPs, with packet counts, TCP segments, retransmissions, and
  byte totals matching TShark-derived values for every row

`scripts/generate_corrected_reports.py` reran the verifier before producing
`summaries/statistical_summary.csv`, `figures/corrected_median_latency.png`,
and `figures/corrected_pcap_metrics.png` in the same dataset directory. The
packet-metrics figure uses the verified PCAP-derived CSV fields.

| Configuration | Clean median client duration (ms) | Normal-profile median (ms) | Congested median (ms) |
|---|---:|---:|---:|
| Classical | 19.140 | 331.598 | 629.649 |
| Hybrid | 19.826 | 342.149 | 657.668 |
| Pure PQC | 19.599 | 336.377 | 654.083 |
| HQC + SLH-DSA | 26.355 | 347.564 | 661.607 |

Historical CSVs, old corrected runs, smoke captures, and fallback-model data
are preserved and must not be relabeled or combined with this dataset.

## Reproducible environment

Run in WSL Ubuntu 24.04 with the project mounted at `/mnt/d/sem8/project`:

```bash
export PQC_TLS_STUDY_ROOT=/mnt/d/sem8/project
export PQC_CERT_DIR=/mnt/d/sem8/project/certificates/exact_slhdsa_4_1_1
export PQC_OPENSSL_BIN=/home/vijeth_b/opt/openssl-4.1.1/bin/openssl
export PQC_OPENSSL_LIB=/home/vijeth_b/opt/openssl-4.1.1/lib64
export PQC_OQS_LIB=/usr/local/liboqs/lib
export OPENSSL_MODULES=/home/vijeth_b/opt/openssl-4.1.1/lib64/ossl-modules

python3 config_validator.py
python3 -u scripts/run_corrected_600.py --repetitions 50 --interface lo \
  --dataset exact_slhdsa_600_openssl_4_1_1
python3 scripts/generate_corrected_reports.py
```

The report generator runs `scripts/verify_corrected_dataset.py` first and
refuses to create reports unless the verification passes.

The delay/loss profiles are applied to WSL loopback (`lo`). This validates
configured network emulation, not an external 4G/5G radio or carrier network.
Actual journal submission remains an external action and is not claimed.
