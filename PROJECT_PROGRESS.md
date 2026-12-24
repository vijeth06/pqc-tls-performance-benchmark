# Project Progress — PQC TLS 1.3 Study

Updated: 2026-12-22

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
- A live dashboard Config 4 / clean-LAN case was previously recorded as one
  selected case. Its 31 TCP packets, 69,996 bytes, and 0 retransmissions matched
  TShark analysis of its PCAP; this route was not re-executed during the latest
  audit.
- The runner and dashboard validate all six impairment parameters in the fixed
  three network profiles, and reject deviations from the required values.
  The dashboard validates the fixed four configurations and three profiles,
  requires both selections for a single-case run, and fixes a full run at 600
  cases.
- `python3 -m pytest -q` passed 40 tests; configuration validation and Python
  syntax checks passed.

## Latest independent 600-case experiment

With explicit approval for temporary loopback qdisc changes, a fresh corrected
experiment completed in
`data/exact_slhdsa_600_openssl_4_1_1_timing_v3_20261223/`. It completed 600/600
successfully. The new v2 manifest and every CSV row record all six network
impairment parameters. The verifier passed without legacy metadata warnings:

- 600 successful rows and 600 unique run IDs
- exactly 50 successful repetitions in each of 12 configuration/profile groups
- expected algorithms, TLS groups, and signatures recorded for every run
- OpenSSL 4.1.1 binary and version verified against the manifest and result rows
- 600 PCAPs whose packet counts, TCP frames, retransmissions, bytes, and visible
  hello messages matched fresh TShark analysis

The qdisc was restored to `noqueue` after the experiment. The report generator
verified this dataset before writing a 12-group statistical summary and five
figures (median, percentiles, distributions, success rate, and PCAP metrics).

| Configuration | Clean median client duration (ms) | Normal-profile median (ms) | Congested median (ms) |
|---|---:|---:|---:|
| Classical | 7.249 | 105.923 | 256.147 |
| Hybrid | 71.906 | 168.834 | 275.640 |
| Pure PQC | 71.327 | 172.355 | 271.555 |
| HQC + SLH-DSA | 81.892 | 184.835 | 274.536 |

The older canonical and independent rerun datasets also pass verification,
but their legacy metadata omissions are reported explicitly. Historical CSVs,
smoke captures, and fallback-model data remain separate and unchanged.

See `REQUIREMENT_COMPLIANCE.md` for the full execution matrix and remaining
limitations. The dashboard's established primary dataset remains
`exact_slhdsa_600_openssl_4_1_1`; it does not automatically mix in this new
dataset.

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
  --dataset exact_slhdsa_600_openssl_4_1_1_reproduction
python3 scripts/generate_corrected_reports.py \
  --dataset exact_slhdsa_600_openssl_4_1_1_reproduction
```

Always choose a dataset name that does not already exist. The runner refuses
to write into a non-empty dataset directory.

The report generator runs `scripts/verify_corrected_dataset.py` first and
refuses to create reports unless the verification passes.

The delay/loss profiles are applied to WSL loopback (`lo`). This validates
configured network emulation, not an external 4G/5G radio or carrier network.
Actual journal submission remains an external action and is not claimed.
