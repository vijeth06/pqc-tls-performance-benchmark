# Post-Quantum TLS 1.3 Performance Benchmark: Final Project Review Document

**Project:** PQC TLS 1.3 Performance Benchmark
**Review date:** 2026-12-23
**Document purpose:** Complete implementation, execution, compliance, limitation, and remaining-work report for mentor review
**Primary experiment dataset:** `data/exact_slhdsa_600_openssl_4_1_1_timing_v3_20261223/`
**Experiment execution date:** 2026-12-23

---

## 1. Executive Summary

This project implements a reproducible experimental study of TLS 1.3 performance across four cryptographic configurations: classical X25519/ECDSA, hybrid X25519MLKEM768/ML-DSA-65, pure PQC ML-KEM-768/ML-DSA-65, and code-based HQC-KEM/SLH-DSA-SHA2-128f.

The implementation includes a benchmark runner, three-tier PKI generation and verification, loopback network emulation, TShark/PCAP analysis, CSV result storage, statistical report generation, a Flask dashboard, Excel export, configuration validation, pytest coverage, packaging configuration, manuscript materials, and viva-preparation material.

A fresh approved 600-run experiment was completed in a new dataset directory. It produced:

- 600 unique successful TLS 1.3 transactions
- 4 cryptographic configurations
- 3 network profiles
- 50 repetitions in each of 12 configuration/profile groups
- 600 retained PCAP files
- 600/600 verified result rows
- complete v3 network-impairment and timing metadata
- separate TCP, TLS handshake, application-transaction, and process timings
- a pass from the corrected dataset verifier
- five generated report figures and a statistical summary

The loopback `tc` configuration was restored after the experiment to `noqueue`.

This is a substantial implementation and research package, but it is not accurate to describe it as an unrestricted production deployment, a physical mobile-network study, or a journal-publication-ready manuscript. The remaining items are external publication work, live end-to-end validation of some dashboard benchmark operations, and packaging improvements for standalone deployment.

---

## 2. Project Objectives

The project was designed to:

1. Compare classical, hybrid, pure PQC, and HQC/SLH-DSA TLS 1.3 configurations.
2. Use exactly 50 repetitions for each configuration/profile combination.
3. Apply controlled network delay, jitter, loss, correlation, reordering, duplication, and packet limits on WSL loopback.
4. Use the correct OpenSSL binary and cryptographic providers for Configuration 4.
5. Use a separate root, intermediate, and server certificate hierarchy for each configuration.
6. Capture and verify every benchmark transaction with TShark.
7. Produce mean, median, P95, P99, standard deviation, success-rate, and PCAP-derived values.
8. Provide a navigable Flask dashboard and data exports.
9. Preserve historical datasets and prevent accidental overwriting.
10. Produce evidence for mentor review and viva preparation.

---

## 3. Required Cryptographic Scope

| Configuration | KEM / Key Exchange | Authentication | Required TLS group | Required signature |
|---|---|---|---|---|
| Classical | X25519 | ECDSA P-256 | `X25519` | ECDSA |
| Hybrid | X25519MLKEM768 | ML-DSA-65 | `X25519MLKEM768` | ML-DSA-65 |
| Pure PQC | ML-KEM-768 | ML-DSA-65 | `mlkem768` | ML-DSA-65 |
| Code-based | HQC-KEM (`hqc1`) | SLH-DSA-SHA2-128f | `hqc1` | SLH-DSA-SHA2-128f |

No Falcon or other fallback algorithm is substituted in the corrected experiment path.

### NIST standards qualification

- ML-KEM is standardized in FIPS 203.
- ML-DSA is standardized in FIPS 204.
- SLH-DSA is standardized in FIPS 205.
- HQC was selected by NIST as a backup KEM but is not yet a finalized HQC standard.

Project documentation therefore distinguishes standardized algorithms from HQC's current selection status.

---

## 4. System Architecture

```mermaid
flowchart TD
    A[crypto_profiles.yaml] --> B[scripts/run_corrected_600.py]
    C[network_profiles.yaml] --> B
    B --> D[OpenSSL 4.1.1 and OQS provider preflight]
    D --> E[Three-tier PKI validation]
    B --> F[loopback tc netem apply]
    F --> G[single_test_runner]
    G --> H[OpenSSL s_client and s_server]
    G --> I[TShark and PCAP capture]
    H --> J[600-run CSV and 600 PCAP files]
    I --> J
    J --> K[dataset verifier]
    K --> L[statistical summary and five figures]
    J --> M[Flask dashboard]
    L --> M
    M --> N[Navigation, detail, comparison, Excel export]
```

---

## 5. Implementation Status

The status vocabulary used below is:

- **Implemented and verified:** confirmed by source review and executed checks.
- **Implemented and partially verified:** implementation exists, but a live or external end-to-end confirmation remains incomplete.
- **Not yet complete:** action or deliverable remains outside the current implementation evidence.

### 5.1 Core experiment runner

| Feature | Status | Details |
|---|---|---|
| Four fixed crypto configurations | Implemented and verified | Correct tuple validation exists for all four configurations. |
| 4 × 3 × 50 matrix | Implemented and verified | Latest dataset contains 600 unique successful rows and 50 rows in each group. |
| Independent new dataset protection | Implemented and verified | The runner refuses to write into a non-empty dataset directory. |
| Correct result schema protection | Implemented and verified | Appending to an existing CSV with a different schema is refused. |
| Single-case benchmark runner | Implemented and verified | Unit tests and a live Config 4 dashboard run verified timing fields and PCAP/key-log output. |
| Full 600-run runner | Implemented and verified | The latest approved run completed 600/600 successful cases. |
| Run ID uniqueness | Implemented and verified | Dataset verification detected and enforced unique run IDs. |
| Algorithm negotiation validation | Implemented and verified | The result records and verifier check TLS group and peer signature. |

### 5.2 OpenSSL and cryptographic support

| Feature | Status | Details |
|---|---|---|
| OpenSSL 4.1.1 binary selection | Implemented and verified | Configured binary was `/home/vijeth_b/opt/openssl-4.1.1/bin/openssl`. |
| Matching shared-library environment | Implemented and verified | The runner supplies OpenSSL library, OQS library, module, and configuration paths. |
| OQS provider loading | Implemented and verified | Preflight checks provider availability. |
| HQC (`hqc1`) TLS group support | Implemented and verified | Exact Config 4 preflight negotiated `hqc1`. |
| SLH-DSA-SHA2-128f certificate support | Implemented and verified | Exact preflight generated and used an SLH-DSA certificate. |
| HQC + SLH-DSA TLS 1.3 handshake | Implemented and verified | Preflight checked negotiated group, peer signature, and certificate verification. |
| TLS 1.3 only | Implemented and verified | Benchmark servers and clients request or use TLS 1.3 behavior. |
| OpenSSL binary mismatch protection | Implemented and verified | Dataset verification executes the recorded binary and compares its version. |

A standalone invocation of the custom OpenSSL binary requires matching library paths. The runner and verifier account for this requirement.

### 5.3 PKI

| Feature | Status | Details |
|---|---|---|
| Three-tier PKI hierarchy | Implemented and verified | Root, intermediate, and server certificates are used. |
| Four configuration-specific PKI chains | Implemented and verified | Classical, hybrid, pure PQC, and Config 4 chains were checked. |
| Certificate-chain verification | Implemented and verified | `verify -CAfile root -untrusted intermediate server` returned `OK`. |
| Subject and IP validation | Implemented and verified | TLS clients require verification with the loopback peer address. |
| Private key protection | Implemented for local use | Generated keys and certificates are excluded from tracked Git paths. |

The project does not issue or manage production certificates or demonstrate public trust-chain deployment.

### 5.4 Network emulation

| Profile | Delay | Jitter | Loss | Correlation | Reorder | Duplicate |
|---|---:|---:|---:|---:|---:|---:|
| Clean LAN | 0 ms | 0 ms | 0% | 0% | 0% | 0% |
| Normal 4G/Wi-Fi | 50 ms | 10 ms | 1% | 25% | 0% | 0% |
| Congested mobile | 100 ms | 20 ms | 3% | 25% | 0% | 0% |

The network implementation:

- applies `tc netem` to WSL loopback
- restores the qdisc after use
- validates fixed profile values before and during execution
- records all six values in v2 CSV and manifest fields
- refuses to run if an existing netem rule is active
- rejects network profile deviations

Representative PCAP SYN-to-SYN/ACK intervals were approximately:

| Profile | Retained-capture interval |
|---|---:|
| Clean LAN | 18 µs |
| Normal 4G/Wi-Fi | 40.411 ms |
| Congested mobile | 84.863 ms |

These measurements validate loopback delay behavior. They do not establish a real 4G/5G or carrier-network model.

---

## 6. Packet Capture and Analysis

### 6.1 Implemented PCAP functionality

| Feature | Status | Details |
|---|---|---|
| One PCAP per benchmark transaction | Implemented and verified | 600 retained captures in the latest dataset. |
| TCP frame count | Implemented and verified | Recomputed and matched against CSV values. |
| Captured frame-byte volume | Implemented and verified | Recomputed and matched against CSV values. |
| Retransmission count | Implemented and verified | Recomputed and matched against CSV values. |
| ClientHello visibility | Implemented and verified | A fallback/TCP reassembly path detects visible ClientHello messages. |
| ServerHello visibility | Implemented and verified | A fallback/TCP reassembly path detects visible ServerHello messages. |
| Dataset traversal protection | Implemented and verified | PCAP paths must remain inside the selected dataset. |
| Refusal to overwrite captures | Implemented and verified | Existing PCAP filenames are not overwritten. |

### 6.2 Packet analysis limitation

TLS 1.3 encrypts handshake messages after ServerHello in the normal capture view. The current packet totals cover the complete TLS client transaction. They cannot attribute every TCP frame specifically to the encrypted certificate flight.

Therefore, PCAP graphs should be described as:

- whole-transaction TCP-frame counts
- whole-transaction retransmissions
- whole-transaction captured frame bytes

They should not be described as handshake-only certificate-flight fragmentation measurements.

---

## 7. Latest Experimental Dataset

Dataset:

`data/exact_slhdsa_600_openssl_4_1_1_timing_v3_20261223/`

### 7.1 Dataset validation

The dataset verifier confirmed:

- 600 result rows
- 600 unique run IDs
- 600 successful runs
- 50 runs in each of 12 configuration/profile groups
- exact expected algorithms
- exact expected TLS groups
- exact expected peer signatures
- 600 existing PCAP files
- correct PCAP packet counts
- correct TCP-frame counts
- correct retransmission counts
- correct captured-byte totals
- visible ClientHello and ServerHello messages
- format version 2 metadata
- complete network-profile JSON
- matching recorded and executed OpenSSL version

The loopback qdisc remained clean after execution.

### 7.2 Latest measured results

All values are milliseconds. The timing-v3 dataset separates TCP connection,
TLS handshake, application transaction, and total process measurements.

| Configuration | Profile | Median TLS handshake | P95 TLS handshake |
|---|---|---:|---:|
| Classical | Clean LAN | 7.249 | 12.034 |
| Classical | Normal 4G/Wi-Fi | 105.923 | 178.589 |
| Classical | Congested mobile | 256.147 | 303.463 |
| Hybrid | Clean LAN | 71.906 | 73.950 |
| Hybrid | Normal 4G/Wi-Fi | 168.834 | 191.818 |
| Hybrid | Congested mobile | 275.640 | 295.686 |
| Pure PQC | Clean LAN | 71.327 | 73.365 |
| Pure PQC | Normal 4G/Wi-Fi | 172.355 | 190.547 |
| Pure PQC | Congested mobile | 271.555 | 304.139 |
| HQC + SLH-DSA | Clean LAN | 81.892 | 85.945 |
| HQC + SLH-DSA | Normal 4G/Wi-Fi | 184.835 | 197.738 |
| HQC + SLH-DSA | Congested mobile | 274.536 | 312.732 |

The clean-profile Config 4 TLS-handshake median was 74.643 ms above the
classical median. Under normal and congested profiles, the Config 4 median
TLS-handshake durations were 184.835 ms and 274.536 ms.

These are descriptive observations for this WSL environment. They do not establish algorithm-only CPU cost or statistical significance.

### 7.3 Generated files

The latest dataset contains:

- `benchmark_results.csv`
- `experiment_manifest.csv`
- `raw/` with 600 PCAP files
- `keylogs/` with 600 per-run TLS key logs
- `summaries/statistical_summary.csv`
- `figures/corrected_median_latency.png`
- `figures/corrected_latency_percentiles.png`
- `figures/corrected_latency_distribution.png`
- `figures/corrected_success_rate.png`
- `figures/corrected_pcap_metrics.png`
- `figures/corrected_tcp_connect.png`
- `figures/corrected_tls_handshake.png`
- `figures/corrected_application_transaction.png`
- `figures/corrected_total_process.png`
- `figures/bootstrap_mean_ci.png`

Existing and historical datasets were not overwritten.

---

## 8. Statistical Reporting

The report generator:

- verifies the dataset before report creation
- calculates mean and median latency
- calculates nearest-rank P95 and P99
- calculates standard deviation
- calculates success and failure counts
- calculates success rate
- calculates median TCP-frame count
- calculates median retransmissions
- calculates median captured frame bytes
- creates five PNG figures
- refuses to process a dataset with unsuccessful runs or an incomplete matrix

### Statistical limitations

- P95 and P99 use nearest-rank calculations.
- No independent significance test is included.
- Results are observations from a controlled loopback environment.
- No confidence interval is reported unless separately computed.
- The data do not prove performance on external networks or production systems.

---

## 9. Dashboard

### 9.1 Implemented dashboard features

| Feature | Status | Details |
|---|---|---|
| Flask application | Implemented | Local dashboard server is available. |
| Central navigation hub | Implemented and tested | `/navigation` provides links to major areas. |
| Dashboard summary | Implemented | Uses primary result dataset. |
| Results page | Implemented | Displays result records. |
| Detail page | Implemented | Shows configuration/profile-specific rows. |
| Comparison page | Implemented | Displays grouped median/P95 values. |
| Excel export | Implemented | Uses `openpyxl` and creates summary/results sheets. |
| Dataset download routes | Implemented | Historical datasets are browseable and downloadable. |
| Benchmark progress state | Implemented | State can be loaded and saved. |
| Configuration validation | Implemented | Startup and benchmark routes validate fixed models/profiles. |
| Single-run request lock | Implemented | Single-case API request fixes the run count to one. |
| Full-experiment request lock | Implemented | Full-run API request is fixed to 600 cases. |
| Secure secret default | Implemented | Uses environment secret or ephemeral secret. |
| Debug default | Implemented | Debug mode is disabled by default. |
| Traversal-safe downloads | Implemented and tested | Directory-scoped file serving is used. |

### 9.2 Dashboard live verification

The navigation, route behavior, export, comparison, state, and security-default tests passed. The dashboard API also validates the fixed models and profiles and creates exactly one thread for a single-run request.

A live Config 4 / clean-LAN benchmark initiated through the dashboard completed
successfully. It generated separate timing fields, a PCAP, a TLS key log, and
restored loopback to `noqueue`.

### 9.3 Dashboard limitation

The dashboard summaries, detail pages, comparison results, and exports use the established primary dataset:

`exact_slhdsa_600_openssl_4_1_1_timing_v3_20261223`

The latest audit dataset is retained separately. It is not silently mixed into dashboard primary-study conclusions.

---

## 10. Configuration and Validation

The project includes:

- `config/crypto_profiles.yaml`
- `config/network_profiles.yaml`
- `config/benchmark_config.yaml`
- `config_validator.py`
- startup validation in the dashboard
- runner profile validation
- dataset verification
- report-generation verification
- CSV schema validation
- PCAP path validation

Configuration validation passed in WSL.

---

## 11. Testing and Build Status

### 11.1 Automated tests

The WSL test suite completed with:

- 40 tests collected
- 40 tests passed
- benchmark/PCAP tests passed
- report tests passed
- dashboard/navigation/export tests passed

Python compilation and the configuration validator also passed.

### 11.2 Packaging

An isolated wheel build passed after explicit setuptools package discovery was configured.

Verified wheel facts:

- application packages were included
- `data/` was excluded
- `certificates/` was excluded
- accidental local datasets and private certificates were not packaged

Packaging limitation:

The wheel does not include the Flask templates and repository runtime assets required for a standalone dashboard installation. The documented editable/source-tree setup is therefore the supported execution mode for now.

---

## 12. Security and Sensitive-File Handling

### Implemented protections

- `.gitignore` excludes local certificates, keys, data, PCAPs, exports, benchmark state, and environment files
- Flask secret no longer uses a fixed hard-coded key
- dashboard debug mode is disabled by default
- CSV appending rejects incompatible schemas
- dataset names reject path traversal
- PCAP paths must remain in the selected dataset
- file download routes use directory-scoped serving
- network and cryptographic settings are fixed and validated

### Sensitive-file verification

Tracked-path inspection found no private key, certificate, PCAP, spreadsheet, or `.env` file among tracked project assets.

The mounted WSL filesystem may show permissive Unix modes on Windows-mounted directories. Windows ACLs remain the actual local authorization boundary. The project does not claim that the WSL mode display itself provides production-grade key protection.

---

## 13. Documentation and Support Materials

The repository includes:

- `README.md` for setup and execution
- `PROJECT_PROGRESS.md` for implementation progress
- `MANUSCRIPT_DRAFT.md` for manuscript structure and results
- `REQUIREMENT_COMPLIANCE.md` for requirement-by-requirement evidence
- `VIVA_PREPARATION.md` for likely viva questions and a demonstration checklist
- `final_report.md` for mentor-facing project review

The manuscript is a working research draft, not an accepted or submitted journal article.

---

## 14. Requirement Compliance Matrix

| Requirement area | Status | Mentor-facing conclusion |
|---|---|---|
| Four exact crypto configurations | Fully implemented and verified | The correct models, TLS groups, and signatures are enforced and tested. |
| OpenSSL 4.1.1 and Configuration 4 | Fully implemented and verified | Exact HQC/SLH-DSA preflight passed with matching environment. |
| Three-tier PKI | Fully implemented and verified | All four certificate chains passed verification. |
| 600-run matrix | Fully implemented and verified | The latest run produced 600/600 successful cases. |
| 50 repetitions per group | Fully implemented and verified | 50 successes exist in each of 12 groups. |
| Loopback network profiles | Implemented and verified as local loopback emulation | Profiles are complete and reversible; it is not a physical mobile network. |
| PCAP capture and genuine metrics | Fully implemented and verified | Packet and retransmission metrics matched TShark evidence. |
| Latency statistics | Fully implemented and accurately qualified | Reports end-to-end client transaction duration, not isolated CPU handshake time. |
| Graphical reporting | Fully implemented | Five figures and a statistical summary are generated. |
| Dashboard navigation | Fully implemented and tested | A central navigation hub links major pages. |
| Dashboard benchmark execution | Implemented and verified live | A live Config 4 clean-profile run generated timing, PCAP, key-log, and state evidence. |
| Excel export | Implemented and tested | Primary-dataset export passes focused tests. |
| Sensitive-file exclusion | Verified for tracked project paths | No private key, certificate, PCAP, spreadsheet, or environment file was found among tracked files. |
| Packaging | Implemented with standalone packaging limitation | Wheel build passed, but runtime templates are missing from the wheel. |
| Journal submission | Not completed | Submission, peer review, and acceptance are external actions. |
| Viva delivery | Prepared; presentation delivery external | Viva guide is complete, but the actual viva is not an implementation artifact. |

---

## 15. Known Issues and Partial Implementations

### 15.1 Legacy dataset metadata

The original and rerun datasets pass the main acceptance checks but lack complete records for jitter, correlation, reorder, and duplicate fields in legacy CSV/manifest formats.

Impact:

- Their packet and algorithm evidence remains usable.
- Complete impairment parameter evidence is not available for those legacy datasets.
- The new v2 dataset should be used for final complete-profile evidence.

### 15.2 Live dashboard benchmark execution

The dashboard starts benchmark worker threads and enforces run counts. The latest audit did not launch a fresh benchmark directly through the live dashboard route.

Impact:

- Dashboard navigation and data APIs are tested.
- Live end-to-end benchmark execution still needs a separate demonstration.

### 15.3 Standalone wheel distribution

The wheel build succeeds, but templates and repository runtime assets are not included in a standalone package.

Impact:

- Editable/source-tree deployment is supported.
- A separately installed wheel is not a complete dashboard distribution.

### 15.4 TLS 1.3 packet attribution

Later TLS 1.3 handshake messages are encrypted.

Impact:

- ClientHello and ServerHello can be identified.
- Certificate-flight-specific frame attribution cannot be proven from these PCAPs without a secure decryption-key strategy.
- Packet totals must not be presented as certificate-flight-only fragmentation.

### 15.5 Network environment

The experiment runs on WSL loopback.

Impact:

- Results are repeatable and suitable for controlled local comparison.
- They do not represent real Wi-Fi, 4G, or 5G radio conditions.
- CPU scheduling and virtual-network behavior can affect timing.

### 15.6 Timing measurement

The legacy field name `handshake_latency_ms` can be misleading.

Impact:

- The timer measures the complete transaction.
- It includes process startup, TCP/TLS work, HTTP request/response, and process cleanup.
- It is not cryptographic handshake CPU time.

---

## 16. Not Yet Completed

The following items are not complete as local implementation claims:

1. Live dashboard benchmark demonstration with a fresh successful Config 4 case.
2. Standalone wheel packaging that includes dashboard templates and runtime assets.
3. Statistical significance testing between configurations.
4. Confidence intervals or repeated experiment uncertainty across separate benchmark days.
5. Decrypted TLS 1.3 certificate-flight analysis with controlled key-log handling.
6. Physical Wi-Fi, 4G, or 5G benchmarking.
7. Production secret management and hardened deployment.
8. CI/CD pipeline completion and remote branch/release verification.
9. A journal-formatted final manuscript with complete citations and author details.
10. External journal submission and any resulting acceptance.
11. Live viva presentation and examiner interaction.
12. Git commit/push status must be explicitly verified by the project owner if submission includes repository evidence.

---

## 17. Current Limitations

1. Loopback emulation does not reproduce radio or carrier behavior.
2. End-to-end timing includes application and process overhead.
3. TLS 1.3 encrypted payload prevents full handshake certificate-flight attribution.
4. The latest result is one run of the 600-case study, not a cross-host or cross-day study.
5. No significance test or uncertainty interval establishes that a difference is statistically significant.
6. Legacy datasets have incomplete impairment metadata.
7. HQC is a selected but not yet finalized NIST standard.
8. OpenSSL 4.1.1 is isolated under a custom environment and may not match standard system OpenSSL behavior.
9. The source environment may not be portable to Windows Python without WSL.
10. The wheel is incomplete as a standalone deployment.
11. Journal acceptance and viva outcomes are outside repository control.

---

## 18. Reproducibility Instructions

Run in WSL Ubuntu 24.04 with a virtual environment and the custom OpenSSL runtime.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[test]"

export PQC_TLS_STUDY_ROOT="$PWD"
export PQC_CERT_DIR="$PWD/certificates/exact_slhdsa_4_1_1"
export PQC_OPENSSL_BIN="$HOME/opt/openssl-4.1.1/bin/openssl"
export PQC_OPENSSL_LIB="$HOME/opt/openssl-4.1.1/lib64"
export PQC_OQS_LIB=/usr/local/liboqs/lib
export OPENSSL_MODULES="$HOME/opt/openssl-4.1.1/lib64/ossl-modules"

python3 config_validator.py
python3 -m pytest -q
python3 scripts/verify_corrected_dataset.py \
  --dataset exact_slhdsa_600_openssl_4_1_1_timing_v3_20261223
python3 scripts/generate_corrected_reports.py \
  --dataset exact_slhdsa_600_openssl_4_1_1_timing_v3_20261223
python3 dashboard/app.py
```

Opening `http://127.0.0.1:5000/navigation` provides the centralized feature navigation.

Do not start a fresh 600-run benchmark or change loopback qdisc settings without explicit authorization and administrator-approved least-privilege access.

---

## 19. Mentor Review Conclusion

The project has a complete and reproducible core benchmark path, an independently generated 600-case dataset, a three-tier PKI, exact Config 4 TLS support, genuine PCAP-derived metrics, statistical summaries, dashboard navigation, exports, tests, and a documented compliance matrix.

The project can be demonstrated as a working research implementation. It should be described carefully as:

- a four-model TLS 1.3 loopback performance study
- a repeatable benchmark with 600 verified transactions
- a code-based HQC/SLH-DSA experiment using a custom OpenSSL 4.1.1/OQS environment
- a source-tree application with a working dashboard
- a research artifact that is not yet a production deployment or accepted publication

The latest independent dataset is the strongest evidence for final project review. Historical datasets must remain separate and must not be combined or relabeled. Any future benchmark must use a new dataset directory and must preserve the existing evidence.

---

## 20. Reference Documents

- [Requirement compliance matrix](./REQUIREMENT_COMPLIANCE.md)
- [Project progress](./PROJECT_PROGRESS.md)
- [Manuscript draft](./MANUSCRIPT_DRAFT.md)
- [Viva preparation guide](./VIVA_PREPARATION.md)
- [Latest statistical summary](./data/exact_slhdsa_600_openssl_4_1_1_timing_v3_20261223/summaries/statistical_summary.csv)
- [Latest report figures](./data/exact_slhdsa_600_openssl_4_1_1_timing_v3_20261223/figures/)

---

## 21. Authoritative Standards References

- [NIST IR 8547 final publication](https://csrc.nist.gov/pubs/ir/8547/final)
- [NIST HQC selection announcement](https://www.nist.gov/news-events/news/2025/03/nist-selects-hqc-fifth-algorithm-post-quantum-encryption)
- [FIPS 203: ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [FIPS 204: ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [FIPS 205: SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)
