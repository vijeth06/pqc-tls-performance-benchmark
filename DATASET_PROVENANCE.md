# Dataset Provenance and Reconciliation

## Authoritative final research dataset

**Selected final dataset:** `data/exact_slhdsa_600_openssl_4_1_1_timing_v3_20261223/`

This dataset supersedes the earlier timing and transaction-only datasets for
final research conclusions because it contains:

- 600 unique successful result rows
- 50 repetitions in each of 12 configuration/profile groups
- separate `tcp_connect_ms`, `tls_handshake_ms`,
  `application_transaction_ms`, and `total_process_ms`
- 600 retained PCAP files
- 600 per-run TLS key-log files
- complete v3 manifest and network-profile metadata
- the custom OpenSSL 4.1.1 and OQS provider environment

The primary historical dataset remains unchanged. It is not mixed with the
timing-v3 dataset.

## Dataset inventory

| Dataset | Type | Rows | Status | Metadata limitations |
|---|---|---:|---|---|
| `exact_slhdsa_600_openssl_4_1_1` | Historical corrected 600-run | 600 | 600 successful | Legacy schema; incomplete impairment metadata in the original manifest/CSV |
| `exact_slhdsa_600_openssl_4_1_1_rerun_20261222` | Independent historical rerun | 600 | 600 successful | Legacy schema; incomplete impairment metadata |
| `exact_slhdsa_600_openssl_4_1_1_audit_20261222` | Earlier audit 600-run | 600 | 600 successful | Complete v2 impairment metadata, but transaction-only timing |
| `exact_slhdsa_600_openssl_4_1_1_timing_v3_20261223` | **Authoritative timing-corrected 600-run** | 600 | 600 successful | Complete v3 metadata and separate timing fields |
| `dashboard_*` | Dashboard smoke/live execution | 1 or more | Mixed | Dataset-specific smoke evidence, not final-study rows |
| `smoke_*` | Development and smoke tests | Small | Mixed | Test-only evidence; must not be relabeled as final |
| `experimental_falcon_600` | Historical fallback experiment | 600 | 600 successful | Not an allowed corrected result; Falcon is not included in final four-model claims |

## Schema reconciliation

- Legacy datasets use `handshake_latency_ms` for process/transaction time.
- Some legacy datasets omit jitter, correlation, reorder, and duplicate fields.
- V2 datasets record complete network-profile metadata but do not separate TLS
  handshake time from application/process time.
- V3 timing-corrected datasets add the four separate metrics and key-log paths.

Unavailable legacy metadata is recorded as unavailable or legacy-limited.
No value is inferred or backfilled into historical CSV or PCAP files.

## Dashboard behavior

The dashboard default dataset is now the timing-v3 dataset. Dataset selection
allows other datasets to be opened explicitly. Tables, plots, comparisons,
and Excel exports use the currently selected dataset and do not silently
combine datasets.

## Preservation rules

- Existing CSV files are never overwritten.
- Existing PCAP files are never overwritten.
- Existing key-log files are never overwritten.
- A new experiment requires a new dataset directory name.
- Interrupted experiments are allowed to contain partial rows and must remain
  visibly incomplete.
