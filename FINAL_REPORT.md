# Final Report — PQC TLS 1.3 Performance Study

**Dataset:** `data/exact_slhdsa_600_openssl_4_1_1/`  
**Execution date:** 2026-12-21  
**Status:** 600/600 successful; dataset and every PCAP passed verification

## Executive summary

The independent 4-configuration × 3-network-profile × 50-repetition experiment
completed with 600 successful TLS 1.3 handshakes. It used the exact requested
models, including HQC-KEM (`hqc1`) with SLH-DSA-SHA2-128f, and did not substitute
Falcon or any other algorithm. The fresh dataset is separate from historical
and fallback results.

The benchmark used OpenSSL 4.1.1 at
`/home/vijeth_b/opt/openssl-4.1.1/bin/openssl`, loopback network emulation, and
one retained PCAP per handshake. The verifier confirmed 600 unique run IDs,
50 successful cases in each of the 12 configuration/profile groups, the
expected TLS group and signature for every run, and equality of all CSV packet
metrics with TShark analysis of the corresponding PCAP.

## Configurations

| Configuration | Key exchange | Authentication |
|---|---|---|
| Classical | X25519 | ECDSA P-256 |
| Hybrid | X25519MLKEM768 | ML-DSA-65 |
| Pure PQC | ML-KEM-768 | ML-DSA-65 |
| Code-based | HQC-KEM (`hqc1`) | SLH-DSA-SHA2-128f |

## Experimental method

- 50 repetitions per configuration and network profile.
- Profiles were configured on WSL loopback (`lo`): clean LAN (0 ms, 0% loss),
  normal 4G/Wi-Fi (50 ms delay, 10 ms jitter, 25% correlation, 1% loss), and
  congested mobile (100 ms delay, 20 ms jitter, 25% correlation, 3% loss).
- TLS 1.3 certificate verification was required. The runner checked the
  negotiated group and peer signature before marking a case successful.
- TShark analyzed every PCAP for TCP packet count, segments, retransmissions,
  and captured frame bytes. Report graphs are based on these verified metrics.
- The result field is named `handshake_latency_ms`, but its timer surrounds the
  complete `openssl s_client` invocation, including the simple HTTP request and
  response. Treat it as end-to-end TLS client transaction duration, not
  handshake-only CPU time.
- P95 and P99 use the nearest-rank method. Results are descriptive; no
  significance test or claim about a physical cellular network is made.

## Measured TLS client transaction duration

All values are milliseconds. Each group contains 50 successful handshakes.

| Configuration | Profile | Median | Mean | P95 | P99 |
|---|---|---:|---:|---:|---:|
| Classical | Clean LAN | 19.140 | 19.809 | 25.600 | 32.401 |
| Classical | Normal 4G/Wi-Fi | 331.598 | 330.758 | 347.820 | 351.987 |
| Classical | Congested mobile | 629.649 | 634.001 | 684.452 | 704.410 |
| Hybrid | Clean LAN | 19.826 | 21.301 | 26.895 | 32.464 |
| Hybrid | Normal 4G/Wi-Fi | 342.149 | 340.928 | 360.630 | 364.602 |
| Hybrid | Congested mobile | 657.668 | 654.374 | 686.642 | 691.477 |
| Pure PQC | Clean LAN | 19.599 | 19.962 | 24.291 | 28.333 |
| Pure PQC | Normal 4G/Wi-Fi | 336.377 | 336.048 | 355.505 | 359.794 |
| Pure PQC | Congested mobile | 654.083 | 654.608 | 690.287 | 727.100 |
| HQC + SLH-DSA | Clean LAN | 26.355 | 31.602 | 84.639 | 116.159 |
| HQC + SLH-DSA | Normal 4G/Wi-Fi | 347.564 | 348.112 | 363.528 | 368.358 |
| HQC + SLH-DSA | Congested mobile | 661.607 | 659.425 | 698.247 | 703.040 |

The clean-LAN Config 4 median was 7.215 ms above the classical median in this
testbed. Under the two emulated impairment profiles, the measured medians were
347.564 ms and 661.607 ms, respectively. These are measurements of this WSL
loopback setup, not general deployment guarantees.

## Packet evidence and generated reports

- `benchmark_results.csv`: 600 result rows with unique IDs.
- `experiment_manifest.csv`: OpenSSL binary/version, interface, host, and
  certificate directory used.
- `raw/`: 600 per-run PCAP files.
- `summaries/statistical_summary.csv`: 12 configuration/profile summaries,
  including median packet segments, retransmissions, and captured bytes.
- `figures/corrected_median_latency.png`: latency comparison.
- `figures/corrected_pcap_metrics.png`: PCAP-derived TCP segment,
  retransmission, and captured-byte comparison.

The median retransmission count was zero in each group. This does not imply
that every individual PCAP had zero retransmissions; the per-run CSV and PCAPs
remain available for inspection.

## Execution and compliance evidence

| Check | Result |
|---|---|
| OpenSSL/provider preflight | Passed; exact HQC + SLH-DSA TLS 1.3 handshake with certificate verification |
| 600-case runner | Completed 600/600 with no failed cases |
| Matrix | 50/50 successful cases for each of 12 groups |
| PCAP verification | Passed for all 600 captures; CSV counts and byte totals matched TShark |
| Loopback cleanup | `tc qdisc show dev lo` returned `noqueue` after the experiment |
| Dashboard | Live selected Config 4 / clean-LAN case completed 1/1; its packet metrics matched its PCAP |
| Configuration validator | Passed |
| Tests | `python3 -m pytest -q`: 19 passed |

The complete requirement-by-requirement matrix is in
[`REQUIREMENT_COMPLIANCE.md`](./REQUIREMENT_COMPLIANCE.md).

## Limitations and remaining external work

1. Network impairment was applied to WSL loopback. It does not reproduce an
   external carrier network, radio link, or remote path.
2. The Config 4 TLS result depends on the isolated OpenSSL 4.1.1 runtime;
   OpenSSL 3.5's SLH-DSA TLS certificate limitation remains relevant to older
   environments.
3. This report and the manuscript draft are research materials, not journal
   acceptance. Actual SCI journal submission and its receipt require an
   external submission and are not claimed.
4. Historical and fallback datasets remain unchanged and are not included in
   any reported statistic above.

