# TLS 1.3 Performance Across Classical, Hybrid, and Post-Quantum Configurations Under Loopback Network Emulation

## Abstract

This study measures TLS 1.3 client transaction duration and captured TCP traffic
for four cryptographic configurations under three emulated network profiles.
The configurations are classical X25519/ECDSA P-256, hybrid
X25519MLKEM768/ML-DSA-65, pure ML-KEM-768/ML-DSA-65, and HQC-KEM
(`hqc1`)/SLH-DSA-SHA2-128f. An independent experiment produced 600 successful
cases (50 repetitions per configuration/profile pair) using OpenSSL 4.1.1 and
a three-tier certificate hierarchy. All cases retained a PCAP; an acceptance
check confirmed that each CSV packet metric matches fresh TShark analysis of
its corresponding capture. Median client transaction duration ranged from
19.140 to 26.355 ms in the clean profile and from 629.649 to 661.607 ms in the
congested profile. The measurements characterize this WSL loopback testbed;
they are not estimates of remote carrier-network performance.

## 1. Introduction

Post-quantum TLS deployments introduce changes to key exchange, authentication,
certificate chains, and transmitted data. This work compares measured TLS 1.3
traffic and client transaction duration for four specifically selected models.
The focus is on system-level behavior under repeatable impairment profiles,
not on cryptographic security proofs or a claim that loopback emulates a
physical mobile network.

## 2. Testbed and configurations

Experiments ran in WSL Ubuntu 24.04 with OpenSSL 4.1.1, liboqs, and
oqs-provider. The active executable was
`/home/vijeth_b/opt/openssl-4.1.1/bin/openssl`. A three-tier root,
intermediate, and server PKI was generated separately for each configuration.
TLS 1.3 certificate verification was required.

| Model | Key exchange | Authentication |
|---|---|---|
| Classical | X25519 | ECDSA P-256 |
| Hybrid | X25519MLKEM768 | ML-DSA-65 |
| Pure PQC | ML-KEM-768 | ML-DSA-65 |
| Code-based | HQC-KEM (`hqc1`) | SLH-DSA-SHA2-128f |

No alternative algorithm was substituted for any row.

## 3. Experimental design

The design contains 4 configurations × 3 profiles × 50 repetitions. All
profiles used Linux `tc netem` on the WSL loopback interface:

| Profile | Added delay | Jitter | Random loss |
|---|---:|---:|---:|
| Clean LAN | 0 ms | 0 ms | 0% |
| Normal 4G/Wi-Fi | 50 ms | 10 ms | 1% |
| Congested mobile | 100 ms | 20 ms | 3% |

The runner records the negotiated TLS group and peer signature and marks a run
successful only when the TLS client exits successfully and certificate
verification reports `OK`. TShark analyzes the retained PCAP for TCP frame
count, TCP segments, retransmissions, and captured frame bytes. The dataset
verifier checks all 600 CSV rows against their PCAP analyses before report
generation.

The CSV field `handshake_latency_ms` is measured around the complete
`openssl s_client` invocation, which includes a simple HTTP request/response.
Accordingly, this paper calls it **TLS client transaction duration**; it is
not an isolated measurement of cryptographic handshake CPU time.

## 4. Results

Each cell below contains 50 successful runs. P95 uses the nearest-rank
definition.

| Configuration | Profile | Median client duration (ms) | P95 (ms) |
|---|---|---:|---:|
| Classical | Clean LAN | 19.140 | 25.600 |
| Classical | Normal 4G/Wi-Fi | 331.598 | 347.820 |
| Classical | Congested mobile | 629.649 | 684.452 |
| Hybrid | Clean LAN | 19.826 | 26.895 |
| Hybrid | Normal 4G/Wi-Fi | 342.149 | 360.630 |
| Hybrid | Congested mobile | 657.668 | 686.642 |
| Pure PQC | Clean LAN | 19.599 | 24.291 |
| Pure PQC | Normal 4G/Wi-Fi | 336.377 | 355.505 |
| Pure PQC | Congested mobile | 654.083 | 690.287 |
| HQC + SLH-DSA | Clean LAN | 26.355 | 84.639 |
| HQC + SLH-DSA | Normal 4G/Wi-Fi | 347.564 | 363.528 |
| HQC + SLH-DSA | Congested mobile | 661.607 | 698.247 |

The figures `figures/corrected_median_latency.png` and
`figures/corrected_pcap_metrics.png` in the dataset directory summarize
latency and PCAP-derived packet metrics. Median retransmissions were zero in
each group; per-run values and captures remain available for deeper analysis.

## 5. Discussion

The emulated delay/loss profiles increased transaction durations relative to
the clean profile. Under clean conditions, Config 4 had the highest measured
median and a wider upper tail than the other configurations. Under the
impaired profiles, the configuration medians were closer relative to the
added network delays. These observations are descriptive; this experiment did
not perform significance testing and does not isolate algorithm-only CPU
costs.

## 6. Limitations and reproducibility

The network impairment ran on loopback inside WSL, not on a physical Wi-Fi,
4G, or 5G connection. The measured duration includes request/response work.
Results are specific to the stated OpenSSL/provider versions and testbed.
OpenSSL 3.5's SLH-DSA TLS-certificate limitation is avoided by using the
verified OpenSSL 4.1.1 build; older environments must not substitute a
different Config 4 model.

The complete dataset, manifest, PCAPs, statistical summary, and figures are
stored in `data/exact_slhdsa_600_openssl_4_1_1/`. Its acceptance matrix is
documented in `REQUIREMENT_COMPLIANCE.md`. Formal citations, author
information, target-journal formatting, and supervisor review should be
completed before any journal submission. No submission is claimed.
