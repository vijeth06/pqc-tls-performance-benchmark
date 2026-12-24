# TLS 1.3 Performance Across Classical, Hybrid, and Post-Quantum Configurations Under Loopback Network Emulation

## Abstract

This study measures TLS 1.3 client transaction duration and captured TCP traffic
for four cryptographic configurations under three emulated network profiles.
The configurations are classical X25519/ECDSA P-256, hybrid
X25519MLKEM768/ML-DSA-65, pure ML-KEM-768/ML-DSA-65, and HQC-KEM
(`hqc1`)/SLH-DSA-SHA2-128f. An independent experiment produced 600 successful
cases (50 repetitions per configuration/profile pair) using OpenSSL 4.1.1 and
A three-tier certificate hierarchy. All cases retained a PCAP; an acceptance
check confirmed that each CSV packet metric matches fresh TShark analysis of
its corresponding capture. Median client transaction duration ranged from
7.249 to 81.892 ms for TLS handshake medians in the clean profile and from
256.147 to 275.640 ms in the congested profile. The measurements characterize this WSL loopback testbed;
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
generation. For TLS hello visibility, TShark is configured to reassemble
out-of-order TCP data on the benchmark listener port; this does not change the
separate packet-count and retransmission analysis.

The CSV field `handshake_latency_ms` is measured around the complete
`openssl s_client` invocation, which includes a simple HTTP request/response.
Accordingly, this paper calls it **TLS client transaction duration**; it is
not an isolated measurement of cryptographic handshake CPU time.

## 4. Results

Each cell below contains 50 successful runs. P95 uses the nearest-rank
definition.

| Configuration | Profile | Median client duration (ms) | P95 (ms) |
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

The five figures in the latest dataset's `figures/` directory summarize
latency distributions, percentiles, success rates, and PCAP-derived metrics.
Per-run values and captures remain available for inspection.

## 5. Discussion

The emulated delay/loss profiles increased transaction durations relative to
the clean profile. Config 4 had the highest measured median in all three
profiles in this run. These observations are descriptive; this experiment did
not perform significance testing and does not isolate algorithm-only CPU
costs.

## 6. Limitations and reproducibility

The network impairment ran on loopback inside WSL, not on a physical Wi-Fi,
4G, or 5G connection. The measured duration includes request/response work.
Results are specific to the stated OpenSSL/provider versions and testbed.
OpenSSL 3.5's SLH-DSA TLS-certificate limitation is avoided by using the
verified OpenSSL 4.1.1 build; older environments must not substitute a
different Config 4 model.

The complete latest dataset, manifest, PCAPs, statistical summary, and figures
are stored in `data/exact_slhdsa_600_openssl_4_1_1_timing_v3_20261223/`. Older
datasets remain preserved; their missing impairment metadata is documented in
`REQUIREMENT_COMPLIANCE.md`. Formal citations, author information,
target-journal formatting, and supervisor review should be completed before
any journal submission. No submission is claimed.
