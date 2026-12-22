# Requirement Compliance Matrix

| Requirement | Status | Execution evidence |
|---|---|---|
| Classical X25519 + ECDSA P-256 | Verified | Real TLS 1.3 handshake with certificate verification; included in the independent 600-case run |
| Hybrid X25519MLKEM768 + ML-DSA-65 | Verified | Real TLS 1.3 handshake with certificate verification; included in the independent 600-case run |
| Pure ML-KEM-768 + ML-DSA-65 | Verified | Real TLS 1.3 handshake with certificate verification; included in the independent 600-case run |
| Config 4: HQC-KEM (`hqc1`) + SLH-DSA-SHA2-128f | Verified | 150/150 successful rows in the 600-case run; TLS group/signature recorded and checked for every row |
| Correct OpenSSL binary | Verified | `/home/vijeth_b/opt/openssl-4.1.1/bin/openssl`; recorded in the dashboard case CSV and experiment manifest |
| Three-tier PKI | Verified | Root, intermediate, and server chains for all four required configurations validated under `certificates/exact_slhdsa_4_1_1/` |
| Independent 600-case dataset | Verified | `data/exact_slhdsa_600_openssl_4_1_1/`: 600/600 successful rows, 600 unique run IDs, 50 in each of 12 groups, 600 PCAPs |
| Exact matrix and only required models | Enforced | Runner and dashboard reject extra configurations/profiles and verify each configured algorithm tuple; all network-profile delay, loss, jitter, correlation, reordering, and duplication values are checked |
| Loopback network emulation | Verified | All three configured profiles were used across the 600 cases on `lo`; a prior ping/TLS check measured applied delay, and after the full run `tc qdisc show dev lo` reported `noqueue` |
| Genuine PCAP-derived metrics | Verified | TShark packet counts, TCP segments, retransmissions, and byte totals match every CSV row; `figures/corrected_pcap_metrics.png` is generated from those verified fields |
| Latency definition | Documented | `handshake_latency_ms` is measured around the complete `s_client` invocation, including the test HTTP request/response; it is not handshake-only CPU time |
| Dashboard single-case execution | Verified | Live Config 4 / clean-LAN request completed 1/1 successfully in a unique dashboard dataset |
| Dashboard full experiment | Implemented and tested | API test asserts the full matrix is fixed at 600 cases; runtime executes selected profile/configuration combinations and restores netem |
| Statistical summary and figures | Verified | Summary, latency plot, and PCAP-metrics plot generated under the new dataset after verification |
| Automated tests | Passed | `python3 -m pytest -q`: 19 passed |
| SCI journal submission | External action | Manuscript preparation is local; journal submission and receipt are not claimed |

## Dataset acceptance gate

The acceptance gate passed. It required 600 unique successful rows, exactly 50
rows per configuration/profile pair, the expected TLS group and signature for
every row, OpenSSL 4.1 evidence, and packet counts, TCP segments,
retransmissions, and byte totals matching the referenced PCAPs. Report
generation invokes the verifier before writing summaries or figures.

OpenSSL 3.5's SLH-DSA TLS certificate limitation is superseded by the verified
OpenSSL 4.1.1 setup; no Falcon or other fallback is used for Config 4.
