# Timing and Packet-Analysis Validation

**Validation date:** 2026-12-23

## Timing harness

The project now contains a custom C timing client built against the custom
OpenSSL 4.1.1 headers and libraries. It measures four separate boundaries:

1. TCP connect time from `connect()` start to successful return.
2. TLS handshake time from before `SSL_connect()` to successful return.
3. Application transaction time from before `SSL_write()` to TLS response EOF.
4. Total process time from client entry to final measurement.

The C client validates the certificate chain and peer IP identity. It records
the negotiated TLS version, cipher suite, TLS group, and peer-certificate
signature algorithm. It also supports per-run TLS key logging in mode `0600`.

## Controlled smoke evidence

Five successful runs were executed for each of the four configurations. The
recorded JSON lines are preserved at `reports/timing/tls_timing_smoke_results.jsonl`.

Median values from the final smoke:

| Configuration | TCP connect | TLS handshake | Application transaction |
|---|---:|---:|---:|
| Classical | 0.147390 ms | 2.335852 ms | 0.579241 ms |
| Hybrid | 0.157850 ms | 2.940425 ms | 0.642411 ms |
| Pure PQC | 0.157089 ms | 2.950937 ms | 0.615133 ms |
| HQC + SLH-DSA | 0.138854 ms | 13.557051 ms | 0.573899 ms |

All five runs in all four configurations negotiated TLS 1.3 and the intended
TLS group. Config 4 negotiated `hqc1` and a peer-certificate signature of
`id-slh-dsa-sha2-128f`.

## Packet-analysis validation

Fresh independent clean-LAN smoke captures were analyzed with opt-in key logs
for all four configurations. These smoke captures are not part of or a
replacement for the retained 600-run datasets. Each capture decrypted
ClientHello, ServerHello, EncryptedExtensions, Certificate, CertificateVerify,
Finished, and NewSessionTicket messages.

| Configuration | Certificate body bytes | Certificate-list bytes | DER certificate bytes |
|---|---:|---:|---:|
| Classical | 933 | 929 | 919 |
| Hybrid | 11,175 | 11,171 | 11,161 |
| Pure PQC | 11,181 | 11,177 | 11,167 |
| HQC + SLH-DSA | 34,897 | 34,893 | 34,883 |

The corrected four-model output is at
`reports/timing/stage5-four-config-analysis.json`. The older
`stage5-classical-analysis.json` is retained as historical output, but its
`certificate_bytes` value is superseded because it did not isolate only
Certificate handshake lengths.

## Limitations

- Key logs contain TLS traffic secrets and are excluded from Git.
- Existing historical PCAP datasets do not all have corresponding key logs.
- The encrypted certificate flight can only be specifically attributed when a
  matching key log is available and TShark decrypts it successfully.
- Whole-transaction metrics remain available even without key-log evidence.
- A key-log-only result must not be described as proof of every historical
  capture's handshake fragmentation.
