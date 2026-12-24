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

A classical capture was created while a temporary key log was active. The
key log was removed after analysis and was never copied into repository files.

Observed decrypted analysis:

- Whole TCP packet count: 19
- Whole frame bytes: 11,101
- Whole TCP payload bytes: 9,831
- Whole retransmissions: 0
- Decrypted handshake packet count: 5
- Decrypted handshake frame bytes: 3,117
- Decrypted handshake TCP payload bytes: 2,787
- Decrypted handshake retransmissions: 0
- Certificate messages: 1
- Certificate message body bytes: 1,589

The result also identified:

- 1 ClientHello
- 1 ServerHello
- 1 EncryptedExtensions
- 1 Certificate
- 1 CertificateVerify
- 2 Finished
- 2 NewSessionTicket entries

The JSON evidence is at
`reports/timing/stage5-classical-analysis.json`.

## Limitations

- Key logs contain TLS traffic secrets and are excluded from Git.
- Existing historical PCAP datasets do not all have corresponding key logs.
- The encrypted certificate flight can only be specifically attributed when a
  matching key log is available and TShark decrypts it successfully.
- Whole-transaction metrics remain available even without key-log evidence.
- A key-log-only result must not be described as proof of every historical
  capture's handshake fragmentation.
