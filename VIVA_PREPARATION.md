# Viva Preparation — PQC TLS 1.3 Performance Study

Use this as a factual defense guide alongside the live source and retained
results. Do not describe loopback as a real cellular network or the measured
duration as handshake-only latency.

## Project summary

This study compares four fixed TLS 1.3 configurations under three WSL loopback
impairment profiles. Each configuration/profile pair has 50 repetitions, for a
balanced 600-run dataset. The runner records TLS results and retains one PCAP
per run; the verifier checks each row against its capture before reports are
generated.

## Likely questions

### 1. What are the four configurations?

- Classical: X25519 + ECDSA
- Hybrid: X25519MLKEM768 + ML-DSA-65
- Pure PQC: ML-KEM-768 + ML-DSA-65
- Code-based: HQC (`hqc1`) + SLH-DSA-SHA2-128f

These are enforced by the corrected runner and verifier. No Falcon or other
fallback model is part of the corrected experiment.

### 2. Why was OpenSSL 4.1.1 used?

The required Configuration 4 TLS certificate-signature path needs the
SLH-DSA-capable OpenSSL build and OQS provider. The runner executes an exact
HQC + SLH-DSA TLS 1.3 preflight and records the binary and version. The custom
binary also needs its matching shared-library path, which the runner sets.

### 3. How is the certificate chain validated?

Each configuration has a root, intermediate, and server certificate. The
client verifies the server certificate against the root and intermediate
chain. The retained checks returned `OK` for all four configurations.

### 4. What do the network profiles represent?

They are controlled delay/loss profiles applied to WSL's loopback interface:
clean (0 ms/0%), normal (50 ms delay, 10 ms jitter, 1% loss), and congested
(100 ms delay, 20 ms jitter, 3% loss). They provide repeatable local impairment,
not a model of a physical radio, carrier, or remote route.

The retained captures show SYN-to-SYN/ACK intervals of about 18 microseconds,
40.411 ms, and 84.863 ms for representative clean, normal, and congested runs.
Older manifests do not record every configured jitter/correlation parameter,
so those historical values cannot independently prove every setting.

### 5. What does `handshake_latency_ms` measure?

Despite the legacy column name, the timer surrounds the complete
`openssl s_client` transaction, including the HTTP request and response. It is
reported as TLS client transaction duration, not isolated handshake time or
cryptographic CPU time.

### 6. How were the captures used?

TShark derives packet/frame counts, retransmissions, captured frame bytes, and
visible ClientHello/ServerHello messages. The verifier recomputes these from
all referenced PCAPs and compares them with the CSV. Where loopback packet
ordering obscures a hello, the hello-only dissection enables TCP out-of-order
reassembly on that configuration's listener port.

TLS 1.3 encrypts later handshake messages. The current TCP totals span the
whole transaction and cannot identify every frame belonging specifically to
the encrypted certificate flight.

### 7. Why 600 runs?

The design is 4 configurations × 3 profiles × 50 repetitions. This balances
the comparison groups and gives 50 observations for each reported summary.
The verifier enforces exactly 600 unique successful rows and 50 runs in each
of the 12 groups.

### 8. What are the main measured results?

In the latest timing-v3 dataset, clean-profile median TLS handshake durations
were 7.249 ms (classical), 71.906 ms (hybrid), 71.327 ms (pure PQC), and
81.892 ms (HQC + SLH-DSA). TCP connection and application transaction times
are reported separately. The report also includes mean, P95, P99, standard deviation,
success rate, and PCAP-derived metrics. These are descriptive measurements of
this testbed; no significance test or broad deployment claim is made.

### 9. How do you know the correct model and binary were used?

The corrected runner checks the exact configuration tuples and network
profiles before execution. The per-run records include negotiated TLS group
and signature; the verifier checks them against the expected configuration.
It also executes the OpenSSL binary recorded in the manifest and compares the
reported version.

### 10. What is HQC's standards status?

HQC was selected by NIST as a backup key-encapsulation mechanism. It is not
presented here as a finalized NIST standard. ML-KEM, ML-DSA, and SLH-DSA are
the standardized algorithms in this comparison.

### 11. What are the most important limitations?

- The network impairment is WSL loopback, not physical cellular networking.
- Client transaction duration includes application request/response work.
- TLS 1.3 encrypts most handshake messages after ServerHello.
- The two older datasets have legacy metadata gaps for some impairment
  parameters; the latest dataset records all six.
- The experiment does not isolate algorithm-only CPU cost or establish
  statistical significance.

### 12. What remains outside the completed local project?

The manuscript still needs final citations, author/journal formatting, and
supervisor review. Journal submission is an external action. The newly approved
600-run experiment completed in a separate dataset, and loopback was restored
to `noqueue`.

## Safe demonstration checklist

1. Run `python3 config_validator.py`.
2. Run `python3 -m pytest -q`.
3. Verify the retained independent run:
   `python3 scripts/verify_corrected_dataset.py --dataset exact_slhdsa_600_openssl_4_1_1_timing_v3_20261223`
4. Open the dashboard and navigate through its feature hub.
5. Show the generated summary and figures under
   `data/exact_slhdsa_600_openssl_4_1_1_timing_v3_20261223/`.
6. Do not start a full benchmark during the demonstration without approval for
   loopback network changes.

## Project evidence

- [Requirement compliance matrix](./REQUIREMENT_COMPLIANCE.md)
- [Final report](./final_report.md)
- [Manuscript draft](./MANUSCRIPT_DRAFT.md)
- [Project progress](./PROJECT_PROGRESS.md)
