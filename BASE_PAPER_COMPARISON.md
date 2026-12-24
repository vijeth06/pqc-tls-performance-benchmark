# Base-Paper Reproduction and Project Extensions

## Base paper

The mentor referenced the base paper “A Systems-Level Performance Study of
Post-Quantum TLS with ML-KEM and ML-DSA in Modern OpenSSL” by Dubetskyy and
Cano. The original project direction used OpenSSL 3.5 and a local benchmark
methodology.

This repository has not been audited as a complete replication of the base
paper's external code, full benchmark workflow, and all reported measurements.
The classification below is therefore evidence-based.

## Classification

| Area | Classification |
|---|---|
| Classical, hybrid, pure ML-KEM, and ML-DSA concepts | Methodological adaptation and project extension |
| OpenSSL 3.5 base environment | Historical reference environment, not the final custom environment |
| OpenSSL 4.1.1 custom environment | Project extension and final corrected environment |
| OpenSSL 4.1.1 OQS provider integration | Project extension |
| Three-tier root/intermediate/server PKI | Project extension |
| HQC-KEM plus SLH-DSA | Project extension |
| WSL loopback `tc netem` | Project extension |
| Clean, normal, and congested profiles | Project extension |
| 600-run matrix | Project extension |
| TShark PCAP analysis | Project extension |
| TLS key logging | Controlled project extension |
| Flask dashboard | Project extension |
| Separate TCP/TLS/application timings | Timing-methodology correction |
| Statistical comparisons and effect sizes | Project extension |

## Base-paper limitations addressed by this project

- Three-tier PKI replaces a simplified or single-certificate setup.
- Three controlled netem profiles replace a single or zero-delay loopback case.
- Configuration 4 adds HQC-KEM and SLH-DSA.
- PCAPs are retained and matched to every successful transaction.
- Historical aggregate process timing is supplemented by a C timing client.
- Failures are retained instead of hidden.
- The dashboard and exports provide reproducible access to the results.

## Reproduction limitations

- The original base-paper authors' exact source repository and original full
  benchmark result set were not recreated as an independent baseline.
- The current project does not claim a physical mobile-network experiment.
- The current project does not claim to reproduce CPU-usage measurements or
  every base-paper metric unless source evidence confirms it.
- The latest timing-v3 dataset is a project-specific corrected experiment,
  not the base-paper's original result table.

## Environment distinction

The final environment is OpenSSL 4.1.1 with the OQS provider and liboqs
0.18.0-dev. OpenSSL 3.5 concepts remain relevant as a reference environment,
but 600-run timings must not be combined across OpenSSL versions.
