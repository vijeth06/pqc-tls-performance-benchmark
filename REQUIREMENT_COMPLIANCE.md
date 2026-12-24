# Requirement Compliance and Execution Evidence

**Audit date:** 2026-12-22
**Audit basis:** Mentor requirements, source review, tests, builds, and retained-dataset checks
**Data policy:** The approved corrected experiment used a new dataset directory. Existing CSVs/captures were preserved, and loopback qdisc was restored to `noqueue`.

## Architecture

```mermaid
flowchart TD
    C[crypto_profiles.yaml<br/>network_profiles.yaml] --> R[scripts/run_corrected_600.py]
    R --> P[OpenSSL/provider/TLS preflight]
    R --> N[tc netem on loopback<br/>apply and restore]
    R --> S[benchmark/single_test_runner.py]
    S --> T[OpenSSL TLS 1.3 server/client]
    S --> W[TShark capture and PCAP metrics]
    T --> D[Separate dataset directory<br/>manifest + CSV + PCAPs]
    W --> D
    D --> V[scripts/verify_corrected_dataset.py]
    V --> G[scripts/generate_corrected_reports.py]
    G --> A[Summary CSV and figures]
    D --> F[dashboard/app.py<br/>results, detail, compare, exports]
    A --> F
```

The corrected runner refuses to reuse a non-empty dataset directory. The four
required configurations are the only configurations accepted by its corrected
experiment path. Older scripts and fallback datasets remain historical and
must not be treated as corrected-study evidence.

## Final compliance matrix

| Requirement | Status | Execution evidence and limitation |
|---|---|---|
| Exactly four required crypto configurations; no model substitution | **Verified** | Both retained datasets contain exactly the required 4 × 3 × 50 matrix. The verifier checked each row's algorithms, negotiated TLS group, and peer signature. Archival fallback data is not included in the corrected matrix. |
| Correct OpenSSL binary and Configuration 4 SLH-DSA support | **Verified with environment caveat** | The configured OpenSSL 4.1.1 binary and OQS provider passed the exact HQC (`hqc1`) + SLH-DSA-SHA2-128f TLS 1.3 preflight. The verifier also executed the binary recorded by each manifest and matched its version. The custom binary needs its matching library path; the runner supplies it. |
| Three-tier PKI for all four configurations | **Verified** | Root → intermediate → server verification returned `OK` for classical, hybrid, pure-PQC, and HQC + SLH-DSA chains. |
| Independent 4 × 3 × 50 datasets and retained PCAPs | **Verified** | Four corrected datasets are retained. The authoritative timing-v3 dataset `exact_slhdsa_600_openssl_4_1_1_timing_v3_20261223` completed 600/600 successfully with 50 cases in each of 12 groups, complete v3 profile metadata, matching OpenSSL binary/version, separate timing fields, 600 PCAPs, and 600 key logs. |
| Loopback impairment is effective and appropriately described | **Verified as loopback emulation; physical network remains out of scope** | The new manifest and each CSV row record all six impairment parameters. Representative retained captures showed SYN-to-SYN/ACK intervals of about 18 µs (clean), 40.411 ms (50 ms ± 10 ms profile), and 84.863 ms (100 ms ± 20 ms profile). After the approved experiment, `tc qdisc show dev lo` returned `noqueue`. Loopback is not a physical mobile network. |
| Packet-analysis graphs use genuine PCAP-derived data | **Verified** | Fresh TShark analysis of all 1,800 retained PCAPs matched each dataset's CSV packet count, TCP-frame count, retransmissions, and captured frame bytes. TLS hello parsing enables out-of-order TCP reassembly on the configured listener port when needed. These are whole-transaction TCP metrics, not certificate-flight-only fragmentation counts. |
| Latency is accurately defined | **Verified with measurement limitation** | The timer wraps the complete `openssl s_client` invocation, including the HTTP request/response. It is client transaction duration, not isolated handshake latency or cryptographic CPU time. |
| Dashboard navigation and feature access | **Verified by tests** | The navigation hub links dashboard, results, comparison, detail, and Excel export routes. Route tests also cover comparisons and exports. |
| Dashboard single-case execution | **Verified live** | A live Config 4 / clean-LAN run returned successful state, generated timing fields and PCAP/key-log evidence, and restored loopback to `noqueue`. |
| Statistical reporting | **Verified** | The timing-v3 report generator writes separate TCP, TLS handshake, application, and process summaries, plus confidence intervals, pairwise comparisons, effect sizes, and figures. |
| Packaging/build | **Build verified; standalone wheel incomplete** | `pip wheel --no-deps` succeeded with isolated build dependencies. The wheel excludes `data/` and `certificates/` as intended, but also omits Flask templates and other repository runtime assets; the documented editable/source-tree setup is the supported run path, not installing this wheel as a standalone app. |
| Tests, configuration, and syntax | **Verified in WSL** | `python3 -m pytest -q`: 40 passed. `python3 config_validator.py`: valid. `compileall` completed without errors. |
| Sensitive-file exclusion | **Verified for tracked project paths** | Existing `.gitignore` exclusions cover generated data, captures, keys, certificates, and local secrets. Prior tracked-file inspection found no tracked private key, certificate, PCAP, spreadsheet, or `.env` file. |
| Dashboard runtime defaults and file access | **Verified by tests/source** | Flask uses an environment-supplied or ephemeral secret; debug is disabled by default. File-serving routes use directory-scoped serving and return not-found for invalid paths. |
| Standards and model claims | **Verified with qualification** | The project identifies ML-KEM, ML-DSA, and SLH-DSA as standardized algorithms. HQC was selected by NIST as a backup KEM but is not yet a finalized standard; claims must preserve this distinction. |
| Manuscript, journal submission, and viva | **Viva support prepared; publication external** | `VIVA_PREPARATION.md` provides evidence-based answers and a safe demo checklist. The manuscript still needs final citations, author/journal formatting, and supervisor review. Journal submission is external and is not claimed. |

## Execution evidence

- Original dataset verifier: **passed with legacy evidence warnings**, 600 rows and 12 groups of 50.
- Independent rerun verifier: **passed with legacy evidence warnings**, 600 rows and 12 groups of 50.
- Fresh approved timing-v3 experiment: **600/600 successful** in `exact_slhdsa_600_openssl_4_1_1_timing_v3_20261223`; full profile metadata and separate timing fields recorded.
- PCAP acceptance: **passed** for all 1,800 retained captures, including packet metrics and visible ClientHello/ServerHello dissection.
- Exact OpenSSL 4.1.1 + OQS + HQC/SLH-DSA TLS preflight: **passed** in the configured WSL environment.
- Four certificate-chain checks: **passed**.
- WSL tests: **40 passed**; configuration validation and Python compilation: **passed**.
- Wheel build: **passed**; generated data and certificates were not included.
- Loopback qdisc was restored after the approved experiment: `qdisc noqueue`.

## Authoritative standards references

- [NIST IR 8547 final publication](https://csrc.nist.gov/pubs/ir/8547/final)
- [NIST announcement: HQC selected as a fifth algorithm](https://www.nist.gov/news-events/news/2025/03/nist-selects-hqc-fifth-algorithm-post-quantum-encryption)
- [FIPS 203: ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [FIPS 204: ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [FIPS 205: SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)
