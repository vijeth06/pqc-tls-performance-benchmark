# Repository and Version-Control Audit

**Audit date:** 2026-12-23

## Repository state

- Repository: `vijeth06/pqc-tls-performance-benchmark`
- Branch: `main`
- Initial commit: `11ee0eb Initial commit: PQC TLS benchmark project`
- Remote origin: configured
- No commit or push was performed during the corrective audit.

The worktree contains source and documentation modifications plus new correction
files. These changes remain uncommitted until the project owner explicitly
creates a commit.

## Sensitive-file audit

Tracked-file inspection found no:

- private key
- certificate private key
- `.env` or environment secret
- PCAP or PCAPNG
- Excel export
- TLS key log

Generated data, certificates, captures, key logs, exports, virtual environments,
and build artifacts remain excluded by `.gitignore` or are outside tracked
source paths.

## Required deliverables present

- Benchmark runner and C timing client
- Corrected 600-run runner
- Dataset verifier
- Statistical report generator
- TShark capture analysis
- Network-profile validator
- Flask dashboard
- Tests
- Dataset provenance
- Base-paper comparison
- Timing and packet-validation evidence
- Manuscript and viva materials
- Requirement/compliance and final-review documents

## Publication of key logs

No key log is tracked or included in the Git evidence. The live key logs are
stored under ignored `data/` dataset directories and are not public repository
deliverables.

## Commit and push status

No remote repository changes were made. A project owner must review the diff,
stage the source/documentation changes, create a commit, and push it to GitHub
when ready.
