#!/usr/bin/env python3
"""Verify that corrected benchmark evidence is a complete real dataset."""

import csv
import os
import subprocess
from collections import Counter
from pathlib import Path


PROJECT_ROOT = Path(
    os.environ.get("PQC_TLS_STUDY_ROOT", str(Path(__file__).resolve().parents[1]))
)
DATASET_DIR = PROJECT_ROOT / "data" / "exact_slhdsa_600_openssl_4_1_1"
CSV_PATH = DATASET_DIR / "benchmark_results.csv"
EXPECTED_MODELS = {
    "classical": ("X25519", "ECDSA"),
    "hybrid": ("X25519MLKEM768", "ML-DSA-65"),
    "pure_pqc": ("ML-KEM-768", "ML-DSA-65"),
    "code_based": ("HQC", "SLH-DSA-SHA2-128f"),
}
EXPECTED_PROFILES = {
    "clean_lan": (0, 0),
    "normal_4g_wifi": (50, 1),
    "congested_mobile": (100, 3),
}


def verify():
    errors = []
    if not CSV_PATH.exists():
        print("Missing exact-model dataset: " + str(CSV_PATH))
        return 1

    with open(CSV_PATH, "r", newline="") as f:
        rows = list(csv.DictReader(f))

    if len(rows) != 600:
        errors.append(f"Expected 600 rows, found {len(rows)}")

    ids = [row["run_id"] for row in rows]
    if len(ids) != len(set(ids)):
        errors.append("Duplicate run_id values found")
    expected_ids = {
        f"{config}_{profile}_rep{repetition:03d}"
        for config in EXPECTED_MODELS
        for profile in EXPECTED_PROFILES
        for repetition in range(1, 51)
    }
    if set(ids) != expected_ids:
        errors.append("Run IDs do not match the complete 4 x 3 x 50 matrix")

    failed = [row["run_id"] for row in rows if row["status"] != "success"]
    if failed:
        errors.append(f"{len(failed)} unsuccessful runs")

    groups = Counter((row["config_name"], row["network_profile"]) for row in rows)
    unexpected_groups = set(groups) - {
        (config, profile)
        for config in EXPECTED_MODELS
        for profile in EXPECTED_PROFILES
    }
    if unexpected_groups:
        errors.append(f"Unexpected configuration/profile groups: {sorted(unexpected_groups)}")
    for config, model in EXPECTED_MODELS.items():
        for profile in EXPECTED_PROFILES:
            if groups[(config, profile)] != 50:
                errors.append(
                    f"{config}/{profile} has {groups[(config, profile)]} rows, expected 50"
                )
        for row in (
            item for item in rows
            if item["config_name"] == config
            and item["network_profile"] in EXPECTED_PROFILES
        ):
            if (row["kem_algorithm"], row["sig_algorithm"]) != model:
                errors.append(f"{row['run_id']} used unexpected algorithms")
            if not row["openssl_binary"].endswith("/openssl"):
                errors.append(f"{row['run_id']} does not record an OpenSSL binary")
            expected_group = {
                "classical": "x25519",
                "hybrid": "x25519mlkem768",
                "pure_pqc": "mlkem768",
                "code_based": "hqc1",
            }[config]
            if row["negotiated_tls_group"].casefold() != expected_group:
                errors.append(f"{row['run_id']} negotiated an unexpected TLS group")
            expected_sig = {
                "classical": "ecdsa",
                "hybrid": "mldsa65",
                "pure_pqc": "mldsa65",
                "code_based": "slhdsa_sha2_128f",
            }[config]
            if expected_sig not in row["negotiated_signature"].casefold():
                errors.append(f"{row['run_id']} negotiated an unexpected signature")
            profile_delay, profile_loss = EXPECTED_PROFILES[row["network_profile"]]
            if (
                int(row["configured_delay_ms"]) != profile_delay
                or int(row["configured_loss_percent"]) != profile_loss
            ):
                errors.append(f"{row['run_id']} does not match its network profile")

    pcap_invalid = []
    for row in rows:
        pcap = row["pcap_file"]
        if not pcap:
            pcap_invalid.append(row["run_id"] + ": missing path")
            continue
        path = Path(pcap)
        if not path.is_absolute():
            path = PROJECT_ROOT / pcap
        if not path.exists():
            pcap_invalid.append(row["run_id"] + ": file missing")
            continue
        if DATASET_DIR.resolve() not in path.resolve().parents:
            pcap_invalid.append(row["run_id"] + ": PCAP is outside this dataset")
            continue
        analysis = subprocess.run(
            [
                "tshark", "-r", str(path), "-Y", "tcp", "-T", "fields",
                "-e", "frame.number", "-e", "frame.len",
                "-e", "tcp.analysis.retransmission",
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if analysis.returncode != 0:
            pcap_invalid.append(row["run_id"] + ": tshark failed")
            continue
        packets = []
        for line in analysis.stdout.splitlines():
            if not line:
                continue
            fields = line.split("\t")
            if len(fields) != 3 or not fields[0] or not fields[1]:
                pcap_invalid.append(row["run_id"] + ": invalid tshark output")
                packets = []
                break
            packets.append(fields)
        if not packets:
            pcap_invalid.append(row["run_id"] + ": no TCP packets")
            continue
        packet_bytes = sum(int(packet[1]) for packet in packets)
        retransmissions = sum(packet[2] == "1" for packet in packets)
        if (
            int(row["packet_count"]) != len(packets)
            or int(row["tcp_segments"]) != len(packets)
            or int(row["packet_volume_bytes"]) != packet_bytes
            or int(row["retransmissions"]) != retransmissions
        ):
            pcap_invalid.append(row["run_id"] + ": CSV metrics disagree with PCAP")
    if pcap_invalid:
        errors.append(f"{len(pcap_invalid)} invalid PCAP references or derived metrics")

    manifest_path = DATASET_DIR / "experiment_manifest.csv"
    if not manifest_path.exists():
        errors.append("Missing experiment_manifest.csv")
    else:
        with manifest_path.open("r", newline="") as manifest_file:
            manifest_rows = list(csv.DictReader(manifest_file))
        if len(manifest_rows) != 1:
            errors.append("Manifest must contain exactly one run record")
        elif not manifest_rows[0]["openssl_version"].startswith("OpenSSL 4.1."):
            errors.append("Manifest does not record the required OpenSSL 4.1 runtime")
        else:
            openssl_binary = manifest_rows[0]["openssl_binary"]
            if not Path(openssl_binary).is_file():
                errors.append("Manifest OpenSSL binary path is not a file")
            if any(row["openssl_binary"] != openssl_binary for row in rows):
                errors.append("Run rows do not all record the manifest OpenSSL binary")

    print(f"Corrected dataset rows: {len(rows)}")
    print(f"Unique run IDs: {len(set(ids))}")
    print(f"Group counts: {dict(sorted(groups.items()))}")
    if errors:
        print("VERIFICATION FAILED")
        for error in errors:
            print(" - " + error)
        return 1

    print("VERIFICATION PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(verify())
