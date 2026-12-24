#!/usr/bin/env python3
"""Verify that corrected benchmark evidence is a complete real dataset."""

import csv
import argparse
import json
import os
import subprocess
import sys
from collections import Counter
from pathlib import Path, PureWindowsPath

PROJECT_ROOT = Path(
    os.environ.get("PQC_TLS_STUDY_ROOT", str(Path(__file__).resolve().parents[1]))
)
sys.path.insert(0, str(PROJECT_ROOT))

from benchmark.single_test_runner import _analyze_pcap


DATASET_DIR = PROJECT_ROOT / "data" / "exact_slhdsa_600_openssl_4_1_1"
CSV_PATH = DATASET_DIR / "benchmark_results.csv"
EXPECTED_MODELS = {
    "classical": ("X25519", "ECDSA"),
    "hybrid": ("X25519MLKEM768", "ML-DSA-65"),
    "pure_pqc": ("ML-KEM-768", "ML-DSA-65"),
    "code_based": ("HQC", "SLH-DSA-SHA2-128f"),
}
EXPECTED_PROFILES = {
    "clean_lan": {
        "delay_ms": 0,
        "loss_percent": 0,
        "jitter_ms": 0,
        "correlation_percent": 0,
        "reorder_percent": 0,
        "duplicate_percent": 0,
    },
    "normal_4g_wifi": {
        "delay_ms": 50,
        "loss_percent": 1,
        "jitter_ms": 10,
        "correlation_percent": 25,
        "reorder_percent": 0,
        "duplicate_percent": 0,
    },
    "congested_mobile": {
        "delay_ms": 100,
        "loss_percent": 3,
        "jitter_ms": 20,
        "correlation_percent": 25,
        "reorder_percent": 0,
        "duplicate_percent": 0,
    },
}
PROFILE_ROW_FIELDS = {
    "delay_ms": "configured_delay_ms",
    "loss_percent": "configured_loss_percent",
    "jitter_ms": "configured_jitter_ms",
    "correlation_percent": "configured_correlation_percent",
    "reorder_percent": "configured_reorder_percent",
    "duplicate_percent": "configured_duplicate_percent",
}
TLS_PORTS = {
    "classical": 8443,
    "hybrid": 8444,
    "pure_pqc": 8445,
    "code_based": 8446,
}


def openssl_environment(binary):
    env = os.environ.copy()
    openssl_lib = Path(
        env.get("PQC_OPENSSL_LIB", str(Path(binary).resolve().parent.parent / "lib64"))
    )
    oqs_lib = env.get("PQC_OQS_LIB", "/usr/local/liboqs/lib")
    library_paths = [str(openssl_lib), oqs_lib]
    if env.get("LD_LIBRARY_PATH"):
        library_paths.append(env["LD_LIBRARY_PATH"])
    env["LD_LIBRARY_PATH"] = os.pathsep.join(library_paths)
    env["OPENSSL_CONF"] = env.get(
        "OPENSSL_CONF", str(PROJECT_ROOT / "openssl" / "openssl_pqc.cnf")
    )
    env["OPENSSL_MODULES"] = env.get(
        "OPENSSL_MODULES", str(openssl_lib / "ossl-modules")
    )
    return env


def verify():
    errors = []
    warnings = []
    if not CSV_PATH.exists():
        print("Missing exact-model dataset: " + str(CSV_PATH))
        return 1

    with open(CSV_PATH, "r", newline="") as f:
        reader = csv.DictReader(f)
        csv_fields = set(reader.fieldnames or [])
        rows = list(reader)

    if len(rows) != 600:
        errors.append(f"Expected 600 rows, found {len(rows)}")

    timing_fields = {
        "timing_schema_version",
        "tcp_connect_ms",
        "tls_handshake_ms",
        "application_transaction_ms",
        "total_process_ms",
    }
    missing_timing_fields = timing_fields - csv_fields
    if missing_timing_fields:
        warnings.append(
            "CSV does not record every corrected timing-v3 field: "
            + ", ".join(sorted(missing_timing_fields))
        )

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

    unexpected_statuses = sorted({
        row["status"]
        for row in rows
        if row["status"] not in {"success", "failed", "interrupted"}
    })
    if unexpected_statuses:
        errors.append(f"Unexpected run statuses: {unexpected_statuses}")
    if not any(row["status"] == "success" for row in rows):
        errors.append("Dataset contains no successful benchmark attempts")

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
            if row["status"] != "success":
                continue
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
                "classical": ("ecdsa", "sha256"),
                "hybrid": ("mldsa65",),
                "pure_pqc": ("mldsa65",),
                "code_based": ("slhdsa", "sha2128f"),
            }[config]
            normalized_signature = "".join(
                character
                for character in row["negotiated_signature"].casefold()
                if character.isalnum()
            )
            if not all(
                token in normalized_signature for token in expected_sig
            ):
                errors.append(f"{row['run_id']} negotiated an unexpected signature")
            for profile_field, row_field in PROFILE_ROW_FIELDS.items():
                if row_field not in csv_fields:
                    continue
                if int(row[row_field]) != EXPECTED_PROFILES[row["network_profile"]][profile_field]:
                    errors.append(
                        f"{row['run_id']} has an unexpected {profile_field}"
                    )

    missing_profile_fields = {
        field for field in PROFILE_ROW_FIELDS.values() if field not in csv_fields
    }
    if missing_profile_fields:
        warnings.append(
            "Legacy CSV does not record every network impairment parameter: "
            + ", ".join(sorted(missing_profile_fields))
        )

    pcap_invalid = []
    keylog_invalid = []
    for row in rows:
        if row["status"] == "success" and "keylog_file" in csv_fields:
            keylog = row["keylog_file"]
            if not keylog:
                keylog_invalid.append(row["run_id"] + ": missing key-log path")
            else:
                keylog_path = Path(keylog)
                if not keylog_path.is_absolute():
                    keylog_path = PROJECT_ROOT / keylog
                if not keylog_path.is_file():
                    keylog_invalid.append(row["run_id"] + ": key-log file missing")
                elif DATASET_DIR.resolve() not in keylog_path.resolve().parents:
                    keylog_invalid.append(row["run_id"] + ": key-log outside dataset")
        pcap = row["pcap_file"]
        if not pcap:
            if row["status"] == "success":
                pcap_invalid.append(row["run_id"] + ": missing successful-run PCAP path")
            continue
        path = Path(pcap)
        if not path.is_absolute():
            path = PROJECT_ROOT / pcap
        if not path.exists():
            if row["status"] == "success":
                pcap_invalid.append(row["run_id"] + ": successful-run PCAP file missing")
            continue
        if DATASET_DIR.resolve() not in path.resolve().parents:
            pcap_invalid.append(row["run_id"] + ": PCAP is outside this dataset")
            continue
        try:
            analysis = _analyze_pcap(
                str(path), port=TLS_PORTS[row["config_name"]]
            )
        except (OSError, RuntimeError, subprocess.SubprocessError, ValueError) as exc:
            pcap_invalid.append(row["run_id"] + ": TShark analysis failed: " + str(exc))
            continue
        if (
            int(row["packet_count"]) != analysis["packet_count"]
            or int(row["tcp_segments"]) != analysis["tcp_segments"]
            or int(row["packet_volume_bytes"]) != analysis["packet_volume_bytes"]
            or int(row["retransmissions"]) != analysis["retransmissions"]
            or (
                "client_hello_messages" in csv_fields
                and int(row["client_hello_messages"])
                != analysis["client_hello_messages"]
            )
            or (
                "server_hello_messages" in csv_fields
                and int(row["server_hello_messages"])
                != analysis["server_hello_messages"]
            )
        ):
            pcap_invalid.append(row["run_id"] + ": CSV metrics disagree with PCAP")
        if (
            row["status"] == "success"
            and (
                analysis["client_hello_messages"] < 1
                or analysis["server_hello_messages"] < 1
            )
        ):
            pcap_invalid.append(row["run_id"] + ": missing ClientHello or ServerHello")
    if pcap_invalid:
        errors.append(f"{len(pcap_invalid)} invalid PCAP references or derived metrics")
        for failure in pcap_invalid[:10]:
            print(" - " + failure)
        if len(pcap_invalid) > 10:
            print(f" - ... and {len(pcap_invalid) - 10} more")
    if keylog_invalid:
        errors.append(
            f"{len(keylog_invalid)} invalid key-log references"
        )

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
            manifest = manifest_rows[0]
            if manifest.get("format_version") not in {"2", "3"}:
                errors.append("Manifest has an unsupported format version")
            if not manifest.get("timing_schema_version") and "timing_schema_version" in csv_fields:
                errors.append("V3 manifest does not record the timing schema version")
            openssl_binary = manifest["openssl_binary"]
            if not Path(openssl_binary).is_file():
                errors.append("Manifest OpenSSL binary path is not a file")
            if any(row["openssl_binary"] != openssl_binary for row in rows):
                errors.append("Run rows do not all record the manifest OpenSSL binary")
            configured_binary = os.environ.get("PQC_OPENSSL_BIN")
            if (
                configured_binary
                and Path(configured_binary).resolve()
                != Path(openssl_binary).resolve()
            ):
                errors.append(
                    "Manifest OpenSSL binary does not match PQC_OPENSSL_BIN"
                )
            if "network_profiles_json" in manifest and manifest["network_profiles_json"]:
                try:
                    recorded_profiles = json.loads(manifest["network_profiles_json"])
                    for profile_name, expected_profile in EXPECTED_PROFILES.items():
                        recorded = recorded_profiles[profile_name]
                        if any(
                            int(recorded[field]) != expected
                            for field, expected in expected_profile.items()
                        ):
                            errors.append(
                                f"Manifest network profile {profile_name} is incorrect"
                            )
                except (KeyError, TypeError, ValueError, json.JSONDecodeError):
                    errors.append("Manifest network profile data is invalid")
            else:
                warnings.append(
                    "Legacy manifest does not record all network profile parameters"
                )

            if Path(openssl_binary).is_file():
                version = subprocess.run(
                    [openssl_binary, "version"],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    env=openssl_environment(openssl_binary),
                )
                actual_version = version.stdout.strip()
                if version.returncode != 0:
                    errors.append("Manifest OpenSSL binary could not be executed")
                elif actual_version != manifest["openssl_version"]:
                    errors.append(
                        "Manifest OpenSSL version does not match the recorded binary"
                    )

    print(f"Corrected dataset rows: {len(rows)}")
    print(f"Unique run IDs: {len(set(ids))}")
    print(f"Group counts: {dict(sorted(groups.items()))}")
    if errors:
        print("VERIFICATION FAILED")
        for error in errors:
            print(" - " + error)
        return 1

    if warnings:
        for warning in warnings:
            print("WARNING: " + warning)
        print("VERIFICATION PASSED WITH LEGACY EVIDENCE LIMITATIONS")
    else:
        print("VERIFICATION PASSED")
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", default=DATASET_DIR.name)
    args = parser.parse_args()
    if (
        not args.dataset
        or args.dataset in {".", ".."}
        or Path(args.dataset).name != args.dataset
        or PureWindowsPath(args.dataset).name != args.dataset
    ):
        parser.error("--dataset must be a single directory name")
    DATASET_DIR = PROJECT_ROOT / "data" / args.dataset
    CSV_PATH = DATASET_DIR / "benchmark_results.csv"
    raise SystemExit(verify())
