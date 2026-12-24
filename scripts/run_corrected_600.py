#!/usr/bin/env python3
"""Run the independent corrected 600-case TLS benchmark dataset."""

import argparse
import csv
import json
import os
import re
import shutil
import subprocess
import sys
import time
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import yaml


PROJECT_ROOT = Path(
    os.environ.get("PQC_TLS_STUDY_ROOT", str(Path(__file__).resolve().parents[1]))
)
DATASET_NAME = "exact_slhdsa_600_openssl_4_1_1"
CERT_DIR = Path(
    os.environ.get(
        "PQC_CERT_DIR", str(PROJECT_ROOT / "certificates" / "exact_slhdsa_4_1_1")
    )
)
OPENSSL = os.environ.get(
    "PQC_OPENSSL_BIN",
    str(Path.home() / "opt" / "openssl-4.1.1" / "bin" / "openssl"),
)
OPENSSL_LIB = Path(
    os.environ.get("PQC_OPENSSL_LIB", str(Path(OPENSSL).resolve().parent.parent / "lib64"))
)
OQS_LIB = os.environ.get("PQC_OQS_LIB", "/usr/local/liboqs/lib")
EXPECTED_CRYPTO = {
    "classical": ("X25519", "ECDSA", "X25519"),
    "hybrid": ("X25519MLKEM768", "ML-DSA-65", "X25519MLKEM768"),
    "pure_pqc": ("ML-KEM-768", "ML-DSA-65", "mlkem768"),
    "code_based": ("HQC", "SLH-DSA-SHA2-128f", "hqc1"),
}
EXPECTED_NETWORK = {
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


def run(command, **kwargs):
    kwargs.setdefault("timeout", 30)
    return subprocess.run(command, capture_output=True, text=True, **kwargs)


def preflight(interface):
    env = os.environ.copy()
    library_paths = [str(OPENSSL_LIB), OQS_LIB]
    if env.get("LD_LIBRARY_PATH"):
        library_paths.append(env["LD_LIBRARY_PATH"])
    env["LD_LIBRARY_PATH"] = os.pathsep.join(library_paths)
    env["OPENSSL_MODULES"] = os.environ.get(
        "OPENSSL_MODULES", str(OPENSSL_LIB / "ossl-modules")
    )
    env["OPENSSL_CONF"] = str(PROJECT_ROOT / "openssl" / "openssl_pqc.cnf")

    version = run([OPENSSL, "version", "-a"], env=env)
    version_match = re.search(
        r"OpenSSL\s+(\d+)\.(\d+)\.(\d+)", version.stdout
    )
    if version.returncode != 0 or not version_match:
        raise RuntimeError(f"Configured OpenSSL binary is not executable:\n{version.stderr}")
    if tuple(map(int, version_match.groups())) < (4, 1, 0):
        raise RuntimeError(
            f"OpenSSL 4.1.0 or later is required for SLH-DSA TLS; found "
            f"{version_match.group(0)}"
        )

    providers = run([OPENSSL, "list", "-providers"], env=env)
    if "oqsprovider" not in providers.stdout:
        raise RuntimeError("oqs-provider is not loaded")

    if run(["ip", "link", "show", interface]).returncode != 0:
        raise RuntimeError(f"Network interface {interface} not found")

    if shutil.which("tshark") is None:
        raise RuntimeError("tshark is not installed")

    tc_check = run(["sudo", "-n", "tc", "qdisc", "show", "dev", interface])
    if tc_check.returncode != 0:
        raise RuntimeError(
            f"Non-interactive tc access is required for {interface}: {tc_check.stderr.strip()}"
        )
    if "netem" in tc_check.stdout:
        raise RuntimeError(
            f"An existing netem qdisc is active on {interface}; restore it before benchmarking"
        )

    signature_algorithms = run([OPENSSL, "list", "-signature-algorithms"], env=env)
    if signature_algorithms.returncode != 0 or "SLH-DSA-SHA2-128f" not in signature_algorithms.stdout:
        raise RuntimeError("SLH-DSA-SHA2-128f is unavailable")

    kem_algorithms = run([OPENSSL, "list", "-kem-algorithms"], env=env)
    if kem_algorithms.returncode != 0 or "hqc1" not in kem_algorithms.stdout:
        raise RuntimeError("HQC-KEM hqc1 is unavailable")

    groups = run([OPENSSL, "list", "-tls-groups"], env=env)
    if groups.returncode != 0 or "hqc1" not in groups.stdout:
        raise RuntimeError("HQC hqc1 is not available as a TLS group")

    with tempfile.TemporaryDirectory(prefix="slhdsa-preflight-") as temp_dir:
        temp = Path(temp_dir)
        key = temp / "server.key"
        crt = temp / "server.crt"
        gen_key = run([OPENSSL, "genpkey", "-algorithm", "slh-dsa-sha2-128f", "-out", str(key)], env=env)
        if gen_key.returncode != 0:
            raise RuntimeError("SLH-DSA private-key generation failed")
        gen_cert = run([
            OPENSSL, "req", "-x509", "-new",
            "-key", str(key), "-out", str(crt),
            "-days", "1", "-subj", "/CN=SLH-DSA-preflight",
            "-addext", "subjectAltName=IP:127.0.0.1",
        ], env=env)
        if gen_cert.returncode != 0:
            raise RuntimeError(
                f"SLH-DSA certificate generation failed: {gen_cert.stderr.strip()}"
            )

        server = subprocess.Popen(
            [OPENSSL, "s_server", "-cert", str(crt), "-key", str(key),
             "-accept", "19446", "-tls1_3", "-groups", "hqc1", "-www", "-quiet"],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            time.sleep(1)
            if server.poll() is not None:
                _, stderr = server.communicate()
                raise RuntimeError(
                    "HQC-KEM + SLH-DSA TLS server failed to start: "
                    + (stderr or "").strip()
                )
            client = run(
                [
                    OPENSSL, "s_client", "-connect", "127.0.0.1:19446",
                    "-CAfile", str(crt), "-verify_ip", "127.0.0.1",
                    "-verify_return_error", "-groups", "hqc1", "-tls1_3",
                    "-brief",
                ],
                env=env,
                timeout=30,
                input="",
            )
            output = client.stdout + client.stderr
            required_evidence = (
                "Negotiated TLS1.3 group: hqc1",
                "Signature type: slhdsa_sha2_128f",
                "Verification: OK",
            )
            if client.returncode != 0 or any(
                item.casefold() not in output.casefold() for item in required_evidence
            ):
                raise RuntimeError(
                    "Exact HQC-KEM + SLH-DSA TLS handshake failed or negotiated "
                    f"unexpected parameters:\n{output[-2000:]}"
                )
        finally:
            if server.poll() is None:
                server.terminate()
                try:
                    server.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait(timeout=3)
            server.communicate(timeout=3)
    return version.stdout.splitlines()[0]


def restore_netem(interface):
    current = run(["sudo", "-n", "tc", "qdisc", "show", "dev", interface])
    if current.returncode != 0:
        raise RuntimeError(f"Cannot inspect qdisc on {interface}: {current.stderr.strip()}")
    if "netem" not in current.stdout:
        return
    result = run(["sudo", "-n", "tc", "qdisc", "del", "dev", interface, "root"])
    if result.returncode != 0:
        raise RuntimeError(f"netem restore failed: {result.stderr.strip()}")


def apply_netem(interface, profile):
    restore_netem(interface)
    delay = int(profile["delay_ms"])
    loss = int(profile["loss_percent"])
    jitter = int(profile.get("jitter_ms", 0))
    correlation = int(profile.get("correlation_percent", 0))
    reorder = int(profile.get("reorder_percent", 0))
    duplicate = int(profile.get("duplicate_percent", 0))
    if not any((delay, loss, jitter, reorder, duplicate)):
        return

    cmd = ["sudo", "-n", "tc", "qdisc", "add", "dev", interface, "root", "netem"]
    if delay:
        cmd.extend(["delay", f"{delay}ms"])
        if jitter:
            cmd.extend([f"{jitter}ms", f"{correlation}%"])
    if loss:
        cmd.extend(["loss", "random", f"{loss}%"])
        if correlation:
            cmd.append(f"{correlation}%")
    if reorder:
        cmd.extend(["reorder", f"{reorder}%"])
    if duplicate:
        cmd.extend(["duplicate", f"{duplicate}%"])
    cmd.extend(["limit", str(profile.get("limit_packets", 1000))])
    result = run(cmd)
    if result.returncode != 0:
        raise RuntimeError(f"netem apply failed: {result.stderr.strip()}")


def get_host_address():
    return "127.0.0.1"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--interface", default="lo")
    parser.add_argument("--repetitions", type=int, default=50)
    parser.add_argument("--dataset", default=DATASET_NAME)
    args = parser.parse_args()

    dataset_dir = PROJECT_ROOT / "data" / args.dataset
    raw_dir = dataset_dir / "raw"
    if not args.dataset or Path(args.dataset).name != args.dataset:
        raise ValueError("--dataset must be a single directory name")
    if args.repetitions < 1:
        raise ValueError("--repetitions must be at least 1")
    if dataset_dir.exists() and any(dataset_dir.iterdir()):
        raise RuntimeError(
            f"{dataset_dir} is not empty; choose a new dataset name to preserve existing results"
        )

    openssl_version = preflight(args.interface)
    host = get_host_address()

    with open(PROJECT_ROOT / "config" / "crypto_profiles.yaml", "r") as f:
        crypto = yaml.safe_load(f)["crypto_profiles"]
    with open(PROJECT_ROOT / "config" / "network_profiles.yaml", "r") as f:
        network = yaml.safe_load(f)["network_profiles"]

    expected_configurations = {"classical", "hybrid", "pure_pqc", "code_based"}
    if set(crypto) != expected_configurations:
        raise RuntimeError(f"Unexpected cryptographic configurations: {sorted(crypto)}")
    if set(network) != {"clean_lan", "normal_4g_wifi", "congested_mobile"}:
        raise RuntimeError(f"Unexpected network profiles: {sorted(network)}")
    for name, (kem, signature, group) in EXPECTED_CRYPTO.items():
        config = crypto[name]
        if (
            config["key_exchange"]["algorithm"] != kem
            or config["authentication"]["algorithm"] != signature
            or config["tls"]["groups"] != group
        ):
            raise RuntimeError(f"{name} does not match its required cryptographic model")
    for name, expected_profile in EXPECTED_NETWORK.items():
        profile = network[name]
        if any(
            int(profile[field]) != value
            for field, value in expected_profile.items()
        ):
            raise RuntimeError(f"{name} does not match its required network profile")
    code_based = crypto["code_based"]
    if (
        code_based["key_exchange"]["algorithm"] != "HQC"
        or code_based["tls"]["groups"] != "hqc1"
        or code_based["authentication"]["algorithm"] != "SLH-DSA-SHA2-128f"
    ):
        raise RuntimeError("Config 4 must use HQC-KEM hqc1 + SLH-DSA-SHA2-128f")

    ports = {
        "classical": 8443,
        "hybrid": 8444,
        "pure_pqc": 8445,
        "code_based": 8446,
    }
    dataset_dir.mkdir(parents=True, exist_ok=True)
    raw_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = dataset_dir / "experiment_manifest.csv"
    with open(manifest_path, "w", newline="") as metadata:
        metadata.write(
            "format_version,dataset_id,dataset_start_utc,openssl_binary,openssl_version,"
            "oqs_provider_version,liboqs_version,timing_schema_version,"
            "network_interface,host_address,certificate_directory,network_profiles_json\n"
        )
        writer = csv.writer(metadata)
        writer.writerow([
            3,
            args.dataset,
            datetime.now(timezone.utc).isoformat(),
            OPENSSL,
            openssl_version,
            "0.13.0-dev",
            "0.18.0-dev",
            2,
            args.interface,
            host,
            str(CERT_DIR),
            json.dumps(network, sort_keys=True),
        ])

    expected = len(crypto) * len(network) * args.repetitions
    completed = 0
    failed = 0
    print(f"Starting independently generated dataset: {expected} cases")

    try:
        for config_name in crypto:
            for profile_name in network:
                apply_netem(args.interface, network[profile_name])
                try:
                    for repetition in range(1, args.repetitions + 1):
                        cmd = [
                            sys.executable,
                            str(PROJECT_ROOT / "benchmark" / "single_test_runner.py"),
                            "--config", config_name,
                            "--profile", profile_name,
                            "--repetition", str(repetition),
                            "--port", str(ports[config_name]),
                            "--dataset", args.dataset,
                            "--host", host,
                        ]
                        child_env = os.environ.copy()
                        child_env["PQC_TLS_STUDY_ROOT"] = str(PROJECT_ROOT)
                        child_env["PQC_CERT_DIR"] = str(CERT_DIR)
                        child_env["PQC_OPENSSL_BIN"] = OPENSSL
                        child_env["PQC_OPENSSL_LIB"] = str(OPENSSL_LIB)
                        child_env["PQC_OQS_LIB"] = OQS_LIB
                        result = run(
                            cmd, cwd=str(PROJECT_ROOT), timeout=90, env=child_env
                        )
                        completed += 1
                        if result.returncode != 0:
                            failed += 1
                            print(
                                f"[{completed}/{expected}] FAILED "
                                f"{config_name}/{profile_name}/rep{repetition}: "
                                f"{(result.stdout + result.stderr)[-500:]}"
                            )
                        else:
                            print(
                                f"[{completed}/{expected}] OK "
                                f"{config_name}/{profile_name}/rep{repetition}"
                            )
                        time.sleep(0.1)
                finally:
                    restore_netem(args.interface)
    finally:
        restore_netem(args.interface)
    print(f"Completed runner invocation count: {completed}")
    print(f"Dataset files: {dataset_dir}")
    if completed != expected or failed:
        raise SystemExit(
            f"Experiment incomplete: {completed}/{expected} cases invoked, "
            f"{failed} benchmark cases failed"
        )


if __name__ == "__main__":
    main()
