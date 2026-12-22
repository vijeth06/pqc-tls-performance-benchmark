#!/usr/bin/env python3
"""
Single test runner for PQC TLS 1.3 benchmark.
Runs a single TLS handshake test and appends result to CSV.
Clean imports - no unused modules.
"""

import sys
import argparse
import csv
import ipaddress
import os
import selectors
import signal
import subprocess
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, Optional, Any

import yaml


PROJECT_ROOT = Path(
    os.environ.get("PQC_TLS_STUDY_ROOT", str(Path(__file__).resolve().parents[1]))
)
CONFIG_DIR = PROJECT_ROOT / "config"
DATA_DIR = PROJECT_ROOT / "data"
RAW_DIR = DATA_DIR / "raw"
CERT_DIR = Path(
    os.environ.get(
        "PQC_CERT_DIR", str(PROJECT_ROOT / "certificates" / "exact_slhdsa_4_1_1")
    )
)
OPENSSL_BIN = Path(
    os.environ.get(
        "PQC_OPENSSL_BIN", str(Path.home() / "opt" / "openssl-4.1.1" / "bin" / "openssl")
    )
)
OPENSSL_LIB = Path(
    os.environ.get("PQC_OPENSSL_LIB", str(OPENSSL_BIN.resolve().parent.parent / "lib64"))
)
OQS_LIB = Path(os.environ.get("PQC_OQS_LIB", "/usr/local/liboqs/lib"))


def load_config(path: str) -> dict:
    with open(path, "r") as f:
        return yaml.safe_load(f)


def get_cert_paths(config_name: str, base: Path) -> Dict[str, str]:
    return {
        "server_cert": str(base / "server" / config_name / "server.crt"),
        "server_chain": str(base / "intermediate" / config_name / "ca.crt"),
        "server_key": str(base / "server" / config_name / "server.key"),
        "ca_cert": str(base / "root" / config_name / "ca.crt"),
    }


def get_certificate_chain_size(config_name: str, base: Path) -> int:
    certs = get_cert_paths(config_name, base)
    paths = (Path(certs["server_cert"]), Path(certs["server_chain"]))
    return sum(path.stat().st_size for path in paths if path.exists())


def run_single_test(
    config_name: str,
    profile: str,
    repetition: int,
    port: int,
    dataset: str = "adhoc",
    host: str = "127.0.0.1",
    loss_percent: Optional[int] = None,
) -> Dict[str, Any]:
    """Run a single TLS handshake benchmark test."""
    crypto = load_config(str(CONFIG_DIR / "crypto_profiles.yaml"))
    network = load_config(str(CONFIG_DIR / "network_profiles.yaml"))

    crypto_config = crypto["crypto_profiles"][config_name]
    network_config = network["network_profiles"][profile]
    if loss_percent is not None and not 0 <= loss_percent <= 100:
        raise ValueError("loss_percent must be between 0 and 100")
    configured_loss = (
        loss_percent
        if loss_percent is not None
        else int(network_config["loss_percent"])
    )

    run_id = f"{config_name}_{profile}_rep{repetition:03d}"
    timestamp = datetime.now().isoformat()

    result: Dict[str, Any] = {
        "run_id": run_id,
        "timestamp": timestamp,
        "config_name": config_name,
        "kem_algorithm": crypto_config["key_exchange"]["algorithm"],
        "sig_algorithm": crypto_config["authentication"]["algorithm"],
        "network_profile": profile,
        "configured_delay_ms": network_config["delay_ms"],
        "configured_loss_percent": configured_loss,
        "handshake_latency_ms": None,
        "total_time_ms": None,
        "packet_count": 0,
        "tcp_segments": 0,
        "retransmissions": 0,
        "packet_volume_bytes": 0,
        "certificate_chain_size_bytes": get_certificate_chain_size(config_name, CERT_DIR),
        "openssl_binary": str(OPENSSL_BIN),
        "negotiated_tls_group": "",
        "negotiated_signature": "",
        "status": "pending",
        "error_message": "",
        "pcap_file": "",
    }

    certs = get_cert_paths(config_name, CERT_DIR)
    env = os.environ.copy()
    env["OPENSSL_CONF"] = str(PROJECT_ROOT / "openssl" / "openssl_pqc.cnf")
    library_paths = [str(OPENSSL_LIB), str(OQS_LIB)]
    if env.get("LD_LIBRARY_PATH"):
        library_paths.append(env["LD_LIBRARY_PATH"])
    env["LD_LIBRARY_PATH"] = os.pathsep.join(library_paths)
    env["OPENSSL_MODULES"] = os.environ.get(
        "OPENSSL_MODULES", str(OPENSSL_LIB / "ossl-modules")
    )
    openssl_bin = str(OPENSSL_BIN)

    pcap_dir = DATA_DIR / dataset / "raw"
    pcap_dir.mkdir(parents=True, exist_ok=True)
    pcap_file = str(pcap_dir / f"{run_id}.pcap")
    result["pcap_file"] = pcap_file

    print(f"\n{'='*60}")
    print(f"Run: {run_id}")
    print(f"{'='*60}")

    server_proc = None
    capture_proc = None
    try:
        if Path(pcap_file).exists():
            raise FileExistsError(
                f"Refusing to overwrite an existing capture: {pcap_file}"
            )
        if not all(
            Path(certs[key]).is_file()
            for key in ("server_cert", "server_chain", "server_key", "ca_cert")
        ):
            raise FileNotFoundError(
                f"Missing generated certificate chain, key, or trust anchor for {config_name}"
            )

        if config_name == "code_based":
            probe = subprocess.run(
                [openssl_bin, "x509", "-in", certs["server_cert"], "-noout", "-text"],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            if probe.returncode != 0 or "SLH-DSA-SHA2-128f" not in probe.stdout:
                raise RuntimeError(
                    "Config 4 requires an SLH-DSA-SHA2-128f server certificate"
                )

        server_cmd = [
            openssl_bin, "s_server",
            "-cert", certs["server_cert"],
            "-cert_chain", certs["server_chain"],
            "-key", certs["server_key"],
            "-accept", str(port),
            "-tls1_3",
            "-groups", crypto_config["tls"]["groups"],
            "-www",
            "-quiet",
        ]
        server_proc = subprocess.Popen(
            server_cmd,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )

        start_wait = time.time()
        server_ready = False
        while time.time() - start_wait < 10:
            if server_proc.poll() is not None:
                _, server_error = server_proc.communicate()
                result["status"] = "failed"
                result["error_message"] = (
                    f"Server failed to start (exit code: {server_proc.returncode}): "
                    f"{server_error.strip()}"
                )
                return result
            check = subprocess.run(["ss", "-tlnp"], capture_output=True, text=True)
            if check.returncode == 0 and f":{port} " in check.stdout:
                server_ready = True
                break
            time.sleep(0.2)

        if not server_ready:
            server_proc.terminate()
            result["status"] = "failed"
            result["error_message"] = f"Server didn't start listening on port {port} within 10 seconds"
            return result

        capture_interface = "lo" if host in ("127.0.0.1", "localhost") else "eth0"
        capture_cmd = [
            "tshark", "-i", capture_interface,
            "-f", f"tcp port {port}",
            "-w", pcap_file,
            "-a", "duration:30",
        ]
        capture_proc = subprocess.Popen(
            capture_cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        if capture_proc.stderr is None:
            raise RuntimeError("tshark did not provide a startup status stream")
        with selectors.DefaultSelector() as selector:
            selector.register(capture_proc.stderr, selectors.EVENT_READ)
            ready = selector.select(timeout=10)
        if not ready or capture_proc.poll() is not None:
            _stop_process(capture_proc)
            _, capture_error = capture_proc.communicate()
            capture_proc = None
            raise RuntimeError(f"tshark capture failed to start: {capture_error.strip()}")
        startup_line = capture_proc.stderr.readline()
        if "capturing on" not in startup_line.casefold():
            _stop_process(capture_proc)
            capture_proc = None
            raise RuntimeError(f"Unexpected tshark startup status: {startup_line.strip()}")
        time.sleep(1)

        try:
            ipaddress.ip_address(host)
            verify_peer = ["-verify_ip", host]
        except ValueError:
            verify_peer = ["-verify_hostname", host]
        client_cmd = [
            openssl_bin, "s_client",
            "-connect", f"{host}:{port}",
            "-CAfile", certs["ca_cert"],
            *verify_peer,
            "-verify_return_error",
            "-groups", crypto_config["tls"]["groups"],
            "-tls1_3",
            "-brief",
        ]

        start_time = time.perf_counter()
        try:
            client_result = subprocess.run(client_cmd, env=env, capture_output=True, text=True,
                                           timeout=30, input="GET / HTTP/1.0\r\n\r\n")
            total_time = (time.perf_counter() - start_time) * 1000
            output = client_result.stdout + client_result.stderr
            negotiated_group = ""
            signature_type = ""
            for line in output.splitlines():
                label, separator, value = line.partition(":")
                if not separator:
                    continue
                if label.casefold().strip() == "negotiated tls1.3 group":
                    negotiated_group = value.strip()
                elif label.casefold().strip() == "peer temp key":
                    negotiated_group = value.strip().split(",", 1)[0]
                elif label.casefold().strip() == "signature type":
                    signature_type = value.strip()
            expected_signature = {
                "classical": "signature type: ecdsa",
                "hybrid": "signature type: mldsa65",
                "pure_pqc": "signature type: mldsa65",
                "code_based": "signature type: slhdsa_sha2_128f",
            }[config_name]
            group = crypto_config["tls"]["groups"]
            result["negotiated_tls_group"] = negotiated_group
            result["negotiated_signature"] = signature_type
            success = (
                client_result.returncode == 0
                and negotiated_group.casefold() == group.casefold()
                and expected_signature.split(": ", 1)[1].casefold()
                in signature_type.casefold()
                and "verification: ok" in output.casefold()
            )
            client_data = {"success": success, "total_time_ms": total_time,
                           "handshake_latency_ms": total_time, "output": output,
                           "returncode": client_result.returncode}
        except subprocess.TimeoutExpired:
            client_data = {"success": False, "total_time_ms": None, "handshake_latency_ms": None,
                           "output": "Timeout", "returncode": -1}
        except Exception as e:
            client_data = {"success": False, "total_time_ms": None, "handshake_latency_ms": None,
                           "output": str(e), "returncode": -1}

        time.sleep(0.5)
        _stop_process(capture_proc, signal.SIGINT)
        capture_proc = None

        if client_data["success"]:
            result["status"] = "success"
            result["handshake_latency_ms"] = client_data["handshake_latency_ms"]
            result["total_time_ms"] = client_data["total_time_ms"]
            pcap_analysis = _analyze_pcap(pcap_file)
            result["packet_count"] = pcap_analysis["packet_count"]
            result["tcp_segments"] = pcap_analysis["tcp_segments"]
            result["retransmissions"] = pcap_analysis["retransmissions"]
            result["packet_volume_bytes"] = pcap_analysis["packet_volume_bytes"]
        else:
            result["status"] = "failed"
            result["error_message"] = client_data["output"][:500]

    except Exception as e:
        result["status"] = "failed"
        result["error_message"] = str(e)
    finally:
        _stop_process(capture_proc, signal.SIGINT)
        _stop_process(server_proc)

    print(f"  Status: {result['status']}")
    if result["status"] == "success":
        print(f"  Latency: {result['handshake_latency_ms']:.2f} ms")
    else:
        print(f"  Error: {result['error_message'][:100]}")

    return result


def _stop_process(
    process: Optional[subprocess.Popen], stop_signal: int = signal.SIGTERM
) -> None:
    if process is None:
        return
    if process.poll() is None:
        process.send_signal(stop_signal)
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
    process.communicate(timeout=3)


def _analyze_pcap(pcap_file: str) -> Dict[str, int]:
    path = Path(pcap_file)
    if not path.is_file():
        raise FileNotFoundError(f"PCAP capture is missing: {pcap_file}")

    cmd = [
        "tshark", "-r", str(path), "-Y", "tcp", "-T", "fields",
        "-e", "frame.number", "-e", "frame.len",
        "-e", "tcp.analysis.retransmission",
    ]
    proc_result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if proc_result.returncode != 0:
        raise RuntimeError(f"tshark failed to analyze {pcap_file}: {proc_result.stderr.strip()}")

    packet_count = 0
    retransmissions = 0
    total_bytes = 0
    for line in proc_result.stdout.splitlines():
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) != 3 or not parts[0] or not parts[1]:
            raise RuntimeError(f"Unexpected tshark fields in {pcap_file}: {line!r}")
        packet_count += 1
        total_bytes += int(parts[1])
        if parts[2] == "1":
            retransmissions += 1

    if packet_count == 0:
        raise RuntimeError(f"PCAP contains no TCP packets: {pcap_file}")

    return {
        "packet_count": packet_count,
        "tcp_segments": packet_count,
        "retransmissions": retransmissions,
        "packet_volume_bytes": total_bytes,
    }


def save_result(result: Dict[str, Any], csv_path: Path) -> None:
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    file_exists = csv_path.exists()
    fieldnames = list(result.keys())
    with open(csv_path, "a", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        if not file_exists:
            writer.writeheader()
        writer.writerow(result)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run single PQC TLS benchmark test")
    parser.add_argument("--config", required=True, choices=["classical", "hybrid", "pure_pqc", "code_based"])
    parser.add_argument("--profile", required=True, choices=["clean_lan", "normal_4g_wifi", "congested_mobile"])
    parser.add_argument("--repetition", type=int, required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--dataset", default="adhoc", help="Dataset directory name under data/")
    parser.add_argument("--host", default="127.0.0.1", help="TLS server address")
    parser.add_argument("--loss-percent", type=int, help="Override the profile packet loss")
    args = parser.parse_args()

    result = run_single_test(
        args.config,
        args.profile,
        args.repetition,
        args.port,
        dataset=args.dataset,
        host=args.host,
        loss_percent=args.loss_percent,
    )
    csv_path = DATA_DIR / args.dataset / "benchmark_results.csv"
    save_result(result, csv_path)

    if result["status"] == "success":
        print(f"SUCCESS: {result['handshake_latency_ms']:.2f} ms")
        sys.exit(0)
    else:
        print(f"FAILED: {result['error_message']}")
        sys.exit(1)


if __name__ == "__main__":
    main()
