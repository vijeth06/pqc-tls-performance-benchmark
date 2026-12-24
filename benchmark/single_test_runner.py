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
import json
import os
import selectors
import signal
import stat
import subprocess
import time
from datetime import datetime
from pathlib import Path, PureWindowsPath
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


def get_dataset_dir(dataset: str) -> Path:
    """Resolve a dataset directory name without allowing path traversal."""
    if (
        not dataset
        or dataset in {".", ".."}
        or Path(dataset).name != dataset
        or PureWindowsPath(dataset).name != dataset
    ):
        raise ValueError("dataset must be a single directory name")

    data_root = DATA_DIR.resolve()
    dataset_dir = (data_root / dataset).resolve()
    if data_root not in dataset_dir.parents:
        raise ValueError("dataset directory must remain under the project data directory")
    return dataset_dir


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


def _secure_private_directory(directory: Path) -> Path:
    if os.name != "posix":
        raise RuntimeError("TLS key logging requires a POSIX private filesystem")
    directory.mkdir(parents=True, mode=0o700, exist_ok=True)
    directory.chmod(0o700)
    if stat.S_IMODE(directory.stat().st_mode) != 0o700:
        raise PermissionError(f"Unable to restrict TLS key-log directory: {directory}")
    return directory.resolve()


def get_tls_keylog_path(dataset: str, run_id: str) -> Optional[Path]:
    """Return a private WSL-home key-log path only when explicitly enabled."""
    setting = os.environ.get("PQC_ENABLE_TLS_KEYLOG", "0")
    if setting not in {"0", "1"}:
        raise ValueError("PQC_ENABLE_TLS_KEYLOG must be 0 or 1")
    if setting == "0":
        return None
    if os.name != "posix":
        raise RuntimeError("TLS key logging is supported only on POSIX")
    if Path(dataset).name != dataset or Path(run_id).name != run_id:
        raise ValueError("dataset and run_id must be single path components")

    home = Path.home().resolve()
    configured_root = Path(
        os.environ.get(
            "PQC_TLS_KEYLOG_DIR",
            str(home / ".local" / "share" / "pqc-tls-study" / "keylogs"),
        )
    ).expanduser()
    root_candidate = configured_root.resolve()
    if root_candidate == home or home not in root_candidate.parents:
        raise ValueError("TLS key logs must be stored under the user's home directory")
    root = _secure_private_directory(root_candidate)
    dataset_candidate = (root / dataset).resolve()
    if root not in dataset_candidate.parents:
        raise ValueError("TLS key-log dataset directory must remain under its root")
    dataset_dir = _secure_private_directory(dataset_candidate)
    return dataset_dir / f"{run_id}.keylog"


TIMING_CLIENT_SOURCE = PROJECT_ROOT / "benchmark" / "tls_timing_client.c"
TIMING_CLIENT_BINARY = PROJECT_ROOT / "benchmark" / "build" / "tls_timing_client"


def ensure_timing_client() -> Path:
    if TIMING_CLIENT_BINARY.is_file():
        return TIMING_CLIENT_BINARY
    build_script = PROJECT_ROOT / "benchmark" / "build_tls_timing_client.sh"
    if not build_script.is_file():
        raise FileNotFoundError("TLS timing-client build script is missing")
    env = os.environ.copy()
    openssl_prefix = OPENSSL_BIN.resolve().parent.parent
    env["PQC_OPENSSL_PREFIX"] = str(openssl_prefix)
    result = subprocess.run(
        ["bash", str(build_script)],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if result.returncode != 0:
        raise RuntimeError(
            "TLS timing-client compilation failed: " + result.stderr.strip()
        )
    if not TIMING_CLIENT_BINARY.is_file():
        raise RuntimeError("TLS timing-client binary was not created")
    return TIMING_CLIENT_BINARY


def run_timing_client(
    config_name: str,
    port: int,
    host: str,
    ca_file: str,
    tls_group: str,
    keylog_file: Optional[Path] = None,
) -> Dict[str, Any]:
    timing_client = ensure_timing_client()
    keylog_path = ""
    if keylog_file is not None:
        home = Path.home().resolve()
        keylog_candidate = keylog_file.parent.resolve()
        if home not in keylog_candidate.parents:
            raise ValueError("TLS key logs must be stored under the user's home directory")
        keylog_dir = _secure_private_directory(keylog_candidate)
        if keylog_file.exists():
            raise FileExistsError(f"Refusing to overwrite key-log file: {keylog_file}")
        keylog_path = str(keylog_file)
    env = os.environ.copy()
    env["LD_LIBRARY_PATH"] = os.pathsep.join(
        [str(OPENSSL_LIB), str(OQS_LIB), env.get("LD_LIBRARY_PATH", "")]
    ).rstrip(os.pathsep)
    env["OPENSSL_CONF"] = str(PROJECT_ROOT / "openssl" / "openssl_pqc.cnf")
    env["OPENSSL_MODULES"] = os.environ.get(
        "OPENSSL_MODULES", str(OPENSSL_LIB / "ossl-modules")
    )
    proc = subprocess.run(
        [
            str(timing_client),
            host,
            str(port),
            ca_file,
            host,
            tls_group,
            keylog_path,
            "GET / HTTP/1.0\r\n\r\n",
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    if keylog_file is not None and keylog_file.exists():
        keylog_file.chmod(0o600)
        if stat.S_IMODE(keylog_file.stat().st_mode) != 0o600:
            raise PermissionError(f"Unable to restrict TLS key-log file: {keylog_file}")
    try:
        measured = json.loads(proc.stdout.strip())
    except json.JSONDecodeError:
        raise RuntimeError(
            "TLS timing client returned invalid JSON: "
            + (proc.stdout + proc.stderr)[-1000:]
        )
    measured["exit_code"] = proc.returncode
    measured["config_name"] = config_name
    if proc.returncode != 0:
        measured.setdefault(
            "error_message",
            measured.get("error_message", "TLS timing client failed"),
        )
    return measured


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
    dataset_dir = get_dataset_dir(dataset)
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
        "timing_schema_version": 2,
        "config_name": config_name,
        "kem_algorithm": crypto_config["key_exchange"]["algorithm"],
        "sig_algorithm": crypto_config["authentication"]["algorithm"],
        "network_profile": profile,
        "configured_delay_ms": network_config["delay_ms"],
        "configured_loss_percent": configured_loss,
        "configured_jitter_ms": int(network_config.get("jitter_ms", 0)),
        "configured_correlation_percent": int(
            network_config.get("correlation_percent", 0)
        ),
        "configured_reorder_percent": int(network_config.get("reorder_percent", 0)),
        "configured_duplicate_percent": int(
            network_config.get("duplicate_percent", 0)
        ),
        "tcp_connect_ms": None,
        "tls_handshake_ms": None,
        "application_transaction_ms": None,
        "total_process_ms": None,
        "legacy_handshake_latency_ms": None,
        "handshake_latency_ms": None,
        "total_time_ms": None,
        "negotiated_tls_version": "",
        "negotiated_cipher": "",
        "packet_count": 0,
        "tcp_segments": 0,
        "retransmissions": 0,
        "packet_volume_bytes": 0,
        "client_hello_messages": 0,
        "server_hello_messages": 0,
        "certificate_chain_size_bytes": get_certificate_chain_size(config_name, CERT_DIR),
        "openssl_binary": str(OPENSSL_BIN),
        "negotiated_tls_group": "",
        "negotiated_signature": "",
        "keylog_file": "",
        "exit_code": None,
        "failure_stage": "",
        "pcap_associated": False,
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

    pcap_dir = dataset_dir / "raw"
    pcap_dir.mkdir(parents=True, exist_ok=True)
    pcap_file = str(pcap_dir / f"{run_id}.pcap")
    result["pcap_file"] = pcap_file

    print(f"\n{'='*60}")
    print(f"Run: {run_id}")
    print(f"{'='*60}")

    server_proc = None
    capture_proc = None
    try:
        keylog_file = get_tls_keylog_path(dataset, run_id)
        if keylog_file is not None:
            result["keylog_file"] = str(keylog_file)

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
            measured = run_timing_client(
                config_name=config_name,
                port=port,
                host=host,
                ca_file=certs["ca_cert"],
                tls_group=crypto_config["tls"]["groups"],
                keylog_file=keylog_file,
            )
            negotiated_group = measured.get("negotiated_tls_group", "")
            negotiated_signature = measured.get("negotiated_signature", "")
            negotiated_version = measured.get("negotiated_tls_version", "")
            negotiated_cipher = measured.get("negotiated_cipher", "")
            group = crypto_config["tls"]["groups"]
            normalized_group = "".join(
                character for character in negotiated_group.casefold()
                if character.isalnum()
            )
            normalized_expected_group = "".join(
                character for character in group.casefold()
                if character.isalnum()
            )
            normalized_signature = "".join(
                character for character in negotiated_signature.casefold()
                if character.isalnum()
            )
            expected_signature_tokens = {
                "classical": ("ecdsa", "sha256"),
                "hybrid": ("mldsa65",),
                "pure_pqc": ("mldsa65",),
                "code_based": ("slhdsa", "sha2128f"),
            }[config_name]
            signature_matches = all(
                token in normalized_signature
                for token in expected_signature_tokens
            )
            success = (
                measured.get("status") == "success"
                and measured.get("exit_code") == 0
                and normalized_group == normalized_expected_group
                and negotiated_version.casefold() == "tlsv1.3"
                and signature_matches
            )
            tcp_connect = measured.get("tcp_connect_ms")
            tls_handshake = measured.get("tls_handshake_ms")
            application_transaction = measured.get(
                "application_transaction_ms"
            )
            total_process = measured.get("total_process_ms")
            result["tcp_connect_ms"] = tcp_connect
            result["tls_handshake_ms"] = tls_handshake
            result["application_transaction_ms"] = application_transaction
            result["total_process_ms"] = total_process
            result["legacy_handshake_latency_ms"] = total_process
            result["handshake_latency_ms"] = total_process
            result["total_time_ms"] = total_process
            result["negotiated_tls_version"] = negotiated_version
            result["negotiated_cipher"] = negotiated_cipher
            result["negotiated_tls_group"] = negotiated_group
            result["negotiated_signature"] = negotiated_signature
            client_data = {
                "success": success,
                "total_time_ms": total_process,
                "handshake_latency_ms": total_process,
                "output": measured.get(
                    "error_message",
                    "C timing client completed",
                ),
                "failure_stage": measured.get("failure_stage", ""),
                "returncode": measured.get("exit_code", -1),
            }
        except subprocess.TimeoutExpired:
            client_data = {
                "success": False,
                "total_time_ms": None,
                "handshake_latency_ms": None,
                "output": "TLS timing client timeout",
                "failure_stage": "tls_or_application_timeout",
                "returncode": -1,
            }
        except Exception as e:
            client_data = {
                "success": False,
                "total_time_ms": None,
                "handshake_latency_ms": None,
                "output": str(e),
                "failure_stage": "runner_exception",
                "returncode": -1,
            }

        time.sleep(0.5)
        _stop_process(capture_proc, signal.SIGINT)
        capture_proc = None

        if client_data["success"]:
            result["status"] = "success"
            result["exit_code"] = 0
            result["failure_stage"] = ""
            result["handshake_latency_ms"] = client_data["handshake_latency_ms"]
            result["total_time_ms"] = client_data["total_time_ms"]
            pcap_analysis = _analyze_pcap(pcap_file, port=port)
            result["packet_count"] = pcap_analysis["packet_count"]
            result["tcp_segments"] = pcap_analysis["tcp_segments"]
            result["retransmissions"] = pcap_analysis["retransmissions"]
            result["packet_volume_bytes"] = pcap_analysis["packet_volume_bytes"]
            result["client_hello_messages"] = pcap_analysis["client_hello_messages"]
            result["server_hello_messages"] = pcap_analysis["server_hello_messages"]
        else:
            result["status"] = "failed"
            result["exit_code"] = client_data["returncode"]
            result["failure_stage"] = client_data["failure_stage"]
            result["error_message"] = client_data["output"][:500]

    except Exception as e:
        result["status"] = "failed"
        result["error_message"] = str(e)
    finally:
        _stop_process(capture_proc, signal.SIGINT)
        _stop_process(server_proc)
        result["pcap_associated"] = Path(pcap_file).is_file()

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


def _analyze_pcap(pcap_file: str, port: Optional[int] = None) -> Dict[str, int]:
    path = Path(pcap_file)
    if not path.is_file():
        raise FileNotFoundError(f"PCAP capture is missing: {pcap_file}")

    cmd = [
        "tshark", "-r", str(path), "-Y", "tcp", "-T", "fields",
        "-e", "frame.number", "-e", "frame.len",
        "-e", "tcp.analysis.retransmission", "-e", "tls.handshake.type",
    ]
    proc_result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if proc_result.returncode != 0:
        raise RuntimeError(f"tshark failed to analyze {pcap_file}: {proc_result.stderr.strip()}")

    packet_count = 0
    retransmissions = 0
    total_bytes = 0
    client_hello_messages = 0
    server_hello_messages = 0
    for line in proc_result.stdout.splitlines():
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) > 4 or len(parts) < 2 or not parts[0] or not parts[1]:
            raise RuntimeError(f"Unexpected tshark fields in {pcap_file}: {line!r}")
        parts.extend([""] * (4 - len(parts)))
        packet_count += 1
        total_bytes += int(parts[1])
        if parts[2] == "1":
            retransmissions += 1
        message_types = parts[3].split(",")
        client_hello_messages += message_types.count("1")
        server_hello_messages += message_types.count("2")

    if packet_count == 0:
        raise RuntimeError(f"PCAP contains no TCP packets: {pcap_file}")

    if not client_hello_messages or not server_hello_messages:
        hello_result = subprocess.run(
            [
                "tshark", "-r", str(path),
                "-o", "tcp.reassemble_out_of_order:TRUE",
                *(
                    ["-d", f"tcp.port=={port},tls"]
                    if port is not None
                    else []
                ),
                "-Y", "tcp", "-T", "fields", "-e", "tls.handshake.type",
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if hello_result.returncode != 0:
            raise RuntimeError(
                f"tshark failed to inspect TLS hellos in {pcap_file}: "
                f"{hello_result.stderr.strip()}"
            )
        hello_types = [
            message_type
            for line in hello_result.stdout.splitlines()
            for message_type in line.split(",")
        ]
        client_hello_messages = hello_types.count("1")
        server_hello_messages = hello_types.count("2")

    return {
        "packet_count": packet_count,
        "tcp_segments": packet_count,
        "retransmissions": retransmissions,
        "packet_volume_bytes": total_bytes,
        "client_hello_messages": client_hello_messages,
        "server_hello_messages": server_hello_messages,
    }


def save_result(result: Dict[str, Any], csv_path: Path) -> None:
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    file_exists = csv_path.exists()
    fieldnames = list(result.keys())
    if file_exists:
        with csv_path.open("r", newline="") as existing_file:
            existing_fields = next(csv.reader(existing_file), [])
        if existing_fields != fieldnames:
            raise ValueError(
                f"Refusing to append to {csv_path}: existing CSV schema differs"
            )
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

    if args.repetition < 1:
        parser.error("--repetition must be at least 1")
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    try:
        dataset_dir = get_dataset_dir(args.dataset)
    except ValueError as error:
        parser.error(str(error))

    result = run_single_test(
        args.config,
        args.profile,
        args.repetition,
        args.port,
        dataset=args.dataset,
        host=args.host,
        loss_percent=args.loss_percent,
    )
    csv_path = dataset_dir / "benchmark_results.csv"
    save_result(result, csv_path)

    if result["status"] == "success":
        print(f"SUCCESS: {result['handshake_latency_ms']:.2f} ms")
        sys.exit(0)
    else:
        print(f"FAILED: {result['error_message']}")
        sys.exit(1)


if __name__ == "__main__":
    main()
