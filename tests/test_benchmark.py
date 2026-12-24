"""
Pytest test suite for PQC TLS 1.3 Performance Study benchmark runner.
Covers benchmark runner logic, CSV data integrity, and fixtures.
"""

import csv
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, List

import pytest

from benchmark.single_test_runner import (
    PROJECT_ROOT,
    CONFIG_DIR,
    RAW_DIR,
    load_config,
    get_cert_paths,
    get_certificate_chain_size,
    get_dataset_dir,
    get_tls_keylog_path,
    run_single_test,
    save_result,
    _analyze_pcap,
    run_timing_client,
)
from scripts.analyze_capture import handshake_analysis


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def tmp_project_root(tmp_path: Path) -> Path:
    """Provide an isolated project root for tests."""
    root = tmp_path / "pqc-tls-study"
    (root / "config").mkdir(parents=True)
    (root / "data" / "raw").mkdir(parents=True)
    (root / "data" / "processed").mkdir(parents=True)
    (root / "data" / "summaries").mkdir(parents=True)
    (root / "certificates" / "root" / "classical").mkdir(parents=True)
    (root / "certificates" / "server" / "classical").mkdir(parents=True)
    (root / "openssl").mkdir(parents=True)
    return root


@pytest.fixture
def crypto_config(tmp_project_root: Path) -> Dict:
    """Write and return a minimal crypto_profiles.yaml."""
    data = {
        "crypto_profiles": {
            "classical": {
                "name": "Classical X25519 + ECDSA",
                "key_exchange": {"algorithm": "X25519", "group": "X25519"},
                "authentication": {"algorithm": "ECDSA"},
                "tls": {"groups": "X25519"},
            }
        }
    }
    path = tmp_project_root / "config" / "crypto_profiles.yaml"
    import yaml
    with open(path, "w") as f:
        yaml.safe_dump(data, f)
    return data


@pytest.fixture
def network_config(tmp_project_root: Path) -> Dict:
    """Write and return a minimal network_profiles.yaml."""
    data = {
        "network_profiles": {
            "clean_lan": {"name": "Clean LAN", "delay_ms": 0, "loss_percent": 0},
            "normal_4g_wifi": {"name": "Normal 4G/Wi-Fi", "delay_ms": 50, "loss_percent": 1},
            "congested_mobile": {"name": "Congested Mobile", "delay_ms": 100, "loss_percent": 3},
        }
    }
    path = tmp_project_root / "config" / "network_profiles.yaml"
    import yaml
    with open(path, "w") as f:
        yaml.safe_dump(data, f)
    return data


@pytest.fixture
def benchmark_config(tmp_project_root: Path) -> Dict:
    """Write and return a minimal benchmark_config.yaml."""
    data = {"benchmark": {"repetitions": 3}}
    path = tmp_project_root / "config" / "benchmark_config.yaml"
    import yaml
    with open(path, "w") as f:
        yaml.safe_dump(data, f)
    return data


@pytest.fixture
def openssl_conf(tmp_project_root: Path) -> Path:
    """Create an empty OpenSSL config file placeholder."""
    p = tmp_project_root / "openssl" / "openssl_pqc.cnf"
    p.write_text("")
    return p


# ---------------------------------------------------------------------------
# Config loading tests
# ---------------------------------------------------------------------------

def test_load_config_returns_dict(tmp_project_root: Path, crypto_config: Dict) -> None:
    path = tmp_project_root / "config" / "crypto_profiles.yaml"
    loaded = load_config(str(path))
    assert isinstance(loaded, dict)
    assert "crypto_profiles" in loaded


def test_get_cert_paths_structure(tmp_project_root: Path) -> None:
    paths = get_cert_paths("classical", tmp_project_root / "certificates")
    assert "server_cert" in paths
    assert "server_chain" in paths
    assert "server_key" in paths
    assert "ca_cert" in paths
    assert paths["server_cert"].endswith("server.crt")
    server_chain = Path(paths["server_chain"])
    assert server_chain.name == "ca.crt"
    assert server_chain.parent.parent.name == "intermediate"


def test_get_certificate_chain_size_returns_int(tmp_project_root: Path) -> None:
    # No cert files exist -> size should be 0
    size = get_certificate_chain_size("classical", tmp_project_root / "certificates")
    assert isinstance(size, int)
    assert size == 0


# ---------------------------------------------------------------------------
# PCAP analysis tests
# ---------------------------------------------------------------------------

def test_analyze_pcap_missing_file_raises(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.pcap"
    with pytest.raises(FileNotFoundError, match="PCAP capture is missing"):
        _analyze_pcap(str(missing))


def test_analyze_pcap_uses_captured_frame_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    capture = tmp_path / "capture.pcap"
    capture.write_bytes(b"test-pcap")
    commands = []

    def fake_run(command, **kwargs):
        commands.append(command)
        return subprocess.CompletedProcess(
            command, 0, stdout="1\t100\t\t1\n2\t80\t1\t2\n", stderr=""
        )

    monkeypatch.setattr(subprocess, "run", fake_run)
    result = _analyze_pcap(str(capture))

    assert result == {
        "packet_count": 2,
        "tcp_segments": 2,
        "retransmissions": 1,
        "packet_volume_bytes": 180,
        "client_hello_messages": 1,
        "server_hello_messages": 1,
    }
    assert "-e" in commands[0]
    assert "frame.len" in commands[0]


def test_handshake_analysis_marks_missing_keylog_without_inventing_metrics(
    tmp_path: Path,
) -> None:
    pcap = tmp_path / "capture.pcap"
    pcap.write_bytes(b"capture")

    result = handshake_analysis(pcap, tmp_path / "missing.keylog")

    assert result["handshake_status"] == "keylog_missing"
    assert result["handshake_bearing_tcp_frame_count"] is None
    assert result["certificate_messages"] is None


def test_handshake_analysis_does_not_treat_visible_hellos_as_decrypted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pcap = tmp_path / "capture.pcap"
    keylog = tmp_path / "capture.keylog"
    pcap.write_bytes(b"capture")
    keylog.write_text("test key log")

    def fake_run(pcap_arg, command_args):
        return subprocess.CompletedProcess(
            ["tshark", "-r", str(pcap_arg), *command_args],
            0,
            stdout=(
                "4\t150\t100\t\t1\t120\t\t\n"
                "6\t200\t150\t\t2\t118\t\t\n"
            ),
            stderr="",
        )

    monkeypatch.setattr("scripts.analyze_capture.run_tshark", fake_run)

    result = handshake_analysis(pcap, keylog)

    assert result["handshake_status"] == "undecryptable"
    assert result["message_types"] == {"ClientHello": 1, "ServerHello": 1}
    assert result["handshake_bearing_tcp_frame_count"] == 2
    assert result["certificate_messages"] == 0


def test_handshake_analysis_counts_only_certificate_handshake_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pcap = tmp_path / "capture.pcap"
    keylog = tmp_path / "capture.keylog"
    pcap.write_bytes(b"capture")
    keylog.write_text("test key log")

    def fake_run(pcap_arg, command_args):
        return subprocess.CompletedProcess(
            ["tshark", "-r", str(pcap_arg), *command_args],
            0,
            stdout=(
                "6\t1500\t1400\t\t"
                "2,8,11,15,20\t118,2,933,75,48\t929\t472,447\n"
            ),
            stderr="",
        )

    monkeypatch.setattr("scripts.analyze_capture.run_tshark", fake_run)

    result = handshake_analysis(pcap, keylog)

    assert result["handshake_status"] == "decrypted"
    assert result["message_types"]["Certificate"] == 1
    assert result["certificate_messages"] == 1
    assert result["certificate_message_body_bytes"] == 933
    assert result["certificate_list_bytes"] == 929
    assert result["certificate_der_bytes"] == 919


@pytest.mark.skipif(os.name != "posix", reason="TLS key logging requires POSIX")
def test_run_timing_client_parses_separate_timings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import benchmark.single_test_runner as runner_mod

    timing_binary = tmp_path / "tls_timing_client"
    timing_binary.write_text("test")
    monkeypatch.setattr(
        runner_mod,
        "ensure_timing_client",
        lambda: timing_binary,
    )

    def fake_run(command, **kwargs):
        return subprocess.CompletedProcess(
            command,
            0,
            stdout=(
                '{"status":"success","tcp_connect_ms":0.12,'
                '"tls_handshake_ms":2.34,"application_transaction_ms":0.56,'
                '"total_process_ms":20.78,"negotiated_tls_version":"TLSv1.3",'
                '"negotiated_cipher":"TLS_AES_256_GCM_SHA384",'
                '"negotiated_tls_group":"X25519",'
                '"negotiated_signature":"ecdsa-with-SHA256"}'
            ),
            stderr="",
        )

    monkeypatch.setattr(subprocess, "run", fake_run)

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("PQC_ENABLE_TLS_KEYLOG", "1")
    keylog = get_tls_keylog_path("dataset", "classical")

    result = run_timing_client(
        "classical",
        8443,
        "127.0.0.1",
        str(tmp_path / "ca.crt"),
        "X25519",
        keylog,
    )

    assert result["tcp_connect_ms"] == 0.12
    assert result["tls_handshake_ms"] == 2.34
    assert result["application_transaction_ms"] == 0.56
    assert result["total_process_ms"] == 20.78
    assert result["negotiated_tls_group"] == "X25519"
    assert keylog is not None
    assert (keylog.parent.stat().st_mode & 0o777) == 0o700


def test_tls_key_logging_is_disabled_by_default(tmp_path, monkeypatch):
    monkeypatch.delenv("PQC_ENABLE_TLS_KEYLOG", raising=False)

    assert get_tls_keylog_path("dataset", "classical") is None


@pytest.mark.skipif(os.name != "posix", reason="TLS key logging requires POSIX")
def test_tls_key_logs_reject_storage_outside_private_home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("PQC_ENABLE_TLS_KEYLOG", "1")
    monkeypatch.setenv("PQC_TLS_KEYLOG_DIR", str(tmp_path / "outside"))

    with pytest.raises(ValueError, match="under the user's home directory"):
        get_tls_keylog_path("dataset", "classical")


def test_analyze_pcap_rechecks_hellos_when_tcp_order_analysis_hides_server_hello(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    capture = tmp_path / "capture.pcap"
    capture.write_bytes(b"test-pcap")
    commands = []

    def fake_run(command, **kwargs):
        commands.append(command)
        if "tcp.reassemble_out_of_order:TRUE" in command:
            return subprocess.CompletedProcess(command, 0, stdout="1\n2\n", stderr="")
        return subprocess.CompletedProcess(
            command, 0, stdout="1\t100\t\t1\n2\t80\t\t\n", stderr=""
        )

    monkeypatch.setattr(subprocess, "run", fake_run)

    result = _analyze_pcap(str(capture), port=8443)

    assert result["client_hello_messages"] == 1
    assert result["server_hello_messages"] == 1
    assert result["packet_count"] == 2
    assert result["packet_volume_bytes"] == 180
    assert len(commands) == 2
    assert "tcp.reassemble_out_of_order:TRUE" in commands[1]
    assert "tcp.port==8443,tls" in commands[1]


# ---------------------------------------------------------------------------
# CSV data integrity tests
# ---------------------------------------------------------------------------

def _write_csv(path: Path, rows: List[Dict[str, str]]) -> None:
    if not rows:
        return
    fieldnames = list(rows[0].keys())
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def test_csv_no_duplicate_run_ids(tmp_path: Path) -> None:
    """CSV data integrity: no duplicate run_ids allowed."""
    csv_path = tmp_path / "benchmark_results.csv"
    rows = [
        {"run_id": "classical_clean_lan_rep001", "status": "success", "handshake_latency_ms": "13.66"},
        {"run_id": "classical_clean_lan_rep002", "status": "success", "handshake_latency_ms": "13.70"},
        {"run_id": "hybrid_clean_lan_rep001", "status": "success", "handshake_latency_ms": "13.83"},
    ]
    _write_csv(csv_path, rows)

    with open(csv_path, "r") as f:
        reader = csv.DictReader(f)
        run_ids = [r["run_id"] for r in reader]

    assert len(run_ids) == len(set(run_ids)), f"Duplicate run_ids found: {run_ids}"


def test_csv_duplicate_detected(tmp_path: Path) -> None:
    """Test that duplicate run_ids are correctly detected."""
    csv_path = tmp_path / "benchmark_results.csv"
    rows = [
        {"run_id": "classical_clean_lan_rep001", "status": "success", "handshake_latency_ms": "13.66"},
        {"run_id": "classical_clean_lan_rep001", "status": "success", "handshake_latency_ms": "13.70"},
    ]
    _write_csv(csv_path, rows)

    with open(csv_path, "r") as f:
        reader = csv.DictReader(f)
        run_ids = [r["run_id"] for r in reader]

    assert len(run_ids) != len(set(run_ids)), "Expected duplicate run_ids"


# ---------------------------------------------------------------------------
# Benchmark runner logic tests
# ---------------------------------------------------------------------------

def test_run_single_test_returns_dict_with_expected_keys(tmp_project_root: Path,
                                                         crypto_config: Dict,
                                                         network_config: Dict,
                                                         openssl_conf: Path,
                                                         monkeypatch: pytest.MonkeyPatch) -> None:
    """run_single_test returns a dict with all expected keys."""
    import benchmark.single_test_runner as runner_mod

    monkeypatch.setattr(runner_mod, "PROJECT_ROOT", tmp_project_root)
    monkeypatch.setattr(runner_mod, "CONFIG_DIR", tmp_project_root / "config")
    monkeypatch.setattr(runner_mod, "DATA_DIR", tmp_project_root / "data")
    monkeypatch.setattr(runner_mod, "RAW_DIR", tmp_project_root / "data" / "raw")

    result = run_single_test("classical", "clean_lan", 1, 8443)
    expected_keys = {
        "run_id", "timestamp", "config_name", "kem_algorithm", "sig_algorithm",
        "network_profile", "configured_delay_ms", "configured_loss_percent",
        "configured_jitter_ms", "configured_correlation_percent",
        "configured_reorder_percent", "configured_duplicate_percent",
        "timing_schema_version", "tcp_connect_ms", "tls_handshake_ms",
        "application_transaction_ms", "total_process_ms",
        "legacy_handshake_latency_ms", "handshake_latency_ms", "total_time_ms",
        "negotiated_tls_version", "negotiated_cipher", "keylog_file",
        "exit_code", "failure_stage", "pcap_associated",
        "packet_count", "tcp_segments",
        "retransmissions", "packet_volume_bytes", "client_hello_messages",
        "server_hello_messages", "certificate_chain_size_bytes",
        "openssl_binary", "negotiated_tls_group", "negotiated_signature",
        "status", "error_message", "pcap_file",
    }
    assert set(result.keys()) == expected_keys
    assert result["run_id"] == "classical_clean_lan_rep001"
    assert result["status"] in ("success", "failed")


@pytest.mark.parametrize(
    "dataset",
    ["../outside", r"..\outside", "/tmp/outside", r"C:\temp\outside", ".."],
)
def test_dataset_name_cannot_escape_data_directory(dataset: str) -> None:
    with pytest.raises(ValueError, match="single directory name"):
        get_dataset_dir(dataset)


def test_save_result_creates_csv_with_header(tmp_path: Path) -> None:
    csv_path = tmp_path / "results.csv"
    result = {
        "run_id": "test_rep001",
        "status": "success",
        "handshake_latency_ms": 10.5,
    }
    save_result(result, csv_path)
    assert csv_path.exists()
    with open(csv_path, "r") as f:
        reader = csv.DictReader(f)
        rows = list(reader)
    assert len(rows) == 1
    assert rows[0]["run_id"] == "test_rep001"


def test_save_result_refuses_to_append_a_different_schema(tmp_path: Path) -> None:
    csv_path = tmp_path / "results.csv"
    csv_path.write_text("run_id,status\nold-run,success\n")

    with pytest.raises(ValueError, match="CSV schema differs"):
        save_result(
            {
                "run_id": "new-run",
                "status": "success",
                "handshake_latency_ms": 10.5,
            },
            csv_path,
        )

    assert csv_path.read_text() == "run_id,status\nold-run,success\n"


def test_config4_requires_hqc_and_slhdsa() -> None:
    project_root = Path(__file__).resolve().parent.parent
    import yaml
    with open(project_root / "config" / "crypto_profiles.yaml", "r") as f:
        data = yaml.safe_load(f)
    code_based = data["crypto_profiles"]["code_based"]
    assert code_based["key_exchange"]["algorithm"] == "HQC"
    assert code_based["authentication"]["algorithm"] == "SLH-DSA-SHA2-128f"
