"""Tests for dashboard benchmark selection and run-size guarantees."""

from io import BytesIO

import dashboard.app as dashboard
import pytest
from openpyxl import load_workbook


class CapturedThread:
    def __init__(self, target, args):
        self.target = target
        self.args = args

    def start(self):
        pass


def _fresh_state():
    return {
        "running": False,
        "current_run": 0,
        "total_runs": 0,
        "current_config": "",
        "current_profile": "",
        "current_repetition": 0,
        "successful": 0,
        "failed": 0,
        "start_time": None,
        "errors": [],
        "full_experiment": False,
        "stop_requested": False,
    }


def _write_primary_results(data_dir, rows):
    dataset_dir = data_dir / dashboard.PRIMARY_DATASET_NAME
    dataset_dir.mkdir(parents=True, exist_ok=True)
    csv_path = dataset_dir / "benchmark_results.csv"
    dashboard.pd.DataFrame(rows).to_csv(csv_path, index=False)
    return csv_path


def _result_row(run_id, config="code_based", profile="clean_lan", latency=10.0):
    return {
        "run_id": run_id,
        "timestamp": "2026-12-22T00:00:00",
        "config_name": config,
        "network_profile": profile,
        "status": "success",
        "handshake_latency_ms": latency,
        "packet_count": 10,
        "tcp_segments": 8,
        "retransmissions": 0,
        "packet_volume_bytes": 1000,
        "error_message": "",
    }


def test_single_run_requires_one_valid_configuration_and_profile(monkeypatch):
    monkeypatch.setattr(dashboard, "benchmark_state", _fresh_state())
    monkeypatch.setattr(dashboard, "save_benchmark_state", lambda state: None)
    client = dashboard.app.test_client()

    missing_selection = client.post(
        "/api/start_benchmark",
        json={"config": None, "profile": None, "full_experiment": False},
    )
    invalid_selection = client.post(
        "/api/start_benchmark",
        json={"config": "falcon", "profile": "clean_lan", "full_experiment": False},
    )

    assert missing_selection.json["success"] is False
    assert invalid_selection.json["success"] is False


def test_dashboard_rejects_network_profile_drift():
    configs = dashboard.load_configs()
    crypto_configs = configs["crypto_profiles"]["crypto_profiles"]
    network_profiles = configs["network_profiles"]["network_profiles"]
    network_profiles["normal_4g_wifi"]["jitter_ms"] = 0

    with pytest.raises(ValueError, match="normal_4g_wifi"):
        dashboard.validate_benchmark_profiles(crypto_configs, network_profiles)


def test_navigation_hub_links_all_application_areas(monkeypatch):
    monkeypatch.setattr(
        dashboard,
        "load_summary_stats",
        lambda: [
            {"config": "code_based", "profile": "clean_lan"},
            {"config": "hybrid", "profile": "normal_4g_wifi"},
        ],
    )

    response = dashboard.app.test_client().get("/navigation")

    assert response.status_code == 200
    assert b'href="/"' in response.data
    assert b'href="/results"' in response.data
    assert b'href="/compare"' in response.data
    assert b'href="/details/code_based/clean_lan"' in response.data
    assert b'href="/api/export/json"' not in response.data
    assert b'href="/api/export/excel"' in response.data
    assert b'id="active-dataset"' in response.data
    assert b'<details id="dataset-archive"' in response.data
    assert b'<summary>Browse other datasets</summary>' in response.data
    assert b'id="dataset-selector"' in response.data


def test_dataset_selection_api_uses_only_named_dataset(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    _write_primary_results(
        data_dir,
        [_result_row("primary-run-1"), _result_row("primary-run-2")],
    )
    audit_dir = data_dir / "exact_slhdsa_600_openssl_4_1_1_audit_20261222"
    audit_dir.mkdir(parents=True)
    dashboard.pd.DataFrame([_result_row("audit-run")]).to_csv(
        audit_dir / "benchmark_results.csv",
        index=False,
    )
    monkeypatch.setattr(dashboard, "DATA_DIR", data_dir)
    monkeypatch.setattr(
        dashboard,
        "selected_dataset_name",
        "exact_slhdsa_600_openssl_4_1_1",
    )
    client = dashboard.app.test_client()

    listed = client.get("/api/datasets")
    selected = client.post(
        "/api/datasets/select",
        json={"dataset_name": "exact_slhdsa_600_openssl_4_1_1_audit_20261222"},
    )

    assert listed.json["success"] is True
    assert any(
        item["dataset_name"] == "exact_slhdsa_600_openssl_4_1_1_audit_20261222"
        for item in listed.json["datasets"]
    )
    assert selected.json["success"] is True
    assert selected.json["selected_dataset"] == (
        "exact_slhdsa_600_openssl_4_1_1_audit_20261222"
    )


def test_dataset_status_reports_complete_without_full_verification_claim(
    tmp_path, monkeypatch
):
    data_dir = tmp_path / "data"
    dataset_dir = data_dir / "complete-study"
    dataset_dir.mkdir(parents=True)
    rows = [_result_row(f"run-{index}") for index in range(600)]
    dashboard.pd.DataFrame(rows).to_csv(
        dataset_dir / "benchmark_results.csv",
        index=False,
    )
    monkeypatch.setattr(dashboard, "DATA_DIR", data_dir)
    monkeypatch.setattr(dashboard, "selected_dataset_name", "complete-study")

    dataset = dashboard.get_available_datasets()[0]

    assert dataset["row_count"] == 600
    assert dataset["success_count"] == 600
    assert dataset["validation_status"] == "complete"


def test_stop_benchmark_requests_process_termination(monkeypatch):
    class ActiveProcess:
        pid = 12345

        def poll(self):
            return None

        def terminate(self):
            raise AssertionError("SIGINT process group should be preferred")

    process = ActiveProcess()
    monkeypatch.setattr(dashboard, "active_benchmark_processes", {process})
    stopped = []
    monkeypatch.setattr(
        dashboard,
        "_stop_benchmark_process_group",
        lambda candidate: stopped.append(candidate) or True,
    )
    state = _fresh_state()
    state["running"] = True
    monkeypatch.setattr(dashboard, "benchmark_state", state)
    monkeypatch.setattr(dashboard, "save_benchmark_state", lambda state: None)

    response = dashboard.app.test_client().post("/api/stop_benchmark")

    assert response.json["success"] is True
    assert stopped == [process]
    assert dashboard.benchmark_state["interrupted"] is True
    assert dashboard.benchmark_state["stop_requested"] is True
    assert dashboard.benchmark_state["running"] is True


def test_stop_benchmark_process_group_terminates_children():
    if not hasattr(dashboard.os, "killpg"):
        pytest.skip("Process-group signaling is available on POSIX only")

    process = dashboard.subprocess.Popen(
        ["bash", "-c", "sleep 30 & wait"],
        start_new_session=True,
        stdout=dashboard.subprocess.DEVNULL,
        stderr=dashboard.subprocess.DEVNULL,
    )

    assert dashboard._stop_benchmark_process_group(process) is True
    assert process.poll() is not None
    with pytest.raises(ProcessLookupError):
        dashboard.os.killpg(process.pid, 0)


def test_windows_process_stop_uses_terminate_fallback(monkeypatch):
    class ActiveProcess:
        pid = 12345

        def __init__(self):
            self.terminated = False

        def poll(self):
            return None

        def terminate(self):
            self.terminated = True

    process = ActiveProcess()
    monkeypatch.setattr(dashboard.os, "name", "nt")
    monkeypatch.delattr(dashboard.os, "killpg")

    dashboard._signal_process_group(process, dashboard.signal.SIGINT)

    assert process.terminated is True


def test_cancelled_benchmark_does_not_spawn_next_case(monkeypatch):
    monkeypatch.setattr(
        dashboard,
        "benchmark_state",
        {**_fresh_state(), "stop_requested": True},
    )
    monkeypatch.setattr(
        dashboard.subprocess,
        "Popen",
        lambda *args, **kwargs: pytest.fail("cancelled run must not start a child"),
    )

    assert dashboard.run_single_test("code_based", "clean_lan", 1, "cancelled") is None


@pytest.mark.skipif(dashboard.os.name != "posix", reason="Uses POSIX process groups")
def test_dashboard_stop_route_cancels_active_worker_and_restores_network(
    tmp_path, monkeypatch
):
    ready = dashboard.threading.Event()
    restored = []
    original_popen = dashboard.subprocess.Popen
    state = _fresh_state()
    state["running"] = True
    monkeypatch.setattr(dashboard, "benchmark_state", state)
    monkeypatch.setattr(dashboard, "active_benchmark_processes", set())
    monkeypatch.setattr(dashboard, "DATA_DIR", tmp_path / "data")
    monkeypatch.setattr(dashboard, "preflight", lambda interface: "OpenSSL test")
    monkeypatch.setattr(dashboard, "apply_netem", lambda interface, profile: None)
    monkeypatch.setattr(
        dashboard, "restore_netem", lambda interface: restored.append(interface)
    )
    monkeypatch.setattr(dashboard, "save_benchmark_state", lambda current: None)

    def fake_popen(command, **kwargs):
        process = original_popen(
            ["bash", "-c", "sleep 30 & wait"],
            env=kwargs["env"],
            stdout=kwargs["stdout"],
            stderr=kwargs["stderr"],
            text=kwargs["text"],
            cwd=kwargs["cwd"],
            start_new_session=True,
        )
        ready.set()
        return process

    monkeypatch.setattr(dashboard.subprocess, "Popen", fake_popen)
    worker = dashboard.threading.Thread(
        target=dashboard.run_benchmark_thread,
        args=("code_based", "clean_lan", 1, False, -1, "cancelled-live"),
    )
    worker.start()
    assert ready.wait(timeout=5)

    response = dashboard.app.test_client().post("/api/stop_benchmark")
    worker.join(timeout=10)

    assert response.status_code == 200
    assert response.json["success"] is True
    assert not worker.is_alive()
    assert dashboard.benchmark_state["running"] is False
    assert dashboard.benchmark_state["interrupted"] is True
    assert restored == ["lo"]


def test_dashboard_uses_ephemeral_secret_and_disables_debug_by_default():
    assert dashboard.app.secret_key != (
        "pqc-tls-dashboard-secret-key-change-in-production"
    )
    assert len(dashboard.app.secret_key) >= 32
    assert dashboard.app.debug is False


def test_comparison_page_is_rendered_and_connected_to_its_api():
    client = dashboard.app.test_client()

    response = client.get("/compare")

    assert response.status_code == 200
    assert b"/api/compare" in response.data
    assert b"/api/export/json" not in response.data
    assert b"/api/export/excel" in response.data


def test_details_uses_primary_dataset_not_legacy_raw_files(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    raw_dir = data_dir / "raw"
    raw_dir.mkdir(parents=True)
    _write_primary_results(
        data_dir,
        [_result_row("primary-run-1"), _result_row("primary-run-2", latency=20.0)],
    )
    (raw_dir / "legacy_benchmark_results.csv").write_text(
        "run_id,config_name,network_profile,status,handshake_latency_ms\n"
        "legacy-run,code_based,clean_lan,success,999\n"
    )
    monkeypatch.setattr(dashboard, "DATA_DIR", data_dir)
    monkeypatch.setattr(dashboard, "RAW_DIR", raw_dir)
    monkeypatch.setattr(
        dashboard,
        "load_summary_stats",
        lambda: [
            {
                "config": "code_based",
                "profile": "clean_lan",
                "n_total": 2,
                "n_success": 2,
                "n_failed": 0,
                "success_rate": 1.0,
                "median_latency_ms": 15.0,
            }
        ],
    )

    response = dashboard.app.test_client().get("/details/code_based/clean_lan")

    assert response.status_code == 200
    assert b"primary-run-1" in response.data
    assert b"primary-run-2" in response.data
    assert b"legacy-run" not in response.data


def test_compare_uses_primary_dataset_and_nearest_rank_p95(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    raw_dir = data_dir / "raw"
    raw_dir.mkdir(parents=True)
    _write_primary_results(
        data_dir,
        [_result_row("primary-run-1", latency=10.0),
         _result_row("primary-run-2", latency=30.0)],
    )
    (raw_dir / "legacy_benchmark_results.csv").write_text(
        "run_id,config_name,network_profile,status,handshake_latency_ms\n"
        "legacy-run,code_based,clean_lan,success,999\n"
    )
    monkeypatch.setattr(dashboard, "DATA_DIR", data_dir)
    monkeypatch.setattr(dashboard, "RAW_DIR", raw_dir)

    response = dashboard.app.test_client().get("/api/compare")

    assert response.json["success"] is True
    assert response.json["source_dataset"] == dashboard.PRIMARY_DATASET_NAME
    assert response.json["total_runs"] == 2
    assert len(response.json["comparison"]) == 1
    group = response.json["comparison"][0]
    assert group["median_latency_ms"] == 20.0
    assert group["p95_latency_ms"] == 30.0
    assert group["source_files"] == [
        f"{dashboard.PRIMARY_DATASET_NAME}/benchmark_results.csv"
    ]


def test_json_export_is_removed_and_excel_export_uses_only_primary_dataset(
    tmp_path, monkeypatch
):
    data_dir = tmp_path / "data"
    raw_dir = data_dir / "raw"
    raw_dir.mkdir(parents=True)
    _write_primary_results(
        data_dir,
        [_result_row("primary-run-1"), _result_row("primary-run-2", latency=20.0)],
    )
    (raw_dir / "legacy_benchmark_results.csv").write_text(
        "run_id,config_name,network_profile,status,handshake_latency_ms\n"
        "legacy-run,code_based,clean_lan,success,999\n"
    )
    monkeypatch.setattr(dashboard, "DATA_DIR", data_dir)
    monkeypatch.setattr(dashboard, "RAW_DIR", raw_dir)
    client = dashboard.app.test_client()

    json_response = client.get("/api/export/json")
    excel_response = client.get("/api/export/excel")

    assert json_response.status_code == 404
    assert excel_response.status_code == 200
    workbook = load_workbook(BytesIO(excel_response.data), read_only=True)
    results = workbook["All Results"]
    exported_ids = [row[0] for row in results.iter_rows(min_row=2, max_col=1, values_only=True)]
    assert exported_ids == ["primary-run-1", "primary-run-2"]
    assert results.max_row == 3
    assert workbook["Summary"].max_row == 2


def test_single_run_starts_exactly_one_selected_case(monkeypatch):
    state = _fresh_state()
    threads = []
    monkeypatch.setattr(dashboard, "benchmark_state", state)
    monkeypatch.setattr(dashboard, "save_benchmark_state", lambda current: None)
    monkeypatch.setattr(
        dashboard.threading,
        "Thread",
        lambda target, args: threads.append(CapturedThread(target, args)) or threads[-1],
    )

    response = dashboard.app.test_client().post(
        "/api/start_benchmark",
        json={
            "config": "code_based",
            "profile": "clean_lan",
            "full_experiment": False,
            "packet_loss": -1,
        },
    )

    assert response.json["success"] is True
    assert dashboard.benchmark_state["total_runs"] == 1
    assert threads[0].args[:5] == (
        "code_based", "clean_lan", 1, False, -1
    )


def test_full_experiment_is_fixed_at_600_cases(monkeypatch):
    state = _fresh_state()
    threads = []
    monkeypatch.setattr(dashboard, "benchmark_state", state)
    monkeypatch.setattr(dashboard, "save_benchmark_state", lambda current: None)
    monkeypatch.setattr(
        dashboard.threading,
        "Thread",
        lambda target, args: threads.append(CapturedThread(target, args)) or threads[-1],
    )

    response = dashboard.app.test_client().post(
        "/api/start_benchmark",
        json={"full_experiment": True, "repetitions": 1, "packet_loss": -1},
    )

    assert response.json["success"] is True
    assert dashboard.benchmark_state["total_runs"] == 600
    assert threads[0].args[2:4] == (50, True)


def test_dataset_generated_pcap_plot_is_browsable(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    figure_dir = data_dir / dashboard.PRIMARY_DATASET_NAME / "figures"
    figure_dir.mkdir(parents=True)
    figure = figure_dir / "corrected_pcap_metrics.png"
    figure.write_bytes(b"png-data")
    monkeypatch.setattr(dashboard, "DATA_DIR", data_dir)
    monkeypatch.setattr(dashboard, "FIGURES_DIR", tmp_path / "legacy-figures")

    plots = dashboard.get_available_plots()
    result = dashboard.app.test_client().get(
        f"/dataset-figures/{dashboard.PRIMARY_DATASET_NAME}/corrected_pcap_metrics.png"
    )

    assert plots[0]["path"] == (
        f"/dataset-figures/{dashboard.PRIMARY_DATASET_NAME}/corrected_pcap_metrics.png"
    )
    assert result.status_code == 200
    assert result.data == b"png-data"


def test_dashboard_summary_ignores_historical_summary(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    primary = (
        data_dir / dashboard.PRIMARY_DATASET_NAME
        / "summaries" / "statistical_summary.csv"
    )
    historical = data_dir / "summaries" / "statistical_summary.csv"
    primary.parent.mkdir(parents=True)
    historical.parent.mkdir(parents=True)
    primary.write_text(
        "config,profile,n_total,n_success,n_failed,success_rate,median_latency_ms\n"
        "code_based,clean_lan,50,50,0,1.0,12.5\n"
    )
    historical.write_text("config,profile\nlegacy,legacy\n")
    monkeypatch.setattr(dashboard, "DATA_DIR", data_dir)

    assert dashboard.load_summary_stats() == [
        {
            "config": "code_based",
            "profile": "clean_lan",
            "n_total": 50,
            "n_success": 50,
            "n_failed": 0,
            "success_rate": 1.0,
            "median_latency_ms": 12.5,
        }
    ]


def test_dataset_result_csv_has_a_working_download_url(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    raw_dir = data_dir / "raw"
    dataset_dir = data_dir / "exact_slhdsa_600_openssl_4_1_1"
    raw_dir.mkdir(parents=True)
    dataset_dir.mkdir()
    result_file = dataset_dir / "benchmark_results.csv"
    result_file.write_text("run_id,status\nrun001,success\n")
    monkeypatch.setattr(dashboard, "DATA_DIR", data_dir)
    monkeypatch.setattr(dashboard, "RAW_DIR", raw_dir)

    results = dashboard.get_available_results()
    download = dashboard.app.test_client().get(
        "/download/dataset/exact_slhdsa_600_openssl_4_1_1/benchmark_results.csv"
    )

    assert results[0]["download_url"] == (
        "/download/dataset/exact_slhdsa_600_openssl_4_1_1/benchmark_results.csv"
    )
    assert download.status_code == 200
    assert download.data.startswith(b"run_id,status")


def test_raw_download_rejects_parent_directory_traversal():
    response = dashboard.app.test_client().get("/download/..%2Fbenchmark_state.json")

    assert response.status_code == 404


def test_fallback_dashboard_state_uses_primary_dataset(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    dataset_dir = data_dir / dashboard.PRIMARY_DATASET_NAME
    dataset_dir.mkdir(parents=True)
    (dataset_dir / "benchmark_results.csv").write_text(
        "run_id,status\nrun001,success\nrun002,failed\n"
    )
    monkeypatch.setattr(dashboard, "DATA_DIR", data_dir)

    state = dashboard.compute_state_from_csv()

    assert state["current_run"] == 2
    assert state["successful"] == 1
    assert state["failed"] == 1
