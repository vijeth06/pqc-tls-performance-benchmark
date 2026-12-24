#!/usr/bin/env python3
"""
Flask Web Dashboard for PQC TLS 1.3 Performance Study.
"""

import os
import secrets
import signal
import sys
import json
import csv
import math
import yaml
import subprocess
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Any

import pandas as pd

from flask import Flask, render_template, request, jsonify, send_file, send_from_directory, redirect, url_for, flash
from werkzeug.exceptions import NotFound

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from config_validator import PROJECT_ROOT, validate_startup_config

BASE_DIR = PROJECT_ROOT
sys.path.insert(0, str(BASE_DIR / "scripts"))
from run_corrected_600 import (
    CERT_DIR,
    OQS_LIB,
    OPENSSL,
    OPENSSL_LIB,
    apply_netem,
    preflight,
    restore_netem,
)

app = Flask(__name__)
app.secret_key = os.environ.get('FLASK_SECRET_KEY') or secrets.token_hex(32)

CONFIG_DIR = BASE_DIR / 'config'
DATA_DIR = BASE_DIR / 'data'
REPORTS_DIR = BASE_DIR / 'reports'
RAW_DIR = DATA_DIR / 'raw'
PROCESSED_DIR = DATA_DIR / 'processed'
SUMMARIES_DIR = DATA_DIR / 'summaries'
FIGURES_DIR = REPORTS_DIR / 'figures'
STATE_FILE = DATA_DIR / 'benchmark_state.json'
PRIMARY_DATASET_NAME = 'exact_slhdsa_600_openssl_4_1_1'
LATEST_DATASET_NAME = 'exact_slhdsa_600_openssl_4_1_1_timing_v3_20261223'
active_benchmark_processes = set()
active_benchmark_processes_lock = threading.Lock()
selected_dataset_name = (
    LATEST_DATASET_NAME
    if (DATA_DIR / LATEST_DATASET_NAME / 'benchmark_results.csv').is_file()
    else PRIMARY_DATASET_NAME
)
EXPECTED_CRYPTO = {
    'classical': ('X25519', 'ECDSA', 'X25519'),
    'hybrid': ('X25519MLKEM768', 'ML-DSA-65', 'X25519MLKEM768'),
    'pure_pqc': ('ML-KEM-768', 'ML-DSA-65', 'mlkem768'),
    'code_based': ('HQC', 'SLH-DSA-SHA2-128f', 'hqc1'),
}
EXPECTED_NETWORK = {
    'clean_lan': {
        'delay_ms': 0,
        'loss_percent': 0,
        'jitter_ms': 0,
        'correlation_percent': 0,
        'reorder_percent': 0,
        'duplicate_percent': 0,
    },
    'normal_4g_wifi': {
        'delay_ms': 50,
        'loss_percent': 1,
        'jitter_ms': 10,
        'correlation_percent': 25,
        'reorder_percent': 0,
        'duplicate_percent': 0,
    },
    'congested_mobile': {
        'delay_ms': 100,
        'loss_percent': 3,
        'jitter_ms': 20,
        'correlation_percent': 25,
        'reorder_percent': 0,
        'duplicate_percent': 0,
    },
}


def get_selected_dataset_name():
    candidate = (
        DATA_DIR / selected_dataset_name / "benchmark_results.csv"
    )
    if candidate.is_file():
        return selected_dataset_name
    return PRIMARY_DATASET_NAME


def get_available_datasets():
    datasets = []
    for csv_file in sorted(DATA_DIR.glob("*/benchmark_results.csv")):
        dataset_dir = csv_file.parent
        manifest_path = dataset_dir / "experiment_manifest.csv"
        manifest = {}
        if manifest_path.is_file():
            with manifest_path.open("r", newline="", encoding="utf-8") as file:
                reader = csv.DictReader(file)
                manifest = next(reader, {})
        try:
            frame = pd.read_csv(csv_file)
            row_count = len(frame)
            success_count = int((frame["status"] == "success").sum()) if "status" in frame else 0
            configs = sorted(frame["config_name"].dropna().unique().tolist()) if "config_name" in frame else []
            profiles = sorted(frame["network_profile"].dropna().unique().tolist()) if "network_profile" in frame else []
            validation_status = (
                "complete"
                if row_count == 600 and success_count == 600
                else "incomplete"
            )
        except Exception:
            row_count = 0
            success_count = 0
            configs = []
            profiles = []
            validation_status = "invalid"
        datasets.append({
            "dataset_name": dataset_dir.name,
            "experiment_id": manifest.get("dataset_id", dataset_dir.name),
            "creation_date": manifest.get("dataset_start_utc", ""),
            "openssl_version": manifest.get("openssl_version", "Unavailable"),
            "provider_version": manifest.get("oqs_provider_version", "Unavailable"),
            "schema_version": manifest.get("format_version", "legacy"),
            "row_count": row_count,
            "success_count": success_count,
            "configurations": configs,
            "network_profiles": profiles,
            "validation_status": validation_status,
            "selected": dataset_dir.name == get_selected_dataset_name(),
        })
    return sorted(datasets, key=lambda item: item["creation_date"] or item["dataset_name"], reverse=True)

def load_benchmark_state():
    """Load benchmark state from JSON file, or compute from CSV if not available."""
    # First try to load from saved state file
    if STATE_FILE.exists():
        try:
            with open(STATE_FILE, 'r') as f:
                state = json.load(f)
                # Ensure all required keys exist
                default_state = {
                    'running': False,
                    'current_run': 0,
                    'total_runs': 0,
                    'current_config': '',
                    'current_profile': '',
                    'current_repetition': 0,
                    'successful': 0,
                    'failed': 0,
                    'start_time': None,
                    'errors': [],
                    'full_experiment': False,
                    'stop_requested': False,
                }
                # Merge with defaults to ensure all keys exist
                for key, value in default_state.items():
                    if key not in state:
                        state[key] = value
                return state
        except Exception:
            pass
    
    # Fallback: compute from processed CSV
    return compute_state_from_csv()

def compute_state_from_csv():
    """Compute benchmark state from the primary independent dataset."""
    csv_path = DATA_DIR / get_selected_dataset_name() / 'benchmark_results.csv'
    default_state = {
        'running': False,
        'current_run': 0,
        'total_runs': 0,
        'current_config': '',
        'current_profile': '',
        'current_repetition': 0,
        'successful': 0,
        'failed': 0,
        'start_time': None,
        'errors': [],
        'full_experiment': False,
        'stop_requested': False,
    }
    
    if not csv_path.exists():
        return default_state
    
    try:
        import pandas as pd
        df = pd.read_csv(csv_path)
        total = len(df)
        successful = len(df[df['status'] == 'success'])
        failed = len(df[df['status'] == 'failed'])
        
        return {
            'running': False,
            'current_run': total,
            'total_runs': total,
            'current_config': '',
            'current_profile': '',
            'current_repetition': 0,
            'successful': int(successful),
            'failed': int(failed),
            'start_time': None,
            'errors': [],
            'full_experiment': False,
        }
    except Exception:
        return default_state

def save_benchmark_state(state):
    """Save benchmark state to JSON file."""
    try:
        STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        with open(STATE_FILE, 'w') as f:
            json.dump(state, f, indent=2)
    except Exception as e:
        print(f"Warning: Failed to save benchmark state: {e}")

# Initialize state from persistent storage
benchmark_state = load_benchmark_state()

def load_configs():
    """Load all configuration files."""
    configs = {}
    for config_file in ['benchmark_config.yaml', 'crypto_profiles.yaml', 'network_profiles.yaml']:
        path = CONFIG_DIR / config_file
        if path.exists():
            with open(path, 'r') as f:
                configs[config_file.replace('.yaml', '')] = yaml.safe_load(f)
    return configs


def validate_benchmark_profiles(crypto_configs, network_profiles):
    """Reject configurations outside the fixed study design."""
    if set(crypto_configs) != set(EXPECTED_CRYPTO):
        raise ValueError("Exactly the four specified cryptographic configurations are required")
    if set(network_profiles) != set(EXPECTED_NETWORK):
        raise ValueError("Exactly the three specified network profiles are required")
    for name, (kem, signature, group) in EXPECTED_CRYPTO.items():
        config = crypto_configs[name]
        if (
            config['key_exchange']['algorithm'] != kem
            or config['authentication']['algorithm'] != signature
            or config['tls']['groups'] != group
        ):
            raise ValueError(f"{name} does not match its required cryptographic model")
    for name, expected_profile in EXPECTED_NETWORK.items():
        profile = network_profiles[name]
        if any(
            int(profile[field]) != value
            for field, value in expected_profile.items()
        ):
            raise ValueError(f"{name} does not match its required network profile")

def get_available_results():
    """Get list of available result files."""
    results = []
    csv_files = set(RAW_DIR.glob('*benchmark*.csv'))
    csv_files.update(DATA_DIR.glob('*/benchmark_results.csv'))
    for csv_file in csv_files:
        stat = csv_file.stat()
        if csv_file.parent == RAW_DIR:
            download_url = f'/download/{csv_file.name}'
        else:
            dataset_name = csv_file.parent.name
            download_url = (
                f'/download/dataset/{dataset_name}/{csv_file.name}'
            )
        results.append({
            'name': csv_file.name,
            'path': str(csv_file),
            'download_url': download_url,
            'size': stat.st_size,
            'modified': datetime.fromtimestamp(stat.st_mtime).isoformat(),
        })
    return sorted(results, key=lambda x: x['modified'], reverse=True)

def get_available_plots():
    """Get list of available plot images."""
    plots = []
    dataset_name = get_selected_dataset_name()
    dataset_figures = DATA_DIR / dataset_name / 'figures'
    for img_file in dataset_figures.glob('*.png'):
        stat = img_file.stat()
        plots.append({
            'name': img_file.name,
            'path': f'/dataset-figures/{dataset_name}/{img_file.name}',
            'modified': datetime.fromtimestamp(stat.st_mtime).isoformat(),
        })
    return sorted(plots, key=lambda x: x['modified'], reverse=True)

def load_summary_stats():
    """Load statistical summary from CSV."""
    dataset_name = get_selected_dataset_name()
    summary_file = (
        DATA_DIR / dataset_name / 'summaries' / 'statistical_summary.csv'
    )
    if not summary_file.exists():
        csv_path = DATA_DIR / dataset_name / 'benchmark_results.csv'
        if not csv_path.is_file():
            return []
        frame = pd.read_csv(csv_path)
        fallback = []
        for (config, profile), group in frame.groupby(
            ['config_name', 'network_profile'],
            dropna=True,
        ):
            success = group[group['status'] == 'success']
            if 'tls_handshake_ms' in success.columns:
                latency = success['tls_handshake_ms'].dropna()
                if len(latency) == 0 and 'handshake_latency_ms' in success.columns:
                    latency = success['handshake_latency_ms'].dropna()
            elif 'handshake_latency_ms' in success.columns:
                latency = success['handshake_latency_ms'].dropna()
            else:
                latency = pd.Series(dtype=float)
            n_total = len(group)
            n_success = len(success)
            n_failed = n_total - n_success
            fallback.append({
                'config': config,
                'profile': profile,
                'n_total': n_total,
                'n_success': n_success,
                'n_failed': n_failed,
                'success_rate': n_success / n_total if n_total else 0.0,
                'median_latency_ms': float(latency.median()) if len(latency) else None,
                'mean_latency_ms': float(latency.mean()) if len(latency) else None,
                'min_latency_ms': float(latency.min()) if len(latency) else None,
                'max_latency_ms': float(latency.max()) if len(latency) else None,
                'p95_latency_ms': (
                    float(latency.sort_values().iloc[
                        max(0, math.ceil(0.95 * len(latency)) - 1)
                    ])
                    if len(latency) else None
                ),
                'p99_latency_ms': (
                    float(latency.sort_values().iloc[
                        max(0, math.ceil(0.99 * len(latency)) - 1)
                    ])
                    if len(latency) else None
                ),
                'stdev_latency_ms': (
                    float(latency.std(ddof=1)) if len(latency) > 1 else None
                ),
                'median_tcp_segments': (
                    float(group['tcp_segments'].median())
                    if 'tcp_segments' in group.columns else None
                ),
                'median_retransmissions': (
                    float(group['retransmissions'].median())
                    if 'retransmissions' in group.columns else None
                ),
                'median_packet_volume_bytes': (
                    float(group['packet_volume_bytes'].median())
                    if 'packet_volume_bytes' in group.columns else None
                ),
            })
        return fallback
    
    stats = []
    with open(summary_file, 'r') as f:
        reader = csv.DictReader(f)
        for row in reader:
            for field in ('n_total', 'n_success', 'n_failed'):
                if row.get(field):
                    row[field] = int(row[field])
            for field in (
                'success_rate',
                'median_latency_ms',
                'mean_latency_ms',
                'min_latency_ms',
                'max_latency_ms',
                'p95_latency_ms',
                'p99_latency_ms',
                'stdev_latency_ms',
                'median_tcp_segments',
                'median_retransmissions',
                'median_packet_volume_bytes',
            ):
                if row.get(field):
                    row[field] = float(row[field])
            stats.append(row)
    return stats


def load_primary_results():
    """Load individual benchmark rows from the verified primary dataset."""
    csv_path = DATA_DIR / get_selected_dataset_name() / 'benchmark_results.csv'
    if not csv_path.is_file():
        raise FileNotFoundError(f"Primary benchmark results not found: {csv_path}")
    return pd.read_csv(csv_path)


@app.route('/')
def index():
    """Dashboard home page."""
    configs = load_configs()
    crypto_configs = configs.get('crypto_profiles', {}).get('crypto_profiles', {})
    network_profiles = configs.get('network_profiles', {}).get('network_profiles', {})
    try:
        validate_benchmark_profiles(crypto_configs, network_profiles)
    except (KeyError, TypeError, ValueError) as error:
        return jsonify({'success': False, 'error': str(error)})
    
    return render_template('index.html', 
                         crypto_configs=crypto_configs,
                         network_profiles=network_profiles,
                         state=benchmark_state)

@app.route('/navigation')
def navigation():
    """Central entry point for dashboard pages and features."""
    return render_template('navigation.html', stats=load_summary_stats())


@app.route('/api/datasets', methods=['GET'])
def api_datasets():
    return jsonify({
        'success': True,
        'selected_dataset': get_selected_dataset_name(),
        'datasets': get_available_datasets(),
    })


@app.route('/api/datasets/select', methods=['POST'])
def api_select_dataset():
    global selected_dataset_name
    data = request.get_json(silent=True) or {}
    dataset_name = data.get('dataset_name')
    if not isinstance(dataset_name, str):
        return jsonify({'success': False, 'error': 'dataset_name is required'}), 400
    if dataset_name in {'.', '..'} or Path(dataset_name).name != dataset_name:
        return jsonify({'success': False, 'error': 'Invalid dataset name'}), 400
    csv_path = (DATA_DIR / dataset_name / 'benchmark_results.csv').resolve()
    data_root = DATA_DIR.resolve()
    if data_root not in csv_path.parents or not csv_path.is_file():
        return jsonify({'success': False, 'error': 'Dataset is unavailable'}), 404
    selected_dataset_name = dataset_name
    return jsonify({
        'success': True,
        'selected_dataset': dataset_name,
        'datasets': get_available_datasets(),
    })

@app.route('/api/state')
def api_state():
    """Get current benchmark state."""
    return jsonify(benchmark_state)

@app.route('/api/start_benchmark', methods=['POST'])
def start_benchmark():
    """Start benchmark execution."""
    global benchmark_state
    
    if benchmark_state['running']:
        return jsonify({'success': False, 'error': 'Benchmark already running'})
    
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({'success': False, 'error': 'Expected a JSON object'})
    config_name = data.get('config')
    profile_name = data.get('profile')
    full_experiment = data.get('full_experiment', False)
    packet_loss = data.get('packet_loss', -1)
    if not isinstance(full_experiment, bool):
        return jsonify({'success': False, 'error': 'full_experiment must be a boolean'})
    if (
        isinstance(packet_loss, bool)
        or not isinstance(packet_loss, int)
        or not -1 <= packet_loss <= 10
    ):
        return jsonify({'success': False, 'error': 'packet_loss must be -1 or between 0 and 10'})
    
    configs = load_configs()
    crypto_configs = configs.get('crypto_profiles', {}).get('crypto_profiles', {})
    network_profiles = configs.get('network_profiles', {}).get('network_profiles', {})
    
    if not full_experiment:
        if not isinstance(config_name, str) or config_name not in crypto_configs:
            return jsonify({'success': False, 'error': 'Select one valid cryptographic configuration'})
        if not isinstance(profile_name, str) or profile_name not in network_profiles:
            return jsonify({'success': False, 'error': 'Select one valid network profile'})
        repetitions = 1
    else:
        config_name = None
        profile_name = None
        repetitions = 50

    dataset_name = "dashboard_" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    
    benchmark_state = {
        'running': True,
        'current_run': 0,
        'total_runs': 600 if full_experiment else 1,
        'current_config': config_name or 'all',
        'current_profile': profile_name or 'all',
        'current_repetition': 0,
        'successful': 0,
        'failed': 0,
        'start_time': datetime.now().isoformat(),
        'errors': [],
        'full_experiment': full_experiment,
        'stop_requested': False,
        'dataset_id': dataset_name,
    }
    save_benchmark_state(benchmark_state)
    
    thread = threading.Thread(
        target=run_benchmark_thread,
        args=(
            config_name,
            profile_name,
            repetitions,
            full_experiment,
            packet_loss,
            dataset_name,
        ),
    )
    thread.daemon = True
    thread.start()
    
    return jsonify({
        'success': True,
        'message': 'Benchmark started',
        'dataset_id': dataset_name,
    })

@app.route('/api/stop_benchmark', methods=['POST'])
def stop_benchmark():
    """Stop benchmark execution."""
    global benchmark_state
    with active_benchmark_processes_lock:
        if not benchmark_state.get('running', False):
            return jsonify({
                'success': False,
                'error': 'No benchmark is currently running',
            }), 409
        benchmark_state['stop_requested'] = True
        processes = list(active_benchmark_processes)
    benchmark_state['interrupted'] = True
    save_benchmark_state(benchmark_state)
    failed_processes = [
        process.pid
        for process in processes
        if not _stop_benchmark_process_group(process)
    ]
    if failed_processes:
        message = (
            "Stop was requested, but process groups did not exit after "
            f"SIGINT/SIGTERM/SIGKILL: {failed_processes}"
        )
        benchmark_state['errors'].append(message)
        save_benchmark_state(benchmark_state)
        return jsonify({'success': False, 'error': message}), 500
    return jsonify({
        'success': True,
        'message': 'Stop requested; benchmark cleanup is in progress',
    })


def _process_group_exists(process):
    if not hasattr(os, 'killpg'):
        return process.poll() is None
    try:
        os.killpg(process.pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _signal_process_group(process, stop_signal):
    if process.poll() is not None and not _process_group_exists(process):
        return
    if hasattr(os, 'killpg'):
        try:
            os.killpg(process.pid, stop_signal)
            return
        except ProcessLookupError:
            return
    if os.name == 'nt':
        if process.poll() is None:
            if stop_signal == signal.SIGKILL:
                process.kill()
            else:
                process.terminate()
        return
    if process.poll() is None:
        process.send_signal(stop_signal)


def _wait_for_process_group(process, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        process.poll()
        if not _process_group_exists(process):
            return True
        time.sleep(0.05)
    process.poll()
    return not _process_group_exists(process)


def _stop_benchmark_process_group(process):
    _signal_process_group(process, signal.SIGINT)
    if _wait_for_process_group(process, 5):
        return True
    _signal_process_group(process, signal.SIGTERM)
    if _wait_for_process_group(process, 2):
        return True
    _signal_process_group(process, signal.SIGKILL)
    return _wait_for_process_group(process, 2)

def run_benchmark_thread(
    config_name,
    profile_name,
    repetitions,
    full_experiment,
    packet_loss=-1,
    dataset_name=None,
):
    """Run benchmark in background thread."""
    global benchmark_state
    netem_active = False

    try:
        configs = load_configs()
        crypto_configs = configs.get('crypto_profiles', {}).get('crypto_profiles', {})
        network_profiles = configs.get('network_profiles', {}).get('network_profiles', {})
        validate_benchmark_profiles(crypto_configs, network_profiles)

        if full_experiment:
            test_configs = list(crypto_configs)
            test_profiles = list(network_profiles)
            repetitions = 50
        else:
            test_configs = [config_name]
            test_profiles = [profile_name]
            repetitions = 1

        dataset_name = dataset_name or (
            "dashboard_" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        )
        if Path(dataset_name).name != dataset_name:
            raise ValueError("Dashboard dataset ID must be a directory name")
        dataset_dir = DATA_DIR / dataset_name
        if dataset_dir.exists() and any(dataset_dir.iterdir()):
            raise FileExistsError(f"Refusing to overwrite dashboard dataset: {dataset_dir}")

        openssl_version = preflight("lo")
        dataset_dir.mkdir(parents=True, exist_ok=True)
        (dataset_dir / "raw").mkdir(exist_ok=True)
        with (dataset_dir / "experiment_manifest.csv").open("w", newline="") as manifest:
            writer = csv.writer(manifest)
            writer.writerow([
                "format_version",
                "dataset_id",
                "dataset_start_utc",
                "openssl_binary",
                "openssl_version",
                "oqs_provider_version",
                "liboqs_version",
                "timing_schema_version",
                "network_interface",
                "host_address",
                "certificate_directory",
                "packet_loss_override_percent",
                "network_profiles_json",
            ])
            writer.writerow([
                3,
                dataset_name,
                datetime.now(timezone.utc).isoformat(),
                OPENSSL,
                openssl_version,
                "0.13.0-dev",
                "0.18.0-dev",
                2,
                "lo",
                "127.0.0.1",
                str(CERT_DIR),
                packet_loss,
                json.dumps(network_profiles, sort_keys=True),
            ])
        
        total_runs = len(test_configs) * len(test_profiles) * repetitions
        benchmark_state['total_runs'] = total_runs
        benchmark_state['current_run'] = 0
        save_benchmark_state(benchmark_state)
        
        for profile in test_profiles:
            profile_settings = dict(network_profiles[profile])
            if packet_loss >= 0:
                profile_settings['loss_percent'] = packet_loss
            apply_netem('lo', profile_settings)
            netem_active = True
            try:
                for config in test_configs:
                    for rep in range(1, repetitions + 1):
                        if (
                            not benchmark_state['running']
                            or benchmark_state.get('stop_requested', False)
                        ):
                            break

                        benchmark_state['current_config'] = config
                        benchmark_state['current_profile'] = profile
                        benchmark_state['current_repetition'] = rep
                        benchmark_state['current_run'] += 1
                        save_benchmark_state(benchmark_state)

                        success = run_single_test(
                            config,
                            profile,
                            rep,
                            dataset_name,
                            packet_loss if packet_loss >= 0 else None,
                        )
                        if success is None:
                            benchmark_state['current_run'] -= 1
                            break
                        if success:
                            benchmark_state['successful'] += 1
                        else:
                            benchmark_state['failed'] += 1
                        save_benchmark_state(benchmark_state)
                    if (
                        not benchmark_state['running']
                        or benchmark_state.get('stop_requested', False)
                    ):
                        break
            finally:
                restore_netem('lo')
                netem_active = False
            if (
                not benchmark_state['running']
                or benchmark_state.get('stop_requested', False)
            ):
                break
    except Exception as e:
        benchmark_state['errors'].append(f"Benchmark error: {str(e)}")
    finally:
        if netem_active:
            try:
                restore_netem('lo')
            except Exception as cleanup_error:
                benchmark_state['errors'].append(
                    f"Failed to restore loopback netem: {cleanup_error}"
                )
        benchmark_state['running'] = False
        save_benchmark_state(benchmark_state)


def run_single_test(
    config_name, profile_name, repetition, dataset_name, loss_percent=None
):
    """Run a single benchmark test."""
    try:
        port = {
            'classical': 8443,
            'hybrid': 8444,
            'pure_pqc': 8445,
            'code_based': 8446,
        }.get(config_name)
        if not port:
            raise ValueError(f"Unknown configuration: {config_name}")

        command = [
            sys.executable,
            str(BASE_DIR / 'benchmark' / 'single_test_runner.py'),
            '--config', config_name,
            '--profile', profile_name,
            '--repetition', str(repetition),
            '--port', str(port),
            '--dataset', dataset_name,
            '--host', '127.0.0.1',
        ]
        if loss_percent is not None:
            command.extend(['--loss-percent', str(loss_percent)])
        child_env = os.environ.copy()
        child_env.update({
            'PQC_TLS_STUDY_ROOT': str(BASE_DIR),
            'PQC_CERT_DIR': str(CERT_DIR),
            'PQC_OPENSSL_BIN': OPENSSL,
            'PQC_OPENSSL_LIB': str(OPENSSL_LIB),
            'PQC_OQS_LIB': OQS_LIB,
        })
        with active_benchmark_processes_lock:
            if benchmark_state.get('stop_requested', False):
                return None
            process = subprocess.Popen(
                command,
                env=child_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                cwd=str(BASE_DIR),
                start_new_session=True,
            )
            active_benchmark_processes.add(process)
        try:
            stdout, stderr = process.communicate(timeout=90)
        except subprocess.TimeoutExpired:
            if not _stop_benchmark_process_group(process):
                raise RuntimeError(
                    f"Benchmark subprocess group did not stop after timeout: {process.pid}"
                )
            stdout, stderr = process.communicate(timeout=10)
        finally:
            with active_benchmark_processes_lock:
                active_benchmark_processes.discard(process)
        result = subprocess.CompletedProcess(
            command,
            process.returncode,
            stdout=stdout,
            stderr=stderr,
        )
        if result.returncode != 0:
            error = (result.stdout + result.stderr).strip()[-1000:]
            benchmark_state['errors'].append(
                f"Test {config_name}/{profile_name}/rep{repetition}: {error}"
            )
            return False
        return True
    except Exception as e:
        benchmark_state['errors'].append(f"Test {config_name}/{profile_name}/rep{repetition}: {str(e)}")
        save_benchmark_state(benchmark_state)
        return False

@app.route('/results')
def results():
    """Results page."""
    stats = load_summary_stats()
    plots = get_available_plots()
    result_files = get_available_results()
    
    return render_template('results.html', 
                         stats=stats,
                         plots=plots,
                         result_files=result_files)

@app.route('/api/results')
def api_results():
    """Get results as JSON."""
    stats = load_summary_stats()
    return jsonify(stats)

@app.route('/download/<filename>')
def download_file(filename):
    """Download result file."""
    try:
        return send_from_directory(RAW_DIR, filename, as_attachment=True)
    except NotFound:
        return jsonify({'error': 'File not found'}), 404


@app.route('/download/dataset/<dataset>/<filename>')
def download_dataset_file(dataset, filename):
    """Download a result file from a named benchmark dataset."""
    if dataset in {'.', '..'} or filename in {'.', '..'}:
        return jsonify({'error': 'File not found'}), 404
    data_root = DATA_DIR.resolve()
    file_path = (DATA_DIR / dataset / filename).resolve()
    if data_root not in file_path.parents or not file_path.is_file():
        return jsonify({'error': 'File not found'}), 404
    return send_file(file_path, as_attachment=True)

@app.route('/figures/<filename>')
def serve_figure(filename):
    """Serve figure image."""
    try:
        return send_from_directory(FIGURES_DIR, filename)
    except NotFound:
        return jsonify({'error': 'File not found'}), 404


@app.route('/dataset-figures/<dataset>/<filename>')
def serve_dataset_figure(dataset, filename):
    """Serve plots generated within an individual benchmark dataset."""
    if dataset in {'.', '..'} or filename in {'.', '..'}:
        return jsonify({'error': 'File not found'}), 404
    data_root = DATA_DIR.resolve()
    file_path = (DATA_DIR / dataset / 'figures' / filename).resolve()
    if data_root not in file_path.parents or not file_path.is_file():
        return jsonify({'error': 'File not found'}), 404
    return send_file(file_path)

@app.route('/details/<config>/<profile>')
def details(config, profile):
    """Detailed view for a config/profile combination."""
    stats = load_summary_stats()
    
    # Find matching stat
    stat = None
    for s in stats:
        if s['config'] == config and s['profile'] == profile:
            stat = s
            break
    
    primary_rows = load_primary_results()
    runs = primary_rows[
        (primary_rows['config_name'] == config)
        & (primary_rows['network_profile'] == profile)
    ].to_dict(orient='records')
    
    return render_template('details.html', 
                         config=config,
                         profile=profile,
                         stat=stat,
                         runs=runs,
                         dataset_name=get_selected_dataset_name())

@app.route('/api/generate_plots', methods=['POST'])
def generate_plots():
    """Trigger plot generation."""
    try:
        dataset_name = get_selected_dataset_name()
        result = subprocess.run([
            sys.executable,
            str(BASE_DIR / 'scripts' / 'generate_corrected_reports.py'),
            '--dataset',
            dataset_name,
        ], capture_output=True, text=True, timeout=600, cwd=str(BASE_DIR))
        
        if result.returncode == 0:
            return jsonify({'success': True, 'message': 'Plots generated'})
        else:
            return jsonify({'success': False, 'error': result.stderr})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

@app.route('/api/generate_summary', methods=['POST'])
def generate_summary():
    """Trigger summary generation."""
    try:
        dataset_name = get_selected_dataset_name()
        result = subprocess.run([
            sys.executable,
            str(BASE_DIR / 'scripts' / 'generate_corrected_reports.py'),
            '--dataset',
            dataset_name,
        ], capture_output=True, text=True, timeout=600, cwd=str(BASE_DIR))
        
        if result.returncode == 0:
            return jsonify({'success': True, 'message': 'Summary generated'})
        else:
            return jsonify({'success': False, 'error': result.stderr})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


# ---------------------------------------------------------------------------
# Benchmark comparison across multiple runs (Task 16)
# ---------------------------------------------------------------------------

@app.route('/api/compare', methods=['GET'])
def api_compare():
    """Compare configuration/profile groups in the verified primary dataset."""
    try:
        dataset_name = get_selected_dataset_name()
        csv_path = DATA_DIR / dataset_name / 'benchmark_results.csv'
        if not csv_path.is_file():
            return jsonify({'success': False, 'error': 'No benchmark CSV files found'})

        combined = load_primary_results()

        # Group by config + profile for comparison
        comparison = []
        for (config, profile), group in combined.groupby(['config_name', 'network_profile']):
            success = group[group['status'] == 'success']
            if 'tls_handshake_ms' in success.columns:
                latencies = success['tls_handshake_ms'].dropna()
                if len(latencies) == 0:
                    latencies = success['handshake_latency_ms'].dropna()
            else:
                latencies = success['handshake_latency_ms'].dropna()
            ordered_latencies = latencies.sort_values()
            p95_index = max(0, math.ceil(0.95 * len(ordered_latencies)) - 1)
            comparison.append({
                'config': config,
                'profile': profile,
                'total_runs': len(group),
                'successful': int((group['status'] == 'success').sum()),
                'failed': int((group['status'] == 'failed').sum()),
                'median_latency_ms': float(latencies.median()) if len(latencies) else None,
                'mean_latency_ms': float(latencies.mean()) if len(latencies) else None,
                'min_latency_ms': float(latencies.min()) if len(latencies) else None,
                'max_latency_ms': float(latencies.max()) if len(latencies) else None,
                'p95_latency_ms': float(ordered_latencies.iloc[p95_index]) if len(latencies) else None,
                'source_files': [f'{dataset_name}/benchmark_results.csv'],
            })

        comparison.sort(key=lambda x: (x['config'], x['profile']))
        return jsonify({
            'success': True,
            'source_dataset': dataset_name,
            'comparison': comparison,
            'total_runs': int(len(combined)),
        })

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@app.route('/compare')
def compare():
    """Comparison page."""
    return render_template('compare.html')


# ---------------------------------------------------------------------------
# Excel data export
# ---------------------------------------------------------------------------

@app.route('/api/export/excel', methods=['GET'])
def export_excel():
    """Export benchmark results from the verified primary dataset to Excel."""
    try:
        dataset_name = get_selected_dataset_name()
        csv_path = DATA_DIR / dataset_name / 'benchmark_results.csv'
        if not csv_path.is_file():
            return jsonify({'error': 'Primary benchmark results are unavailable'}), 404

        combined = load_primary_results().assign(source_dataset=dataset_name)

        excel_path = DATA_DIR / 'benchmark_results_export.xlsx'
        DATA_DIR.mkdir(parents=True, exist_ok=True)

        with pd.ExcelWriter(excel_path, engine='openpyxl') as writer:
            combined.to_excel(writer, sheet_name='All Results', index=False)

            # Summary sheet
            if 'config_name' in combined.columns and 'network_profile' in combined.columns:
                summary_rows = []
                for (config, profile), group in combined.groupby(['config_name', 'network_profile']):
                    success = group[group['status'] == 'success']
                    if 'tls_handshake_ms' in success.columns:
                        latencies = success['tls_handshake_ms'].dropna()
                        if len(latencies) == 0:
                            latencies = success['handshake_latency_ms'].dropna()
                    else:
                        latencies = success['handshake_latency_ms'].dropna()
                    ordered_latencies = latencies.sort_values()
                    p95_index = max(0, math.ceil(0.95 * len(ordered_latencies)) - 1)
                    summary_rows.append({
                        'config': config,
                        'profile': profile,
                        'total_runs': len(group),
                        'successful': int((group['status'] == 'success').sum()),
                        'failed': int((group['status'] == 'failed').sum()),
                        'median_latency_ms': float(latencies.median()) if len(latencies) else None,
                        'mean_latency_ms': float(latencies.mean()) if len(latencies) else None,
                        'min_latency_ms': float(latencies.min()) if len(latencies) else None,
                        'max_latency_ms': float(latencies.max()) if len(latencies) else None,
                        'p95_latency_ms': float(ordered_latencies.iloc[p95_index]) if len(latencies) else None,
                        'source_dataset': dataset_name,
                    })
                summary_df = pd.DataFrame(summary_rows)
                summary_df.to_excel(writer, sheet_name='Summary', index=False)

        return send_file(excel_path, as_attachment=True, download_name='benchmark_results.xlsx')

    except Exception as e:
        return jsonify({'error': str(e)}), 500


if __name__ == '__main__':
    # Validate configuration before starting dashboard
    config_summary = validate_startup_config(PROJECT_ROOT)
    if not config_summary['valid']:
        print("Configuration validation failed. Dashboard may not work correctly.", file=sys.stderr)
        for err in config_summary['errors']:
            print(f"  ERROR: {err}", file=sys.stderr)
    for warn in config_summary['warnings']:
        print(f"  WARN: {warn}")

    # Ensure directories exist
    FIGURES_DIR.mkdir(parents=True, exist_ok=True)
    SUMMARIES_DIR.mkdir(parents=True, exist_ok=True)
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    app.run(
        host='127.0.0.1',
        port=5000,
        debug=os.environ.get('FLASK_DEBUG') == '1',
    )