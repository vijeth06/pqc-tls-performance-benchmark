#!/usr/bin/env python3
"""
Configuration validator for PQC TLS 1.3 Performance Study.
Validates all YAML config files and required paths before dashboard startup.
"""

import os
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import yaml

PROJECT_ROOT = Path(
    os.environ.get("PQC_TLS_STUDY_ROOT", str(Path(__file__).resolve().parent))
)
CONFIG_DIR = PROJECT_ROOT / "config"
OPENSSL_DIR = PROJECT_ROOT / "openssl"
CERT_DIR = Path(
    os.environ.get(
        "PQC_CERT_DIR", str(PROJECT_ROOT / "certificates" / "exact_slhdsa_4_1_1")
    )
)


class ConfigValidationError(Exception):
    """Raised when configuration validation fails."""
    pass


class ConfigValidator:
    """Validates project configuration files and paths."""

    REQUIRED_CONFIG_FILES = [
        "benchmark_config.yaml",
        "crypto_profiles.yaml",
        "network_profiles.yaml",
    ]

    REQUIRED_CRYPTO_KEYS = [
        "classical", "hybrid", "pure_pqc", "code_based",
    ]

    REQUIRED_NETWORK_KEYS = [
        "clean_lan", "normal_4g_wifi", "congested_mobile",
    ]

    def __init__(self, project_root: Optional[Path] = None):
        self.project_root = project_root or PROJECT_ROOT
        self.config_dir = self.project_root / "config"
        self.errors: List[str] = []
        self.warnings: List[str] = []

    def validate_all(self) -> bool:
        """Run all validation checks. Returns True if all pass."""
        self.errors = []
        self.warnings = []

        self._validate_config_files_exist()
        self._validate_crypto_profiles()
        self._validate_network_profiles()
        self._validate_benchmark_config()
        self._validate_openssl_config()
        self._validate_certificates()

        if self.errors:
            for err in self.errors:
                print(f"[CONFIG ERROR] {err}", file=sys.stderr)
            return False
        if self.warnings:
            for warn in self.warnings:
                print(f"[CONFIG WARN]  {warn}")
        return True

    def _validate_config_files_exist(self) -> None:
        for fname in self.REQUIRED_CONFIG_FILES:
            path = self.config_dir / fname
            if not path.exists():
                self.errors.append(f"Missing config file: {path}")

    def _load_yaml(self, fname: str) -> Optional[dict]:
        path = self.config_dir / fname
        if not path.exists():
            return None
        try:
            with open(path, "r") as f:
                return yaml.safe_load(f)
        except yaml.YAMLError as e:
            self.errors.append(f"Invalid YAML in {fname}: {e}")
            return None

    def _validate_crypto_profiles(self) -> None:
        data = self._load_yaml("crypto_profiles.yaml")
        if data is None:
            return
        profiles = data.get("crypto_profiles", {})
        for key in self.REQUIRED_CRYPTO_KEYS:
            if key not in profiles:
                self.errors.append(f"Missing crypto profile: {key}")
            else:
                p = profiles[key]
                for sub in ("key_exchange", "authentication", "tls"):
                    if sub not in p:
                        self.errors.append(f"Crypto profile '{key}' missing '{sub}' section")

    def _validate_network_profiles(self) -> None:
        data = self._load_yaml("network_profiles.yaml")
        if data is None:
            return
        profiles = data.get("network_profiles", {})
        for key in self.REQUIRED_NETWORK_KEYS:
            if key not in profiles:
                self.errors.append(f"Missing network profile: {key}")

    def _validate_benchmark_config(self) -> None:
        data = self._load_yaml("benchmark_config.yaml")
        if data is None:
            return
        bench = data.get("benchmark", {})
        if "repetitions" not in bench:
            self.errors.append("benchmark_config.yaml missing 'benchmark.repetitions'")
        elif not isinstance(bench["repetitions"], int) or bench["repetitions"] < 1:
            self.errors.append("benchmark_config.yaml 'benchmark.repetitions' must be a positive integer")

    def _validate_openssl_config(self) -> None:
        cnf = self.project_root / "openssl" / "openssl_pqc.cnf"
        if not cnf.exists():
            self.warnings.append(f"OpenSSL config not found: {cnf}")

    def _validate_certificates(self) -> None:
        for config_name in self.REQUIRED_CRYPTO_KEYS:
            root_ca = CERT_DIR / "root" / config_name / "ca.crt"
            server_cert = CERT_DIR / "server" / config_name / "server.crt"
            server_key = CERT_DIR / "server" / config_name / "server.key"
            if not root_ca.exists():
                self.warnings.append(f"Missing root CA cert: {root_ca}")
            if not server_cert.exists():
                self.warnings.append(f"Missing server cert: {server_cert}")
            if not server_key.exists():
                self.warnings.append(f"Missing server key: {server_key}")

    def get_summary(self) -> Dict:
        return {
            "valid": len(self.errors) == 0,
            "errors": self.errors,
            "warnings": self.warnings,
            "project_root": str(self.project_root),
        }


def validate_startup_config(project_root: Optional[Path] = None) -> Dict:
    """Convenience function: validate config and return summary dict."""
    validator = ConfigValidator(project_root)
    ok = validator.validate_all()
    return validator.get_summary()


if __name__ == "__main__":
    validator = ConfigValidator()
    ok = validator.validate_all()
    summary = validator.get_summary()
    print(f"Configuration valid: {ok}")
    if summary["errors"]:
        print(f"Errors ({len(summary['errors'])}):")
        for e in summary["errors"]:
            print(f"  - {e}")
    if summary["warnings"]:
        print(f"Warnings ({len(summary['warnings'])}):")
        for w in summary["warnings"]:
            print(f"  - {w}")
    sys.exit(0 if ok else 1)
