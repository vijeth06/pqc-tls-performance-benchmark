#!/usr/bin/env python3
"""Apply, inspect, and restore the study's three loopback netem profiles."""

import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import yaml


PROJECT_ROOT = Path(__file__).resolve().parents[1]
INTERFACE = "lo"


def run(command, timeout=30):
    return subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def restore():
    current = run(["sudo", "-n", "tc", "qdisc", "show", "dev", INTERFACE])
    if current.returncode != 0:
        raise RuntimeError(current.stderr.strip())
    if "noqueue" in current.stdout:
        return
    deleted = run(["sudo", "-n", "tc", "qdisc", "del", "dev", INTERFACE, "root"])
    if deleted.returncode != 0:
        raise RuntimeError(deleted.stderr.strip())


def apply_profile(profile):
    restore()
    delay = int(profile["delay_ms"])
    loss = int(profile["loss_percent"])
    jitter = int(profile["jitter_ms"])
    correlation = int(profile["correlation_percent"])
    reorder = int(profile["reorder_percent"])
    duplicate = int(profile["duplicate_percent"])
    limit = int(profile["limit_packets"])

    if not any((delay, loss, jitter, reorder, duplicate)):
        return

    command = [
        "sudo", "-n", "tc", "qdisc", "add",
        "dev", INTERFACE, "root", "netem",
    ]
    if delay:
        command.extend(["delay", f"{delay}ms"])
        if jitter:
            command.extend([f"{jitter}ms", f"{correlation}%"])
    if loss:
        command.extend(["loss", "random", f"{loss}%"])
        if correlation:
            command.append(f"{correlation}%")
    if reorder:
        command.extend(["reorder", f"{reorder}%"])
    if duplicate:
        command.extend(["duplicate", f"{duplicate}%"])
    command.extend(["limit", str(limit)])

    result = run(command)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip())


def main():
    initial = run(["sudo", "-n", "tc", "qdisc", "show", "dev", INTERFACE])
    if initial.returncode != 0:
        raise RuntimeError(initial.stderr.strip())
    if "netem" in initial.stdout:
        raise RuntimeError(
            "Loopback already has netem active; restore it before validation"
        )

    with (PROJECT_ROOT / "config" / "network_profiles.yaml").open() as file:
        profiles = yaml.safe_load(file)["network_profiles"]

    evidence = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "interface": INTERFACE,
        "initial_qdisc": initial.stdout.strip(),
        "profiles": [],
        "restored_qdisc": "",
    }

    try:
        for name in ("clean_lan", "normal_4g_wifi", "congested_mobile"):
            profile = profiles[name]
            apply_profile(profile)

            show = run(["sudo", "-n", "tc", "qdisc", "show", "dev", INTERFACE])
            stats = run(["sudo", "-n", "tc", "-s", "qdisc", "show", "dev", INTERFACE])
            ping = run(["ping", "-c", "5", "127.0.0.1"], timeout=30)

            evidence["profiles"].append({
                "name": name,
                "configured": profile,
                "qdisc_show": show.stdout.strip(),
                "qdisc_show_stderr": show.stderr.strip(),
                "qdisc_stats": stats.stdout.strip(),
                "ping_output": ping.stdout.strip(),
                "ping_stderr": ping.stderr.strip(),
            })
    finally:
        restore()

    final = run(["sudo", "-n", "tc", "qdisc", "show", "dev", INTERFACE])
    final_stats = run(["sudo", "-n", "tc", "-s", "qdisc", "show", "dev", INTERFACE])
    evidence["restored_qdisc"] = final.stdout.strip()
    evidence["restored_stats"] = final_stats.stdout.strip()

    if "noqueue" not in final.stdout:
        raise RuntimeError("Loopback netem was not restored to noqueue")

    output_dir = PROJECT_ROOT / "reports" / "network"
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "network_validation.json"
    json_path.write_text(json.dumps(evidence, indent=2), encoding="utf-8")

    text_path = output_dir / "network_validation.txt"
    lines = [
        f"Timestamp: {evidence['timestamp']}",
        f"Interface: {INTERFACE}",
        f"Initial qdisc: {evidence['initial_qdisc']}",
        "",
    ]
    for profile_result in evidence["profiles"]:
        lines.append(f"Profile: {profile_result['name']}")
        lines.append(json.dumps(profile_result["configured"], sort_keys=True))
        lines.append(profile_result["qdisc_show"])
        lines.append(profile_result["qdisc_stats"])
        lines.append(profile_result["ping_output"])
        lines.append("")
    lines.append(f"Restored qdisc: {evidence['restored_qdisc']}")
    lines.append(evidence["restored_stats"])
    text_path.write_text("\n".join(lines), encoding="utf-8")

    print(json.dumps({
        "validation_status": "passed",
        "initial_qdisc": evidence["initial_qdisc"],
        "restored_qdisc": evidence["restored_qdisc"],
        "json_output": str(json_path),
        "text_output": str(text_path),
    }, indent=2))


if __name__ == "__main__":
    main()
