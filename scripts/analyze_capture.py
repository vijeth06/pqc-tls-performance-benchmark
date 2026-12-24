#!/usr/bin/env python3
"""Produce whole-transaction and optional key-log-based TLS handshake metrics."""

import argparse
import json
import subprocess
from pathlib import Path
from typing import Dict, Optional


def run_tshark(pcap: Path, arguments):
    return subprocess.run(
        ["tshark", "-r", str(pcap), *arguments],
        capture_output=True,
        text=True,
        timeout=30,
    )


def whole_transaction(pcap: Path) -> Dict[str, int]:
    result = run_tshark(
        pcap,
        [
            "-Y", "tcp",
            "-T", "fields",
            "-e", "frame.number",
            "-e", "frame.len",
            "-e", "tcp.len",
            "-e", "tcp.analysis.retransmission",
        ],
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip())

    packet_count = 0
    retransmissions = 0
    frame_bytes = 0
    tcp_payload_bytes = 0
    for line in result.stdout.splitlines():
        fields = line.split("\t")
        fields.extend([""] * (4 - len(fields)))
        if not fields[0]:
            continue
        packet_count += 1
        if fields[1]:
            frame_bytes += int(fields[1])
        if fields[2]:
            tcp_payload_bytes += int(fields[2])
        if fields[3] == "1":
            retransmissions += 1
    if packet_count == 0:
        raise RuntimeError("PCAP contains no TCP packets")
    return {
        "whole_tcp_packet_count": packet_count,
        "whole_tcp_frame_bytes": frame_bytes,
        "whole_tcp_payload_bytes": tcp_payload_bytes,
        "whole_tcp_retransmissions": retransmissions,
    }


def handshake_analysis(pcap: Path, keylog: Optional[Path]) -> Dict[str, object]:
    if keylog is None:
        return {
            "handshake_status": "keylog_not_provided",
            "handshake_bearing_tcp_frame_count": None,
            "handshake_bearing_tcp_payload_bytes": None,
            "handshake_bearing_frame_bytes": None,
            "handshake_bearing_retransmissions": None,
            "message_types": {},
            "certificate_messages": None,
            "certificate_message_body_bytes": None,
            "certificate_list_bytes": None,
            "certificate_der_bytes": None,
        }
    if not keylog.is_file():
        return {
            "handshake_status": "keylog_missing",
            "handshake_bearing_tcp_frame_count": None,
            "handshake_bearing_tcp_payload_bytes": None,
            "handshake_bearing_frame_bytes": None,
            "handshake_bearing_retransmissions": None,
            "message_types": {},
            "certificate_messages": None,
            "certificate_message_body_bytes": None,
            "certificate_list_bytes": None,
            "certificate_der_bytes": None,
        }

    result = run_tshark(
        pcap,
        [
            "-o", f"tls.keylog_file:{keylog}",
            "-Y", "tls.handshake",
            "-T", "fields",
            "-e", "frame.number",
            "-e", "frame.len",
            "-e", "tcp.len",
            "-e", "tcp.analysis.retransmission",
            "-e", "tls.handshake.type",
            "-e", "tls.handshake.length",
            "-e", "tls.handshake.certificates_length",
            "-e", "tls.handshake.certificate_length",
        ],
    )
    if result.returncode != 0:
        return {
            "handshake_status": "tshark_error",
            "handshake_error": result.stderr.strip(),
            "handshake_bearing_tcp_frame_count": None,
            "handshake_bearing_tcp_payload_bytes": None,
            "handshake_bearing_frame_bytes": None,
            "handshake_bearing_retransmissions": None,
            "message_types": {},
            "certificate_messages": None,
            "certificate_message_body_bytes": None,
            "certificate_list_bytes": None,
            "certificate_der_bytes": None,
        }

    names = {
        "1": "ClientHello",
        "2": "ServerHello",
        "4": "NewSessionTicket",
        "8": "EncryptedExtensions",
        "11": "Certificate",
        "13": "CertificateRequest",
        "15": "CertificateVerify",
        "20": "Finished",
    }
    message_types: Dict[str, int] = {}
    frames = set()
    tcp_payload_bytes = 0
    frame_bytes = 0
    retransmissions = 0
    certificate_messages = 0
    certificate_message_body_bytes = 0
    certificate_list_bytes = 0
    certificate_der_bytes = 0
    protected_handshake_types = {"4", "8", "11", "13", "15", "20"}
    protected_handshake_seen = False

    for line in result.stdout.splitlines():
        fields = line.split("\t")
        fields.extend([""] * (8 - len(fields)))
        frame_number = fields[0]
        if not frame_number:
            continue
        frames.add(frame_number)
        if fields[1]:
            frame_bytes += int(fields[1])
        if fields[2]:
            tcp_payload_bytes += int(fields[2])
        if fields[3] == "1":
            retransmissions += 1
        types = [item for item in fields[4].split(",") if item]
        lengths = [item for item in fields[5].split(",") if item]
        for index, handshake_type in enumerate(types):
            name = names.get(handshake_type, f"Unknown-{handshake_type}")
            message_types[name] = message_types.get(name, 0) + 1
            if handshake_type in protected_handshake_types:
                protected_handshake_seen = True
            if handshake_type == "11":
                certificate_messages += 1
                if index < len(lengths):
                    certificate_message_body_bytes += int(lengths[index])
                for size in fields[6].split(","):
                    if size:
                        certificate_list_bytes += int(size)
                for size in fields[7].split(","):
                    if size:
                        certificate_der_bytes += int(size)

    status = (
        "decrypted"
        if protected_handshake_seen
        else "undecryptable"
    )
    return {
        "handshake_status": status,
        "handshake_bearing_tcp_frame_count": len(frames) if message_types else 0,
        "handshake_bearing_tcp_payload_bytes": (
            tcp_payload_bytes if message_types else 0
        ),
        "handshake_bearing_frame_bytes": frame_bytes if message_types else 0,
        "handshake_bearing_retransmissions": retransmissions if message_types else 0,
        "message_types": message_types,
        "certificate_messages": certificate_messages if message_types else 0,
        "certificate_message_body_bytes": (
            certificate_message_body_bytes if message_types else 0
        ),
        "certificate_list_bytes": certificate_list_bytes if message_types else 0,
        "certificate_der_bytes": certificate_der_bytes if message_types else 0,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap", type=Path)
    parser.add_argument("--keylog", type=Path)
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()

    if not args.pcap.is_file():
        parser.error("PCAP file is missing")

    result = {"pcap": str(args.pcap)}
    result.update(whole_transaction(args.pcap))
    result.update(handshake_analysis(args.pcap, args.keylog))

    text = json.dumps(result, indent=2)
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
