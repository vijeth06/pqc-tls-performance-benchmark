#!/bin/bash
# Capture TLS 1.3 handshake packets using tshark

set -e

# Configuration
INTERFACE="${1:-lo}"
FILTER="${2:-port 8443 or port 8444 or port 8445 or port 8446}"
OUTPUT_FILE="${3:-/home/vijeth_b/pqc-tls-study/data/raw/capture_$(date +%Y%m%d_%H%M%S).pcap}"
DURATION="${4:-30}"

# Create output directory
mkdir -p "$(dirname "$OUTPUT_FILE")"

echo "=== Starting Packet Capture ==="
echo "Interface: $INTERFACE"
echo "Filter: $FILTER"
echo "Output: $OUTPUT_FILE"
echo "Duration: ${DURATION}s"

# Check if interface exists
if ! ip link show "$INTERFACE" >/dev/null 2>&1; then
    echo "Error: Interface $INTERFACE not found"
    exit 1
fi

# Start tshark capture in background
tshark -i "$INTERFACE" -f "$FILTER" -w "$OUTPUT_FILE" -a "duration:$DURATION" -Q &
TSHARK_PID=$!

# Give tshark time to start
sleep 2

# Check if tshark is still running
if ! kill -0 $TSHARK_PID 2>/dev/null; then
    echo "Error: tshark failed to start"
    exit 1
fi

echo "Capture started (PID: $TSHARK_PID)"
echo "Waiting for ${DURATION}s..."

# Wait for capture to complete
wait $TSHARK_PID
CAPTURE_EXIT=$?

if [ $CAPTURE_EXIT -eq 0 ]; then
    echo "Capture completed successfully"
else
    echo "Capture exited with code: $CAPTURE_EXIT"
fi

# Verify capture file
if [ -f "$OUTPUT_FILE" ]; then
    SIZE=$(stat -c%s "$OUTPUT_FILE")
    PACKETS=$(tshark -r "$OUTPUT_FILE" -Y "frame" -T fields -e frame.number 2>/dev/null | wc -l)
    echo "Capture file: $OUTPUT_FILE"
    echo "File size: $SIZE bytes"
    echo "Packets captured: $PACKETS"
else
    echo "Error: Capture file not created"
    exit 1
fi

echo "$OUTPUT_FILE"