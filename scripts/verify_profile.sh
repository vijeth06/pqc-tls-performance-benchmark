#!/bin/bash
# Verify network impairment is correctly applied

set -e

CONFIG_FILE="/home/vijeth_b/pqc-tls-study/config/network_profiles.yaml"
INTERFACE="${1:-eth0}"
PROFILE="${2:-clean_lan}"

# Parse expected values from config
EXPECTED=$(python3 <<EOF
import yaml
import sys

with open('$CONFIG_FILE', 'r') as f:
    config = yaml.safe_load(f)

profile = config['network_profiles'].get('$PROFILE')
if not profile:
    print(f"Error: Profile '$PROFILE' not found", file=sys.stderr)
    sys.exit(1)

print(f"expected_delay={profile['delay_ms']}")
print(f"expected_loss={profile['loss_percent']}")
print(f"expected_jitter={profile.get('jitter_ms', 0)}")
EOF
)

eval $EXPECTED

echo "=== Verifying Network Profile: $PROFILE on $INTERFACE ==="

# Check tc qdisc
TC_OUTPUT=$(tc qdisc show dev "$INTERFACE" | grep netem)
if [ -z "$TC_OUTPUT" ]; then
    if [ "$expected_delay" -eq 0 ] && [ "$expected_loss" -eq 0 ]; then
        echo "✓ Clean LAN profile verified (no netem qdisc)"
        exit 0
    else
        echo "✗ No netem qdisc found on $INTERFACE"
        echo "  Expected: delay=${expected_delay}ms, loss=${expected_loss}%"
        exit 1
    fi
fi

echo "Active qdisc: $TC_OUTPUT"

# Extract actual values from tc output
ACTUAL_DELAY=$(echo "$TC_OUTPUT" | grep -oP 'delay \K[\d.]+' | head -1 | cut -d'.' -f1)
ACTUAL_LOSS=$(echo "$TC_OUTPUT" | grep -oP 'loss \K[\d.]+' | head -1 | cut -d'.' -f1)

# Verify delay
if [ -n "$ACTUAL_DELAY" ] && [ "$ACTUAL_DELAY" -ne "$expected_delay" ]; then
    echo "✗ Delay mismatch: expected ${expected_delay}ms, got ${ACTUAL_DELAY}ms"
    exit 1
elif [ -n "$ACTUAL_DELAY" ]; then
    echo "✓ Delay: ${ACTUAL_DELAY}ms (expected ${expected_delay}ms)"
fi

# Verify loss
if [ -n "$ACTUAL_LOSS" ] && [ "$ACTUAL_LOSS" -ne "$expected_loss" ]; then
    echo "✗ Loss mismatch: expected ${expected_loss}%, got ${ACTUAL_LOSS}%"
    exit 1
elif [ -n "$ACTUAL_LOSS" ]; then
    echo "✓ Loss: ${ACTUAL_LOSS}% (expected ${expected_loss}%)"
fi

# Ping test for latency verification
if [ "$expected_delay" -gt 0 ]; then
    echo ""
    echo "Ping test (5 packets to localhost):"
    PING_OUTPUT=$(ping -c 5 -W 2 127.0.0.1 2>/dev/null)
    AVG_RTT=$(echo "$PING_OUTPUT" | grep "rtt min/avg/max" | sed 's/.*= //' | cut -d'/' -f2)
    if [ -n "$AVG_RTT" ]; then
        # Expected RTT increase = 2 * delay_ms (round trip)
        EXPECTED_RTT_INCREASE=$((expected_delay * 2))
        echo "Average RTT: ${AVG_RTT}ms"
        echo "Expected RTT increase from netem: ~${EXPECTED_RTT_INCREASE}ms"
        # Note: baseline localhost RTT is ~0.05ms
        BASELINE_RTT=0.1
        ACTUAL_INCREASE=$(echo "$AVG_RTT - $BASELINE_RTT" | bc -l 2>/dev/null || echo "$AVG_RTT")
        echo "Actual RTT increase: ~${ACTUAL_INCREASE}ms"
    fi
fi

echo ""
echo "✓ Network profile verification passed"