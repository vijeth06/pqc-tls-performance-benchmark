#!/bin/bash
# Apply network impairment profile using tc netem

set -e

# Load configuration
CONFIG_FILE="/home/vijeth_b/pqc-tls-study/config/network_profiles.yaml"

# Default interface
INTERFACE="${1:-eth0}"
PROFILE="${2:-clean_lan}"

# Parse YAML config (using python for robust parsing)
parse_profile() {
    python3 <<EOF
import yaml
import sys

with open('$CONFIG_FILE', 'r') as f:
    config = yaml.safe_load(f)

profile = config['network_profiles'].get('$PROFILE')
if not profile:
    print(f"Error: Profile '$PROFILE' not found", file=sys.stderr)
    sys.exit(1)

if not profile.get('enabled', True):
    print(f"Error: Profile '$PROFILE' is disabled", file=sys.stderr)
    sys.exit(1)

# Output as shell variables
print(f"DELAY_MS={profile['delay_ms']}")
print(f"LOSS_PERCENT={profile['loss_percent']}")
print(f"JITTER_MS={profile.get('jitter_ms', 0)}")
print(f"CORRELATION={profile.get('correlation_percent', 0)}")
print(f"REORDER={profile.get('reorder_percent', 0)}")
print(f"DUPLICATE={profile.get('duplicate_percent', 0)}")
print(f"LIMIT={profile.get('limit_packets', 1000)}")
EOF
}

# Get profile parameters
eval $(parse_profile)

echo "=== Applying Network Profile: $PROFILE ==="
echo "Interface: $INTERFACE"
echo "Delay: ${DELAY_MS}ms"
echo "Loss: ${LOSS_PERCENT}%"
echo "Jitter: ${JITTER_MS}ms"
echo "Correlation: ${CORRELATION}%"
echo "Limit: ${LIMIT} packets"

# Check if interface exists
if ! ip link show "$INTERFACE" >/dev/null 2>&1; then
    echo "Error: Interface $INTERFACE not found"
    echo "Available interfaces:"
    ip link show | grep -E '^[0-9]+:' | awk '{print "  " $2}' | sed 's/:$//'
    exit 1
fi

# Check for existing qdisc
EXISTING=$(tc qdisc show dev "$INTERFACE" | grep -v "noqueue" | head -1)
if [ -n "$EXISTING" ]; then
    echo "Existing qdisc found: $EXISTING"
    echo "Removing existing qdisc..."
    sudo tc qdisc del dev "$INTERFACE" root 2>/dev/null || true
fi

# Build tc command
if [ "$DELAY_MS" -eq 0 ] && [ "$LOSS_PERCENT" -eq 0 ]; then
    # Clean LAN - no impairment
    echo "Clean LAN profile - no netem applied"
    # Ensure no qdisc is present
    sudo tc qdisc del dev "$INTERFACE" root 2>/dev/null || true
else
    # Apply netem with all parameters
    CMD="tc qdisc add dev $INTERFACE root netem"
    
    if [ "$DELAY_MS" -gt 0 ]; then
        CMD="$CMD delay ${DELAY_MS}ms"
        if [ "$JITTER_MS" -gt 0 ]; then
            CMD="$CMD ${JITTER_MS}ms"
            if [ "$CORRELATION" -gt 0 ]; then
                CMD="$CMD ${CORRELATION}%"
            fi
        fi
    fi
    
    if [ "$LOSS_PERCENT" -gt 0 ]; then
        CMD="$CMD loss random ${LOSS_PERCENT}%"
        if [ "$CORRELATION" -gt 0 ]; then
            CMD="$CMD ${CORRELATION}%"
        fi
    fi
    
    if [ "$REORDER" -gt 0 ]; then
        CMD="$CMD reorder ${REORDER}%"
        if [ "$CORRELATION" -gt 0 ]; then
            CMD="$CMD ${CORRELATION}%"
        fi
    fi
    
    if [ "$DUPLICATE" -gt 0 ]; then
        CMD="$CMD duplicate ${DUPLICATE}%"
        if [ "$CORRELATION" -gt 0 ]; then
            CMD="$CMD ${CORRELATION}%"
        fi
    fi
    
    CMD="$CMD limit ${LIMIT}"
    
    echo "Running: sudo $CMD"
    sudo $CMD
fi

# Verify
echo ""
echo "=== Verification ==="
tc qdisc show dev "$INTERFACE"

# Quick ping test
echo ""
echo "Quick connectivity test (5 pings to localhost):"
ping -c 5 -W 2 127.0.0.1 2>/dev/null | tail -2 || echo "Ping test completed"