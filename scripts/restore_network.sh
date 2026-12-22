#!/bin/bash
# Restore network to original state (remove netem)

set -e

INTERFACE="${1:-eth0}"

echo "=== Restoring Network for Interface: $INTERFACE ==="

# Check if interface exists
if ! ip link show "$INTERFACE" >/dev/null 2>&1; then
    echo "Warning: Interface $INTERFACE not found"
    exit 0
fi

# Show current qdisc
echo "Current qdisc:"
tc qdisc show dev "$INTERFACE"

# Remove all qdiscs from interface
echo "Removing qdisc..."
sudo tc qdisc del dev "$INTERFACE" root 2>/dev/null || true
sudo tc qdisc del dev "$INTERFACE" ingress 2>/dev/null || true

# Verify removal
echo "After cleanup:"
tc qdisc show dev "$INTERFACE"

echo "Network restored to default state"