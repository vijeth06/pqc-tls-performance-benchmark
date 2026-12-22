#!/bin/bash
# Test packet capture with tshark
set -e

OPENSSL="/usr/local/ssl-3.5.0/bin/openssl"
CONF="/home/vijeth_b/pqc-tls/openssl_pqc.cnf"
CERTS="/home/vijeth_b/pqc-tls/certs"
export OPENSSL_CONF="$CONF"
export LD_LIBRARY_PATH="/usr/local/ssl-3.5.0/lib64"

PCAP_FILE="/home/vijeth_b/pqc-tls/test_capture.pcap"

echo "=== Starting tshark capture ==="
tshark -i lo -f "port 8443" -w "$PCAP_FILE" &
TSHARK_PID=$!

sleep 2

echo "=== Running Classical TLS handshake ==="
$OPENSSL s_server -cert "$CERTS/classical_server.crt" -key "$CERTS/classical_server.key" \
  -accept 8443 -tls1_3 -groups X25519 -www &
SERVER_PID=$!

sleep 2

$OPENSSL s_client -connect localhost:8443 -CAfile "$CERTS/classical_ca.crt" -groups X25519 -tls1_3 <<< "GET / HTTP/1.0" 2>&1 | grep -E "(SSL handshake|New, TLS|Protocol:)"

sleep 2

kill $SERVER_PID 2>/dev/null || true
wait $SERVER_PID 2>/dev/null || true

sleep 1

kill $TSHARK_PID 2>/dev/null || true
wait $TSHARK_PID 2>/dev/null || true

echo "=== Analyzing capture ==="
tshark -r "$PCAP_FILE" -Y "tls.handshake" -T fields -e frame.number -e frame.time_relative -e tls.handshake.type -e tls.handshake.extensions_supported_group 2>&1 | head -20