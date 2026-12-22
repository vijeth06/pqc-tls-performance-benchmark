#!/bin/bash
# Test HQC + SLH-DSA TLS 1.3
set -e

OPENSSL="/usr/local/ssl-3.5.0/bin/openssl"
CONF="/home/vijeth_b/pqc-tls/openssl_pqc.cnf"
CERTS="/home/vijeth_b/pqc-tls/certs"
export OPENSSL_CONF="$CONF"
export LD_LIBRARY_PATH="/usr/local/ssl-3.5.0/lib64"

echo "=== Starting HQC + SLH-DSA TLS 1.3 Server ==="
$OPENSSL s_server -cert "$CERTS/slhdsa_server.crt" -key "$CERTS/slhdsa_server.key" \
  -accept 8446 -tls1_3 -groups hqc1 -www &
SERVER_PID=$!

sleep 3

echo "=== Testing HQC + SLH-DSA TLS 1.3 Client ==="
$OPENSSL s_client -connect localhost:8446 -CAfile "$CERTS/slhdsa_ca.crt" -groups hqc1 -tls1_3 <<< "GET / HTTP/1.0" 2>&1 | grep -E "(SSL handshake|New, TLS|Protocol:|Cipher is|Peer Temp Key|error)"

kill $SERVER_PID 2>/dev/null || true
wait $SERVER_PID 2>/dev/null || true