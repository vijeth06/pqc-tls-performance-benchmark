#!/bin/bash
# Test ML-KEM-768 + ML-DSA-65 TLS 1.3
set -e

OPENSSL="/usr/local/ssl-3.5.0/bin/openssl"
CONF="/home/vijeth_b/pqc-tls/openssl_pqc.cnf"
CERTS="/home/vijeth_b/pqc-tls/certs"
export OPENSSL_CONF="$CONF"
export LD_LIBRARY_PATH="/usr/local/ssl-3.5.0/lib64"

echo "=== Starting ML-KEM-768 + ML-DSA-65 TLS 1.3 Server ==="
$OPENSSL s_server -cert "$CERTS/mldsa65_server.crt" -key "$CERTS/mldsa65_server.key" \
  -accept 8444 -tls1_3 -groups mlkem768 -www &
SERVER_PID=$!

sleep 3

echo "=== Testing ML-KEM-768 + ML-DSA-65 TLS 1.3 Client ==="
$OPENSSL s_client -connect localhost:8444 -CAfile "$CERTS/mldsa65_ca.crt" -groups mlkem768 -tls1_3 <<< "GET / HTTP/1.0" 2>&1 | head -50

kill $SERVER_PID 2>/dev/null || true
wait $SERVER_PID 2>/dev/null || true