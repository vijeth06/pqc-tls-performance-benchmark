#!/bin/bash
# Test Classical TLS 1.3 (X25519 + ECDSA)
set -e

OPENSSL="/usr/local/ssl-3.5.0/bin/openssl"
CONF="/home/vijeth_b/pqc-tls/openssl_pqc.cnf"
CERTS="/home/vijeth_b/pqc-tls/certs"
export OPENSSL_CONF="$CONF"
export LD_LIBRARY_PATH="/usr/local/ssl-3.5.0/lib64"

echo "=== Starting Classical TLS 1.3 Server (X25519 + ECDSA) ==="
$OPENSSL s_server -cert "$CERTS/classical_server.crt" -key "$CERTS/classical_server.key" \
  -accept 8443 -tls1_3 -groups X25519 -www &
SERVER_PID=$!

sleep 3

echo "=== Testing Classical TLS 1.3 Client ==="
$OPENSSL s_client -connect localhost:8443 -CAfile "$CERTS/classical_ca.crt" -groups X25519 -tls1_3 <<< "GET / HTTP/1.0" 2>&1 | head -50

kill $SERVER_PID 2>/dev/null || true
wait $SERVER_PID 2>/dev/null || true