#!/bin/bash
# Debug TLS server/client manually

set -e

OPENSSL="/usr/local/ssl-3.5.0/bin/openssl"
CONF="/home/vijeth_b/pqc-tls-study/openssl/openssl_pqc.cnf"
export OPENSSL_CONF="$CONF"
export LD_LIBRARY_PATH="/usr/local/ssl-3.5.0/lib64"

CERTS="/home/vijeth_b/pqc-tls-study/certificates"

echo "=== Testing Classical TLS ==="
echo "Starting server on port 8443..."
$OPENSSL s_server -cert "$CERTS/server/classical/fullchain.crt" -key "$CERTS/server/classical/server.key" -accept 8443 -tls1_3 -groups X25519 -www &
SERVER_PID=$!

sleep 3

echo "Running client..."
$OPENSSL s_client -connect localhost:8443 -CAfile "$CERTS/root/classical/ca.crt" -groups X25519 -tls1_3 -quiet <<< "GET / HTTP/1.0" 2>&1 | head -30

kill $SERVER_PID 2>/dev/null || true
wait $SERVER_PID 2>/dev/null || true