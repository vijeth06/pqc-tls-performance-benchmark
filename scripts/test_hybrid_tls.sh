#!/bin/bash
# Test X25519MLKEM768 (Hybrid) + ML-DSA-65 TLS 1.3
set -e

OPENSSL="/usr/local/ssl-3.5.0/bin/openssl"
CONF="/home/vijeth_b/pqc-tls/openssl_pqc.cnf"
CERTS="/home/vijeth_b/pqc-tls/certs"
export OPENSSL_CONF="$CONF"
export LD_LIBRARY_PATH="/usr/local/ssl-3.5.0/lib64"

echo "=== Starting X25519MLKEM768 + ML-DSA-65 TLS 1.3 Server ==="
$OPENSSL s_server -cert "$CERTS/mldsa65_server.crt" -key "$CERTS/mldsa65_server.key" \
  -accept 8445 -tls1_3 -groups X25519MLKEM768 -www &
SERVER_PID=$!

sleep 3

echo "=== Testing X25519MLKEM768 + ML-DSA-65 TLS 1.3 Client ==="
$OPENSSL s_client -connect localhost:8445 -CAfile "$CERTS/mldsa65_ca.crt" -groups X25519MLKEM768 -tls1_3 <<< "GET / HTTP/1.0" 2>&1 | grep -E "(SSL handshake|New, TLS|Protocol:|Cipher is|Peer Temp Key)"

kill $SERVER_PID 2>/dev/null || true
wait $SERVER_PID 2>/dev/null || true