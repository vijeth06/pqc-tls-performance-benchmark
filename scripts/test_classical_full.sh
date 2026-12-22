#!/bin/bash
# Test classical TLS server/client

OPENSSL="/usr/bin/openssl"
CERTS="/home/vijeth_b/pqc-tls-study/certificates"
export LD_LIBRARY_PATH="/usr/local/ssl-3.5.0/lib64"
export OPENSSL_CONF="/home/vijeth_b/pqc-tls-study/openssl/openssl_pqc.cnf"

echo "=== Starting server ==="
$OPENSSL s_server -cert "$CERTS/server/classical/server.crt" -key "$CERTS/server/classical/server.key" \
  -accept 8443 -tls1_3 -groups X25519 -quiet &
SERVER_PID=$!

echo "Server PID: $SERVER_PID"
sleep 2

echo "=== Checking socket ==="
ss -tlnp | grep 8443

echo "=== Running client ==="
$OPENSSL s_client -connect localhost:8443 -CAfile "$CERTS/root/classical/ca.crt" \
  -groups X25519 -tls1_3 -quiet <<< "GET / HTTP/1.0"
CLIENT_EXIT=$?

echo "Client exit code: $CLIENT_EXIT"

kill $SERVER_PID 2>/dev/null
wait $SERVER_PID 2>/dev/null