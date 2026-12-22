#!/bin/bash
# Test HQC + Falcon-512 TLS 1.3 (both from oqsprovider)
set -e

OPENSSL="/usr/local/ssl-3.5.0/bin/openssl"
CONF="/home/vijeth_b/pqc-tls/openssl_pqc.cnf"
CERTS="/home/vijeth_b/pqc-tls/certs"
export OPENSSL_CONF="$CONF"
export LD_LIBRARY_PATH="/usr/local/ssl-3.5.0/lib64"

# Generate Falcon-512 certs
echo "=== Generating Falcon-512 Root CA ==="
$OPENSSL genpkey -algorithm falcon512 -out "$CERTS/falcon512_ca.key"
$OPENSSL req -x509 -new -key "$CERTS/falcon512_ca.key" \
  -out "$CERTS/falcon512_ca.crt" -days 365 -subj "/CN=Falcon-512 Root CA"

echo "=== Generating Falcon-512 Server Cert ==="
$OPENSSL genpkey -algorithm falcon512 -out "$CERTS/falcon512_server.key"
$OPENSSL req -new -key "$CERTS/falcon512_server.key" \
  -out "$CERTS/falcon512_server.csr" -subj "/CN=localhost"
$OPENSSL x509 -req -in "$CERTS/falcon512_server.csr" \
  -CA "$CERTS/falcon512_ca.crt" -CAkey "$CERTS/falcon512_ca.key" \
  -CAcreateserial -out "$CERTS/falcon512_server.crt" -days 365 -sha256

echo "=== Starting HQC + Falcon-512 TLS 1.3 Server ==="
$OPENSSL s_server -cert "$CERTS/falcon512_server.crt" -key "$CERTS/falcon512_server.key" \
  -accept 8447 -tls1_3 -groups hqc1 -www &
SERVER_PID=$!

sleep 3

echo "=== Testing HQC + Falcon-512 TLS 1.3 Client ==="
$OPENSSL s_client -connect localhost:8447 -CAfile "$CERTS/falcon512_ca.crt" -groups hqc1 -tls1_3 <<< "GET / HTTP/1.0" 2>&1 | grep -E "(SSL handshake|New, TLS|Protocol:|Cipher is|Peer Temp Key|error)"

kill $SERVER_PID 2>/dev/null || true
wait $SERVER_PID 2>/dev/null || true