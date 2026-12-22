#!/bin/bash
set -e

OPENSSL="/usr/local/ssl-3.5.0/bin/openssl"
CONF="/home/vijeth_b/pqc-tls/openssl_pqc.cnf"
CERTS_DIR="/home/vijeth_b/pqc-tls/certs"
export OPENSSL_CONF="$CONF"
export LD_LIBRARY_PATH="/usr/local/ssl-3.5.0/lib64"

mkdir -p "$CERTS_DIR"

echo "=== Generating Classical Root CA (ECDSA P-256) ==="
$OPENSSL ecparam -name secp256r1 -genkey -out "$CERTS_DIR/classical_ca.key"
$OPENSSL req -x509 -new -key "$CERTS_DIR/classical_ca.key" \
  -out "$CERTS_DIR/classical_ca.crt" \
  -days 365 -subj "/CN=Classical Root CA"

echo "=== Generating Classical Server Cert ==="
$OPENSSL ecparam -name secp256r1 -genkey -out "$CERTS_DIR/classical_server.key"
$OPENSSL req -new -key "$CERTS_DIR/classical_server.key" \
  -out "$CERTS_DIR/classical_server.csr" \
  -subj "/CN=localhost"
$OPENSSL x509 -req -in "$CERTS_DIR/classical_server.csr" \
  -CA "$CERTS_DIR/classical_ca.crt" -CAkey "$CERTS_DIR/classical_ca.key" \
  -CAcreateserial -out "$CERTS_DIR/classical_server.crt" \
  -days 365 -sha256

echo "=== Generating ML-DSA-65 Root CA ==="
$OPENSSL genpkey -algorithm mldsa65 -out "$CERTS_DIR/mldsa65_ca.key"
$OPENSSL req -x509 -new -key "$CERTS_DIR/mldsa65_ca.key" \
  -out "$CERTS_DIR/mldsa65_ca.crt" \
  -days 365 -subj "/CN=ML-DSA-65 Root CA"

echo "=== Generating ML-DSA-65 Server Cert ==="
$OPENSSL genpkey -algorithm mldsa65 -out "$CERTS_DIR/mldsa65_server.key"
$OPENSSL req -new -key "$CERTS_DIR/mldsa65_server.key" \
  -out "$CERTS_DIR/mldsa65_server.csr" \
  -subj "/CN=localhost"
$OPENSSL x509 -req -in "$CERTS_DIR/mldsa65_server.csr" \
  -CA "$CERTS_DIR/mldsa65_ca.crt" -CAkey "$CERTS_DIR/mldsa65_ca.key" \
  -CAcreateserial -out "$CERTS_DIR/mldsa65_server.crt" \
  -days 365 -sha256

echo "=== Generating SLH-DSA-SHA2-128f Root CA ==="
$OPENSSL genpkey -algorithm slh-dsa-sha2-128f -out "$CERTS_DIR/slhdsa_ca.key"
$OPENSSL req -x509 -new -key "$CERTS_DIR/slhdsa_ca.key" \
  -out "$CERTS_DIR/slhdsa_ca.crt" \
  -days 365 -subj "/CN=SLH-DSA Root CA"

echo "=== Generating SLH-DSA-SHA2-128f Server Cert ==="
$OPENSSL genpkey -algorithm slh-dsa-sha2-128f -out "$CERTS_DIR/slhdsa_server.key"
$OPENSSL req -new -key "$CERTS_DIR/slhdsa_server.key" \
  -out "$CERTS_DIR/slhdsa_server.csr" \
  -subj "/CN=localhost"
$OPENSSL x509 -req -in "$CERTS_DIR/slhdsa_server.csr" \
  -CA "$CERTS_DIR/slhdsa_ca.crt" -CAkey "$CERTS_DIR/slhdsa_ca.key" \
  -CAcreateserial -out "$CERTS_DIR/slhdsa_server.crt" \
  -days 365 -sha256

echo "=== All certificates generated ==="
ls -la "$CERTS_DIR/"