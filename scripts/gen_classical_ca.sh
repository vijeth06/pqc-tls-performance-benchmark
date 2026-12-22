#!/bin/bash
# Generate Classical Root CA (ECDSA P-256)
OPENSSL_CONF=/home/vijeth_b/pqc-tls/openssl_pqc.cnf \
LD_LIBRARY_PATH=/usr/local/ssl-3.5.0/lib64 \
/usr/local/ssl-3.5.0/bin/openssl req -x509 -newkey ec:secp256r1 \
  -keyout /home/vijeth_b/pqc-tls/certs/classical_ca.key \
  -out /home/vijeth_b/pqc-tls/certs/classical_ca.crt \
  -days 365 -subj "/CN=Classical Root CA" -nodes