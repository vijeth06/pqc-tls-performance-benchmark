#!/usr/bin/env bash
set -eu

OPENSSL_PREFIX="${PQC_OPENSSL_PREFIX:-/home/vijeth_b/opt/openssl-4.1.1}"
SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUTPUT_DIR="$SOURCE_DIR/build"
mkdir -p "$OUTPUT_DIR"

gcc -std=c11 -O2 -Wall -Wextra \
  -I"$OPENSSL_PREFIX/include" \
  "$SOURCE_DIR/tls_timing_client.c" \
  -L"$OPENSSL_PREFIX/lib64" \
  -Wl,-rpath,"$OPENSSL_PREFIX/lib64" \
  -lssl -lcrypto \
  -o "$OUTPUT_DIR/tls_timing_client"
