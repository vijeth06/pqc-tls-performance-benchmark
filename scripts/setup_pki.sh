#!/bin/bash
# Generate Three-Tier PKI for all cryptographic configurations
# Root CA -> Intermediate CA -> Server Certificate

set -e

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="${PQC_TLS_STUDY_ROOT:-$(dirname "$SCRIPT_DIR")}"
OPENSSL="${PQC_OPENSSL_BIN:-$HOME/opt/openssl-4.1.1/bin/openssl}"
OPENSSL_PREFIX="${PQC_OPENSSL_PREFIX:-$(dirname "$(dirname "$OPENSSL")")}"
OQS_LIB="${PQC_OQS_LIB:-/usr/local/liboqs/lib}"
export OPENSSL_CONF="${OPENSSL_CONF:-$PROJECT_ROOT/openssl/openssl_pqc.cnf}"
export OPENSSL_MODULES="${OPENSSL_MODULES:-$OPENSSL_PREFIX/lib64/ossl-modules}"
export LD_LIBRARY_PATH="$OPENSSL_PREFIX/lib64:$OQS_LIB${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

BASE_DIR="${PQC_CERT_DIR:-$PROJECT_ROOT/certificates/exact_slhdsa_4_1_1}"

if [[ -e "$BASE_DIR" ]]; then
    echo "Refusing to overwrite existing PKI directory: $BASE_DIR" >&2
    exit 1
fi

if ! "$OPENSSL" list -providers | grep -q oqsprovider; then
    echo "oqs-provider is not loaded by $OPENSSL" >&2
    exit 1
fi

if ! "$OPENSSL" list -tls-groups | grep -q hqc1; then
    echo "HQC hqc1 is not available as a TLS group" >&2
    exit 1
fi

# Algorithm names for genpkey (different from group names)
# classical: ec with secp256r1 curve
# hybrid: mldsa65
# pure_pqc: mldsa65  
# code_based: slh-dsa-sha2-128f (native OpenSSL 4.1 TLS support)

declare -A GENPKEY_ALG=(
    ["classical"]="ec"
    ["hybrid"]="mldsa65"
    ["pure_pqc"]="mldsa65"
    ["code_based"]="slh-dsa-sha2-128f"
)

echo "=== Three-Tier PKI Generation ==="
echo "Base directory: $BASE_DIR"

mkdir -p "$BASE_DIR"

for CONFIG in classical hybrid pure_pqc code_based; do
    echo ""
    echo "========================================="
    echo "Generating PKI for: $CONFIG"
    echo "========================================="
    
    # Create directories
    ROOT_DIR="$BASE_DIR/root/$CONFIG"
    INTERMEDIATE_DIR="$BASE_DIR/intermediate/$CONFIG"
    SERVER_DIR="$BASE_DIR/server/$CONFIG"
    
    mkdir -p "$ROOT_DIR" "$INTERMEDIATE_DIR" "$SERVER_DIR"
    
    ALG="${GENPKEY_ALG[$CONFIG]}"
    
    # ========================================
    # 1. ROOT CA
    # ========================================
    echo "[1/3] Generating Root CA for $CONFIG..."
    
    # Root CA private key
    if [ "$CONFIG" = "classical" ]; then
        $OPENSSL ecparam -name secp256r1 -genkey -out "$ROOT_DIR/ca.key"
    else
        $OPENSSL genpkey -algorithm "$ALG" -out "$ROOT_DIR/ca.key"
    fi
    
    # Root CA certificate (self-signed)
    $OPENSSL req -x509 -new -key "$ROOT_DIR/ca.key" \
        -out "$ROOT_DIR/ca.crt" \
        -days 3650 \
        -subj "/CN=PQC-TLS Root CA ($CONFIG)" \
        -addext "basicConstraints=critical,CA:TRUE,pathlen:1" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -addext "subjectKeyIdentifier=hash"
    
    echo "  Root CA: $ROOT_DIR/ca.crt"
    
    # ========================================
    # 2. INTERMEDIATE CA
    # ========================================
    echo "[2/3] Generating Intermediate CA for $CONFIG..."
    
    # Intermediate CA private key
    if [ "$CONFIG" = "classical" ]; then
        $OPENSSL ecparam -name secp256r1 -genkey -out "$INTERMEDIATE_DIR/ca.key"
    else
        $OPENSSL genpkey -algorithm "$ALG" -out "$INTERMEDIATE_DIR/ca.key"
    fi
    
    # Intermediate CA CSR
    $OPENSSL req -new -key "$INTERMEDIATE_DIR/ca.key" \
        -out "$INTERMEDIATE_DIR/ca.csr" \
        -subj "/CN=PQC-TLS Intermediate CA ($CONFIG)"
    
    # Root CA signs Intermediate CA
    $OPENSSL x509 -req -in "$INTERMEDIATE_DIR/ca.csr" \
        -CA "$ROOT_DIR/ca.crt" -CAkey "$ROOT_DIR/ca.key" \
        -CAcreateserial -out "$INTERMEDIATE_DIR/ca.crt" \
        -days 1825 \
        -extfile /dev/stdin <<EOF
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF
    
    echo "  Intermediate CA: $INTERMEDIATE_DIR/ca.crt"
    
    # Create certificate chain
    cat "$INTERMEDIATE_DIR/ca.crt" "$ROOT_DIR/ca.crt" > "$INTERMEDIATE_DIR/chain.crt"
    
    # ========================================
    # 3. SERVER CERTIFICATE
    # ========================================
    echo "[3/3] Generating Server Certificate for $CONFIG..."
    
    # Server private key
    if [ "$CONFIG" = "classical" ]; then
        $OPENSSL ecparam -name secp256r1 -genkey -out "$SERVER_DIR/server.key"
    else
        $OPENSSL genpkey -algorithm "$ALG" -out "$SERVER_DIR/server.key"
    fi
    
    # Server CSR with SAN
    $OPENSSL req -new -key "$SERVER_DIR/server.key" \
        -out "$SERVER_DIR/server.csr" \
        -subj "/CN=localhost" \
        -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
    
    # Intermediate CA signs Server certificate
    $OPENSSL x509 -req -in "$SERVER_DIR/server.csr" \
        -CA "$INTERMEDIATE_DIR/ca.crt" -CAkey "$INTERMEDIATE_DIR/ca.key" \
        -CAcreateserial -out "$SERVER_DIR/server.crt" \
        -days 365 \
        -extfile /dev/stdin <<EOF
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
subjectAltName=DNS:localhost,IP:127.0.0.1
EOF
    
    # Send the server and intermediate certificates; the root remains the trust anchor.
    cat "$SERVER_DIR/server.crt" "$INTERMEDIATE_DIR/ca.crt" > "$SERVER_DIR/fullchain.crt"
    
    echo "  Server certificate: $SERVER_DIR/server.crt"
    echo "  Full chain: $SERVER_DIR/fullchain.crt"
    
    # Verify chain
    echo "[Verify] Validating certificate chain for $CONFIG..."
    $OPENSSL verify -CAfile "$ROOT_DIR/ca.crt" -untrusted "$INTERMEDIATE_DIR/ca.crt" "$SERVER_DIR/server.crt" && echo "  Chain validation passed"
    
    # Show certificate sizes
    echo "[Info] Certificate sizes for $CONFIG:"
    ls -lh "$ROOT_DIR/ca.crt" "$INTERMEDIATE_DIR/ca.crt" "$SERVER_DIR/server.crt" | awk '{print "  " $9 ": " $5}'
done

echo ""
echo "=== PKI Generation Complete ==="
echo "Structure:"
find "$BASE_DIR" -type f \( -name "*.crt" -o -name "*.key" \) | sort