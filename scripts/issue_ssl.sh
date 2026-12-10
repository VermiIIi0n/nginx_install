#!/usr/bin/env bash
set -euo pipefail

TLS_DIR="${TLS_DIR:-/usr/local/tls}"
CERT_DAYS="${CERT_DAYS:-1}"
DHPARAM_BITS="${DHPARAM_BITS:-2048}"

WORK_DIR="$(mktemp -d)"
chmod 700 "$WORK_DIR"
cleanup() {
    rm -rf "$WORK_DIR"
}
trap cleanup EXIT

# Generate an ephemeral CA private key kept strictly inside WORK_DIR and destroyed on exit.
openssl genrsa -out "$WORK_DIR/sample_ca.key" 4096
chmod 600 "$WORK_DIR/sample_ca.key"
openssl req \
    -new -x509 \
    -days "$CERT_DAYS" \
    -subj "/C=US/ST=Denial/L=Springfield/O=Dis/CN=ca.sample.com" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -key "$WORK_DIR/sample_ca.key" \
    -out "$WORK_DIR/sample_ca.pem"

# Generate short-lived server key and CSR.
openssl genrsa -out "$WORK_DIR/sample.key" 4096
chmod 600 "$WORK_DIR/sample.key"
openssl req -new \
    -key "$WORK_DIR/sample.key" \
    -out "$WORK_DIR/sample.csr" \
    -subj "/C=US/ST=Denial/L=Springfield/O=Dis/CN=sample.com"

cat > "$WORK_DIR/server_ext.cnf" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:sample.com,DNS:*.sample.com
EOF

openssl x509 -req \
    -in "$WORK_DIR/sample.csr" \
    -CA "$WORK_DIR/sample_ca.pem" \
    -CAkey "$WORK_DIR/sample_ca.key" \
    -CAcreateserial \
    -out "$WORK_DIR/sample.pem" \
    -days "$CERT_DAYS" \
    -extfile "$WORK_DIR/server_ext.cnf"

# Generate Diffie-Hellman parameters (unless explicitly skipped for fast fixture checks).
if [ "${SKIP_DHPARAM:-0}" != "1" ]; then
    openssl dhparam -out "$WORK_DIR/dhparam.pem" "$DHPARAM_BITS"
fi

# Deploy ONLY server credentials and the public CA certificate (never the CA private key,
# and never modifying the host system trust store).
mkdir -p "$TLS_DIR"
if [ "$(id -u)" -eq 0 ]; then
    install -m 0600 -o root -g root "$WORK_DIR/sample.key" "$TLS_DIR/sample.key"
    install -m 0644 -o root -g root "$WORK_DIR/sample.pem" "$TLS_DIR/sample.pem"
    install -m 0644 -o root -g root "$WORK_DIR/sample_ca.pem" "$TLS_DIR/sample_ca.pem"
    if [ "${SKIP_DHPARAM:-0}" != "1" ]; then
        install -m 0644 -o root -g root "$WORK_DIR/dhparam.pem" "$TLS_DIR/dhparam.pem"
    fi
else
    install -m 0600 "$WORK_DIR/sample.key" "$TLS_DIR/sample.key"
    install -m 0644 "$WORK_DIR/sample.pem" "$TLS_DIR/sample.pem"
    install -m 0644 "$WORK_DIR/sample_ca.pem" "$TLS_DIR/sample_ca.pem"
    if [ "${SKIP_DHPARAM:-0}" != "1" ]; then
        install -m 0644 "$WORK_DIR/dhparam.pem" "$TLS_DIR/dhparam.pem"
    fi
fi

echo "TLS certificate issued successfully!"
