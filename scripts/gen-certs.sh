#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CERT_DIR="${CERT_DIR:-${ROOT_DIR}/certs}"
DAYS="${CERT_DAYS:-825}"

mkdir -p "${CERT_DIR}"
chmod 755 "${CERT_DIR}"

need_openssl() {
  if ! command -v openssl >/dev/null 2>&1; then
    echo "openssl is required to generate lab certificates" >&2
    exit 1
  fi
}

write_if_missing() {
  local path="$1"
  shift
  if [[ -f "${path}" ]]; then
    return 0
  fi
  "$@"
}

generate_ca() {
  openssl req -x509 -newkey rsa:2048 -sha256 -days "${DAYS}" -nodes \
    -subj "/O=Credit Bureau Simulation Lab/OU=Synthetic/CN=lab-ca.local" \
    -keyout "${CERT_DIR}/ca.key" \
    -out "${CERT_DIR}/ca.crt"
}

generate_server() {
  openssl req -newkey rsa:2048 -sha256 -nodes \
    -subj "/O=Credit Bureau Simulation Lab/OU=Synthetic/CN=localhost" \
    -keyout "${CERT_DIR}/server.key" \
    -out "${CERT_DIR}/server.csr"
  cat > "${CERT_DIR}/server.ext" <<'EOF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,DNS:waf,IP:127.0.0.1
EOF
  openssl x509 -req -sha256 -days "${DAYS}" \
    -in "${CERT_DIR}/server.csr" \
    -CA "${CERT_DIR}/ca.crt" \
    -CAkey "${CERT_DIR}/ca.key" \
    -CAcreateserial \
    -extfile "${CERT_DIR}/server.ext" \
    -out "${CERT_DIR}/server.crt"
  rm -f "${CERT_DIR}/server.csr" "${CERT_DIR}/server.ext"
}

generate_client() {
  openssl req -newkey rsa:2048 -sha256 -nodes \
    -subj "/O=Credit Bureau Simulation Lab/OU=Synthetic/CN=furnisher.lab.local" \
    -keyout "${CERT_DIR}/client.key" \
    -out "${CERT_DIR}/client.csr"
  cat > "${CERT_DIR}/client.ext" <<'EOF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=clientAuth
subjectAltName=DNS:furnisher.lab.local
EOF
  openssl x509 -req -sha256 -days "${DAYS}" \
    -in "${CERT_DIR}/client.csr" \
    -CA "${CERT_DIR}/ca.crt" \
    -CAkey "${CERT_DIR}/ca.key" \
    -CAcreateserial \
    -extfile "${CERT_DIR}/client.ext" \
    -out "${CERT_DIR}/client.crt"
  rm -f "${CERT_DIR}/client.csr" "${CERT_DIR}/client.ext"
}

generate_jwt_keys() {
  openssl genrsa -out "${CERT_DIR}/jwt-rs256.key" 2048
  openssl rsa -in "${CERT_DIR}/jwt-rs256.key" -pubout -out "${CERT_DIR}/jwt-rs256.pub"
}

need_openssl

write_if_missing "${CERT_DIR}/ca.crt" generate_ca
write_if_missing "${CERT_DIR}/server.crt" generate_server
write_if_missing "${CERT_DIR}/client.crt" generate_client
write_if_missing "${CERT_DIR}/jwt-rs256.key" generate_jwt_keys

# Unprivileged lab containers must read the mounted PEMs. The directory stays
# gitignored and is never committed.
chmod 644 "${CERT_DIR}"/*.key "${CERT_DIR}"/*.crt "${CERT_DIR}/jwt-rs256.pub"

echo "Lab certificates ready in ${CERT_DIR}"
echo "  CA:     ${CERT_DIR}/ca.crt"
echo "  Server: ${CERT_DIR}/server.crt (localhost / 127.0.0.1)"
echo "  Client: ${CERT_DIR}/client.crt (furnisher.lab.local)"
echo "  JWT:    ${CERT_DIR}/jwt-rs256.key"
