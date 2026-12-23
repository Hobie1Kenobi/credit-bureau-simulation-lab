#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPORT_DIR="${ROOT_DIR}/scans/reports"
API_URL="${API_URL:-http://127.0.0.1:8000}"
OPENAPI_URL="${OPENAPI_URL:-${API_URL}/openapi.json}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"

is_local_url() {
  local url="$1"
  [[ "${url}" =~ ^https?://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?(/.*)?$ ]]
}

if ! is_local_url "${API_URL}" || ! is_local_url "${OPENAPI_URL}"; then
  echo "Refusing to scan non-local URLs. API=${API_URL} OPENAPI=${OPENAPI_URL}" >&2
  exit 1
fi

mkdir -p "${REPORT_DIR}"
JSON_REPORT="zap-api-${STAMP}.json"
HTML_REPORT="zap-api-${STAMP}.html"

docker_cmd() {
  if docker info >/dev/null 2>&1; then
    docker "$@"
  elif sudo docker info >/dev/null 2>&1; then
    sudo docker "$@"
  else
    echo "Docker is installed but the daemon is not reachable" >&2
    return 1
  fi
}

run_local_zap() {
  local status=0
  if command -v zap-api-scan.py >/dev/null 2>&1; then
    zap-api-scan.py -t "${OPENAPI_URL}" -f openapi \
      -J "${REPORT_DIR}/${JSON_REPORT}" -r "${REPORT_DIR}/${HTML_REPORT}" -I || status=$?
  elif command -v docker >/dev/null 2>&1; then
    docker_cmd run --rm --network host \
      -v "${REPORT_DIR}:/zap/wrk:rw" \
      ghcr.io/zaproxy/zaproxy:stable \
      zap-api-scan.py -t "${OPENAPI_URL}" -f openapi \
      -J "${JSON_REPORT}" -r "${HTML_REPORT}" -I || status=$?
  else
    echo "Neither zap-api-scan.py nor docker is available" >&2
    exit 1
  fi
  # zap-api-scan.py exits 1/2 when WARN/FAIL findings exist; keep reports and continue.
  if [[ "${status}" -gt 2 ]]; then
    echo "ZAP OpenAPI scan failed for ${OPENAPI_URL} with exit ${status}" >&2
    exit "${status}"
  fi
  if [[ ! -f "${REPORT_DIR}/${JSON_REPORT}" ]]; then
    echo "ZAP OpenAPI scan did not write ${JSON_REPORT}" >&2
    exit 1
  fi
}

echo "Running OWASP ZAP OpenAPI scan against ${OPENAPI_URL}"
run_local_zap

echo "ZAP API reports written under ${REPORT_DIR}"
ls -1 "${REPORT_DIR}"/zap-api-"${STAMP}".* || true
