#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPORT_DIR="${ROOT_DIR}/scans/reports"
PORTAL_URL="${PORTAL_URL:-http://127.0.0.1:8080}"
API_URL="${API_URL:-http://127.0.0.1:8000}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"

is_local_url() {
  local url="$1"
  [[ "${url}" =~ ^https?://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?(/.*)?$ ]]
}

if ! is_local_url "${PORTAL_URL}" || ! is_local_url "${API_URL}"; then
  echo "Refusing to scan non-local URLs. Portal=${PORTAL_URL} API=${API_URL}" >&2
  exit 1
fi

mkdir -p "${REPORT_DIR}"

run_zap() {
  local target="$1"
  local name="$2"
  local json_report="zap-${name}-${STAMP}.json"
  local html_report="zap-${name}-${STAMP}.html"

  local status=0
  if command -v zap-baseline.py >/dev/null 2>&1; then
    zap-baseline.py -t "${target}" -J "${REPORT_DIR}/${json_report}" -r "${REPORT_DIR}/${html_report}" -I || status=$?
  elif command -v docker >/dev/null 2>&1; then
    if docker info >/dev/null 2>&1; then
      docker run --rm --network host \
        -v "${REPORT_DIR}:/zap/wrk:rw" \
        ghcr.io/zaproxy/zaproxy:stable \
        zap-baseline.py -t "${target}" -J "${json_report}" -r "${html_report}" -I || status=$?
    else
      sudo docker run --rm --network host \
        -v "${REPORT_DIR}:/zap/wrk:rw" \
        ghcr.io/zaproxy/zaproxy:stable \
        zap-baseline.py -t "${target}" -J "${json_report}" -r "${html_report}" -I || status=$?
    fi
  else
    echo "Neither zap-baseline.py nor docker is available" >&2
    exit 1
  fi
  # zap-baseline.py exits 1/2 when WARN/FAIL findings exist; keep reports and continue.
  if [[ "${status}" -gt 2 ]]; then
    echo "ZAP scan failed for ${target} with exit ${status}" >&2
    exit "${status}"
  fi
}

echo "Running OWASP ZAP baseline against local portal and API"
run_zap "${PORTAL_URL}" "portal"
run_zap "${API_URL}" "api"
run_zap "${API_URL}/docs" "api-docs"

echo "ZAP reports written under ${REPORT_DIR}"
ls -1 "${REPORT_DIR}"/zap-*-"${STAMP}".* || true
