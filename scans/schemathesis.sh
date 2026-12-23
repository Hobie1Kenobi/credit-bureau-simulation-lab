#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPORT_DIR="${ROOT_DIR}/scans/reports"
API_URL="${API_URL:-http://127.0.0.1:8000}"
OPENAPI_URL="${OPENAPI_URL:-${API_URL}/openapi.json}"
MAX_EXAMPLES="${MAX_EXAMPLES:-20}"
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
REPORT_TXT="${REPORT_DIR}/schemathesis-${STAMP}.txt"
REPORT_SUBDIR="${REPORT_DIR}/schemathesis-${STAMP}"

run_schemathesis() {
  local bin=""
  if command -v schemathesis >/dev/null 2>&1; then
    bin="schemathesis"
  elif [[ -x /tmp/lab-venv/bin/schemathesis ]]; then
    bin="/tmp/lab-venv/bin/schemathesis"
  else
    echo "schemathesis is required on PATH" >&2
    exit 1
  fi
  "${bin}" run "${OPENAPI_URL}" \
    --max-examples "${MAX_EXAMPLES}" \
    --checks not_a_server_error \
    --request-timeout 5 \
    --report ndjson \
    --report-dir "${REPORT_SUBDIR}"
}

echo "Running bounded Schemathesis OpenAPI checks against ${OPENAPI_URL}"
set +e
run_schemathesis | tee "${REPORT_TXT}"
status=${PIPESTATUS[0]}
set -e

echo "Schemathesis reports written:"
echo "  ${REPORT_TXT}"
echo "  ${REPORT_SUBDIR}"
exit "${status}"
