#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPORT_DIR="${ROOT_DIR}/scans/reports"
TEMPLATE_DIR="${ROOT_DIR}/scans/nuclei-templates"
TARGET="${TARGET:-http://127.0.0.1:8080}"
API_TARGET="${API_TARGET:-http://127.0.0.1:8000}"
B2B_TARGET="${B2B_TARGET:-https://127.0.0.1:8443}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"

is_local_url() {
  local url="$1"
  [[ "${url}" =~ ^https?://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?(/.*)?$ ]]
}

if ! is_local_url "${TARGET}" || ! is_local_url "${API_TARGET}" || ! is_local_url "${B2B_TARGET}"; then
  echo "Refusing to scan non-local URLs. TARGET=${TARGET} API=${API_TARGET} B2B=${B2B_TARGET}" >&2
  exit 1
fi

if ! command -v nuclei >/dev/null 2>&1; then
  echo "nuclei is required on PATH" >&2
  exit 1
fi

mkdir -p "${REPORT_DIR}"
OUT_JSON="${REPORT_DIR}/nuclei-${STAMP}.json"
OUT_TXT="${REPORT_DIR}/nuclei-${STAMP}.txt"

echo "Running local Nuclei templates against ${TARGET}, ${API_TARGET}, and ${B2B_TARGET}"
set +e
nuclei -silent -duc \
  -t "${TEMPLATE_DIR}" \
  -u "${TARGET}" \
  -u "${API_TARGET}" \
  -u "${B2B_TARGET}" \
  -jsonl -o "${OUT_JSON}" | tee "${OUT_TXT}"
status=${PIPESTATUS[0]}
set -e

echo "Nuclei reports written:"
echo "  ${OUT_TXT}"
echo "  ${OUT_JSON}"
exit "${status}"
