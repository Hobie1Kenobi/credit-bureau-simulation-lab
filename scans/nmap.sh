#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPORT_DIR="${ROOT_DIR}/scans/reports"
TARGET="${TARGET:-127.0.0.1}"
PORTS="${PORTS:-5432,8000,8080,8443}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"

if [[ "${TARGET}" != "127.0.0.1" && "${TARGET}" != "localhost" && "${TARGET}" != "::1" ]]; then
  echo "Refusing to scan non-local target '${TARGET}'. This lab is localhost-only." >&2
  exit 1
fi

if ! command -v nmap >/dev/null 2>&1; then
  echo "nmap is required on PATH" >&2
  exit 1
fi

mkdir -p "${REPORT_DIR}"
OUT_BASE="${REPORT_DIR}/nmap-${STAMP}"

echo "Running local Nmap scan against ${TARGET} ports ${PORTS}"
nmap -sT -sV -Pn -p "${PORTS}" -oA "${OUT_BASE}" "${TARGET}"

echo "Nmap reports written:"
echo "  ${OUT_BASE}.nmap"
echo "  ${OUT_BASE}.xml"
echo "  ${OUT_BASE}.gnmap"
