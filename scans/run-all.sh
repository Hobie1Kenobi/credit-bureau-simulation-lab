#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPORT_DIR="${ROOT_DIR}/scans/reports"
API_URL="${API_URL:-http://127.0.0.1:8000}"
WAF_URL="${WAF_URL:-http://127.0.0.1:8080}"
B2B_URL="${B2B_URL:-https://127.0.0.1:8443}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"

is_local_url() {
  local url="$1"
  [[ "${url}" =~ ^https?://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?(/.*)?$ ]]
}

if ! is_local_url "${API_URL}" || ! is_local_url "${WAF_URL}" || ! is_local_url "${B2B_URL}"; then
  echo "Refusing to scan non-local URLs. API=${API_URL} WAF=${WAF_URL} B2B=${B2B_URL}" >&2
  exit 1
fi

mkdir -p "${REPORT_DIR}"

run_step() {
  local name="$1"
  shift
  local log="${REPORT_DIR}/run-all-${name}-${STAMP}.log"
  echo "==> ${name}"
  set +e
  "$@" >"${log}" 2>&1
  local status=$?
  set -e
  echo "${status}" > "${REPORT_DIR}/run-all-${name}-${STAMP}.exit"
  echo "    exit=${status} log=${log}"
  return 0
}

if [[ -x "${ROOT_DIR}/scripts/gen-certs.sh" ]]; then
  "${ROOT_DIR}/scripts/gen-certs.sh" >/dev/null
fi

PYTHON_BIN="python3"
if [[ -x /tmp/lab-venv/bin/python ]]; then
  PYTHON_BIN="/tmp/lab-venv/bin/python"
fi

run_step nmap env TARGET=127.0.0.1 "${ROOT_DIR}/scans/nmap.sh"
# Run k6 before high-volume scanners so hardened per-IP rate limits do not
# starve the load test after ZAP, Schemathesis, and Nuclei.
run_step k6 env BASE_URL="${API_URL}" K6_VUS="${K6_VUS:-3}" K6_DURATION="${K6_DURATION:-15s}" \
  k6 run "${ROOT_DIR}/scans/k6-load.js"
run_step security-verify "${PYTHON_BIN}" "${ROOT_DIR}/scans/security-verify.py" \
  --base-url "${API_URL}" --waf-url "${WAF_URL}" --b2b-url "${B2B_URL}"
run_step zap-api env API_URL="${API_URL}" "${ROOT_DIR}/scans/zap-api.sh"
run_step schemathesis env API_URL="${API_URL}" "${ROOT_DIR}/scans/schemathesis.sh"
run_step nuclei env TARGET="${WAF_URL}" API_TARGET="${API_URL}" B2B_TARGET="${B2B_URL}" \
  "${ROOT_DIR}/scans/nuclei.sh"

"${PYTHON_BIN}" - <<'PY' "${REPORT_DIR}" "${STAMP}" "${API_URL}" "${WAF_URL}" "${B2B_URL}"
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

report_dir = Path(sys.argv[1])
stamp = sys.argv[2]
api_url, waf_url, b2b_url = sys.argv[3:6]
steps = ["nmap", "k6", "security-verify", "zap-api", "schemathesis", "nuclei"]
results = []
for name in steps:
    exit_path = report_dir / f"run-all-{name}-{stamp}.exit"
    log_path = report_dir / f"run-all-{name}-{stamp}.log"
    code = int(exit_path.read_text(encoding="utf-8").strip()) if exit_path.exists() else 1
    results.append(
        {
            "name": name,
            "exit_code": code,
            "status": "ok" if code == 0 else "findings_or_error",
            "log": str(log_path),
        }
    )

lab_mode = "unknown"
scorecard = None
latest = list(report_dir.glob("security-scorecard-*-latest.json"))
if latest:
    newest = max(latest, key=lambda path: path.stat().st_mtime)
    scorecard = json.loads(newest.read_text(encoding="utf-8"))
    lab_mode = scorecard.get("lab_mode", lab_mode)

payload = {
    "generated_at": datetime.now(UTC).isoformat(),
    "lab_mode": lab_mode,
    "targets": {"api": api_url, "waf": waf_url, "b2b": b2b_url},
    "steps": results,
    "scorecard_summary": None if scorecard is None else scorecard.get("summary"),
}
json_path = report_dir / f"run-all-{lab_mode}-{stamp}.json"
md_path = report_dir / f"run-all-{lab_mode}-{stamp}.md"
json_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

lines = [
    f"# Unified local scan summary ({lab_mode})",
    "",
    f"- Generated: `{payload['generated_at']}`",
    f"- API: `{api_url}`",
    f"- WAF: `{waf_url}`",
    f"- B2B: `{b2b_url}`",
    "",
    "| Step | Exit | Status |",
    "| --- | --- | --- |",
]
for item in results:
    lines.append(f"| {item['name']} | {item['exit_code']} | {item['status']} |")
if payload["scorecard_summary"]:
    summary = payload["scorecard_summary"]
    lines.extend(
        [
            "",
            f"Scorecard PASS={summary.get('pass')} FINDING={summary.get('finding')}",
        ]
    )
lines.append("")
md_path.write_text("\n".join(lines), encoding="utf-8")
(report_dir / f"run-all-{lab_mode}-latest.json").write_text(json_path.read_text(encoding="utf-8"), encoding="utf-8")
(report_dir / f"run-all-{lab_mode}-latest.md").write_text(md_path.read_text(encoding="utf-8"), encoding="utf-8")
print(f"Wrote {md_path}")
print(f"Wrote {json_path}")
PY
