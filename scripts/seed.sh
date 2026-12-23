#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
API_URL="${API_URL:-http://127.0.0.1:8000}"
ADMIN_USER="${ADMIN_USER:-admin.demo}"
ADMIN_PASSWORD="${ADMIN_PASSWORD:-AdminDemo!2026}"

echo "Waiting for API at ${API_URL}/health ..."
for _ in $(seq 1 60); do
  if curl -fsS "${API_URL}/health" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

if ! curl -fsS "${API_URL}/health" >/dev/null 2>&1; then
  echo "API is not reachable at ${API_URL}. Start the stack with: docker compose up --build" >&2
  exit 1
fi

TOKEN="$(
  curl -fsS -X POST "${API_URL}/api/v1/auth/login" \
    -H "Content-Type: application/json" \
    -d "{\"username\":\"${ADMIN_USER}\",\"password\":\"${ADMIN_PASSWORD}\"}" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])'
)"

echo "Seeding synthetic credit-bureau dataset..."
RESULT="$(
  curl -fsS -X POST "${API_URL}/api/v1/admin/seed" \
    -H "Authorization: Bearer ${TOKEN}"
)"

python3 - <<'PY' "${RESULT}"
import json, sys
payload = json.loads(sys.argv[1])
print("Seed complete:")
for key in ("consumers", "created", "users", "tradelines", "inquiries", "disputes", "idempotent", "lab_mode"):
    if key in payload:
        print(f"  {key}: {payload[key]}")
print("Demo accounts (synthetic lab only):")
for account in payload.get("demo_accounts", []):
    print(f"  {account['role']:9}  {account['username']:16}  {account['password']}")
PY

echo "Portal: http://127.0.0.1:8080"
echo "API docs: http://127.0.0.1:8000/docs"
echo "Repository: ${ROOT_DIR}"
