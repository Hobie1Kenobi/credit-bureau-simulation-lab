#!/bin/sh
set -eu

if [ ! -f "${JWT_KEY_DIR:-/certs}/jwt-rs256.key" ]; then
  python -c "from app.keys import ensure_rsa_keys; ensure_rsa_keys()"
fi

if [ "${LAB_MODE:-baseline}" = "hardened" ]; then
  exec uvicorn app.main:app --host 0.0.0.0 --port 8000 --no-server-header
fi

exec uvicorn app.main:app --host 0.0.0.0 --port 8000
