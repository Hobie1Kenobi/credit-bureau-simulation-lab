#!/bin/sh
set -eu

if [ "${LAB_MODE:-baseline}" = "hardened" ]; then
  exec uvicorn app.main:app --host 0.0.0.0 --port 8000 --no-server-header
fi

exec uvicorn app.main:app --host 0.0.0.0 --port 8000
