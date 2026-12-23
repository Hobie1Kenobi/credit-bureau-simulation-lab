#!/bin/sh
set -eu

MODE="${LAB_MODE:-baseline}"
if [ "$MODE" = "hardened" ]; then
  cp /etc/nginx/lab/nginx-hardened.conf /etc/nginx/conf.d/default.conf
else
  cp /etc/nginx/lab/nginx.conf /etc/nginx/conf.d/default.conf
fi

exec nginx -g "daemon off;"
