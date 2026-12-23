#!/bin/bash
set -euo pipefail

if [ "${LAB_MODE:-baseline}" = "hardened" ]; then
  export MODSEC_RULE_ENGINE="${MODSEC_RULE_ENGINE:-On}"
  export SSL_VERIFY="${SSL_VERIFY:-on}"
else
  export MODSEC_RULE_ENGINE="${MODSEC_RULE_ENGINE:-DetectionOnly}"
  export SSL_VERIFY="${SSL_VERIFY:-off}"
fi

exec /docker-entrypoint.sh "$@"
