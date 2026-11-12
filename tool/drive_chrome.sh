#!/usr/bin/env bash
set -euo pipefail

PORT="${DRIVER_PORT:-4444}"
CHROMEDRIVER_PID=""

cleanup() {
  if [[ -n "${CHROMEDRIVER_PID}" ]] && kill -0 "${CHROMEDRIVER_PID}" 2>/dev/null; then
    kill "${CHROMEDRIVER_PID}" 2>/dev/null || true
    wait "${CHROMEDRIVER_PID}" 2>/dev/null || true
  fi
}
trap cleanup EXIT INT TERM

if ! ss -ltn "( sport = :${PORT} )" 2>/dev/null | grep -q ":${PORT}\b"; then
  chromedriver --port="${PORT}" >/dev/null 2>&1 &
  CHROMEDRIVER_PID=$!
  for _ in {1..50}; do
    if ss -ltn "( sport = :${PORT} )" 2>/dev/null | grep -q ":${PORT}\b"; then
      break
    fi
    sleep 0.1
  done
fi

if [[ $# -eq 0 ]]; then
  for target in integration_test/*_test.dart; do
    echo "=== Running ${target} on Chrome ==="
    flutter drive \
      --driver=test_driver/integration_test.dart \
      --target="${target}" \
      --driver-port="${PORT}" \
      -d chrome \
      --headless
  done
elif [[ $# -eq 1 && "$1" != -* ]]; then
  flutter drive \
    --driver=test_driver/integration_test.dart \
    --target="$1" \
    --driver-port="${PORT}" \
    -d chrome \
    --headless
else
  flutter drive --driver-port="${PORT}" -d chrome "$@"
fi
