#!/usr/bin/env bash
set -euo pipefail

PORT="${DRIVER_PORT:-4444}"
LOCK_DIR="/tmp/s3nomi_drive_chrome.lock"
CHROMEDRIVER_PID=""
WEB_SERVERS_PID=""
LOCK_ACQUIRED=0

acquire_lock() {
  local waited=0
  while ! mkdir "${LOCK_DIR}" 2>/dev/null; do
    if [[ -f "${LOCK_DIR}/pid" ]]; then
      local owner_pid
      owner_pid="$(cat "${LOCK_DIR}/pid" 2>/dev/null || true)"
      if [[ -n "${owner_pid}" ]] && ! kill -0 "${owner_pid}" 2>/dev/null; then
        rm -rf "${LOCK_DIR}" 2>/dev/null || true
        continue
      fi
    else
      rm -rf "${LOCK_DIR}" 2>/dev/null || true
      continue
    fi
    sleep 1
    waited=$((waited + 1))
    if (( waited >= 120 )); then
      rm -rf "${LOCK_DIR}" 2>/dev/null || true
    fi
  done
  printf '%s\n' "$$" > "${LOCK_DIR}/pid"
  LOCK_ACQUIRED=1
}

cleanup() {
  if [[ -n "${WEB_SERVERS_PID}" ]] && kill -0 "${WEB_SERVERS_PID}" 2>/dev/null; then
    pkill -TERM -P "${WEB_SERVERS_PID}" 2>/dev/null || true
    kill -TERM "${WEB_SERVERS_PID}" 2>/dev/null || true
    sleep 0.2
    pkill -KILL -P "${WEB_SERVERS_PID}" 2>/dev/null || true
    kill -KILL "${WEB_SERVERS_PID}" 2>/dev/null || true
    wait "${WEB_SERVERS_PID}" 2>/dev/null || true
  fi
  if [[ -n "${CHROMEDRIVER_PID}" ]] && kill -0 "${CHROMEDRIVER_PID}" 2>/dev/null; then
    pkill -TERM -P "${CHROMEDRIVER_PID}" 2>/dev/null || true
    kill -TERM "${CHROMEDRIVER_PID}" 2>/dev/null || true
    sleep 0.2
    pkill -KILL -P "${CHROMEDRIVER_PID}" 2>/dev/null || true
    kill -KILL "${CHROMEDRIVER_PID}" 2>/dev/null || true
    wait "${CHROMEDRIVER_PID}" 2>/dev/null || true
  fi
  if [[ "${LOCK_ACQUIRED}" -eq 1 ]]; then
    rm -rf "${LOCK_DIR}" 2>/dev/null || true
  fi
}
trap cleanup EXIT INT TERM

acquire_lock

if [[ ! -f "web/pkg/rust_lib_s3nomi_app_bg.wasm" || ! -f "web/pkg/rust_lib_s3nomi_app.js" ]]; then
  echo "Building release WebAssembly package in web/pkg/..."
  flutter_rust_bridge_codegen build-web --release
  rm -f web/pkg/.gitignore
fi

all_web_test_ports_listening() {
  ss -ltn "( sport = :39100 )" 2>/dev/null | grep -q ":39100\b" && \
  ss -ltn "( sport = :39200 )" 2>/dev/null | grep -q ":39200\b" && \
  ss -ltn "( sport = :39300 )" 2>/dev/null | grep -q ":39300\b" && \
  ss -ltn "( sport = :9000 )" 2>/dev/null | grep -q ":9000\b"
}

if ! all_web_test_ports_listening; then
  dart run test_driver/web_test_servers.dart >/dev/null 2>&1 &
  WEB_SERVERS_PID=$!
  for _ in {1..50}; do
    if all_web_test_ports_listening; then
      break
    fi
    sleep 0.1
  done
  if ! all_web_test_ports_listening; then
    echo "Error: web_test_servers.dart failed to listen on ports 39100, 39200, 39300, and 9000 within 5s." >&2
    exit 1
  fi
fi

if ! ss -ltn "( sport = :${PORT} )" 2>/dev/null | grep -q ":${PORT}\b"; then
  chromedriver --port="${PORT}" >/dev/null 2>&1 &
  CHROMEDRIVER_PID=$!
  for _ in {1..50}; do
    if ss -ltn "( sport = :${PORT} )" 2>/dev/null | grep -q ":${PORT}\b"; then
      break
    fi
    sleep 0.1
  done
  if ! ss -ltn "( sport = :${PORT} )" 2>/dev/null | grep -q ":${PORT}\b"; then
    echo "Error: chromedriver failed to listen on port ${PORT} within 5s." >&2
    exit 1
  fi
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
elif [[ $# -eq 1 && "$1" == "walkthrough" ]]; then
  flutter drive \
    --driver=test_driver/integration_test.dart \
    --target=integration_test/live_driver_walkthrough_test.dart \
    --driver-port="${PORT}" \
    -d chrome \
    --headless
elif [[ $# -eq 1 && "$1" != -* ]]; then
  flutter drive \
    --driver=test_driver/integration_test.dart \
    --target="$1" \
    --driver-port="${PORT}" \
    -d chrome \
    --headless
else
  HAS_DRIVER=0
  HAS_HEADLESS=0
  for arg in "$@"; do
    case "${arg}" in
      --driver|--driver=*)
        HAS_DRIVER=1
        ;;
      --headless|--no-headless)
        HAS_HEADLESS=1
        ;;
    esac
  done
  EXTRA_ARGS=()
  if [[ "${HAS_DRIVER}" -eq 0 ]]; then
    EXTRA_ARGS+=("--driver=test_driver/integration_test.dart")
  fi
  if [[ "${HAS_HEADLESS}" -eq 0 ]]; then
    EXTRA_ARGS+=("--headless")
  fi
  flutter drive "${EXTRA_ARGS[@]}" --driver-port="${PORT}" -d chrome "$@"
fi
