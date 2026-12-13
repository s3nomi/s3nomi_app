#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

PORT="${DRIVER_PORT:-4444}"
LOCK_FILE="/tmp/s3nomi_drive_chrome.lock"
CHROMEDRIVER_PID=""
WEB_SERVERS_PID=""
LOG_DIR=""

resolve_chrome_executable() {
  if [[ -n "${CHROME_EXECUTABLE:-}" ]]; then
    if [[ -x "${CHROME_EXECUTABLE}" ]]; then
      printf '%s\n' "${CHROME_EXECUTABLE}"
      return 0
    fi
    if command -v "${CHROME_EXECUTABLE}" >/dev/null 2>&1; then
      command -v "${CHROME_EXECUTABLE}"
      return 0
    fi
    echo "Error: CHROME_EXECUTABLE='${CHROME_EXECUTABLE}' is not executable or found on PATH." >&2
    return 1
  fi
  local candidates=(
    "google-chrome"
    "google-chrome-stable"
    "chromium"
    "chromium-browser"
    "/usr/bin/google-chrome"
    "/usr/bin/google-chrome-stable"
    "/usr/bin/chromium"
    "/usr/bin/chromium-browser"
  )
  local candidate
  for candidate in "${candidates[@]}"; do
    if [[ "${candidate}" == /* ]]; then
      if [[ -x "${candidate}" ]]; then
        printf '%s\n' "${candidate}"
        return 0
      fi
    elif command -v "${candidate}" >/dev/null 2>&1; then
      command -v "${candidate}"
      return 0
    fi
  done
  return 1
}

resolve_chromedriver_executable() {
  local explicit="${CHROMEDRIVER_EXECUTABLE:-${CHROMEDRIVER:-}}"
  if [[ -n "${explicit}" ]]; then
    if [[ -x "${explicit}" ]]; then
      printf '%s\n' "${explicit}"
      return 0
    fi
    if command -v "${explicit}" >/dev/null 2>&1; then
      command -v "${explicit}"
      return 0
    fi
    echo "Error: configured chromedriver '${explicit}' is not executable or found on PATH." >&2
    return 1
  fi
  local candidates=(
    "chromedriver"
    "${HOME}/.local/bin/chromedriver"
    "/usr/local/bin/chromedriver"
    "/usr/bin/chromedriver"
  )
  local candidate
  for candidate in "${candidates[@]}"; do
    if [[ "${candidate}" == /* ]]; then
      if [[ -x "${candidate}" ]]; then
        printf '%s\n' "${candidate}"
        return 0
      fi
    elif command -v "${candidate}" >/dev/null 2>&1; then
      command -v "${candidate}"
      return 0
    fi
  done
  return 1
}

is_port_listening() {
  local port="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -ltn "( sport = :${port} )" 2>/dev/null | grep -q ":${port}\b"
    return $?
  fi
  if command -v node >/dev/null 2>&1; then
    node -e "const n=require('net'),s=n.connect(${port},'127.0.0.1');s.setTimeout(250);s.on('connect',()=>{s.destroy();process.exit(0);});s.on('error',()=>process.exit(1));s.on('timeout',()=>{s.destroy();process.exit(1);});"
    return $?
  fi
  if command -v python3 >/dev/null 2>&1; then
    python3 -c "import socket,sys;s=socket.socket();s.settimeout(0.25);rc=s.connect_ex(('127.0.0.1',${port}));s.close();sys.exit(0 if rc==0 else 1)"
    return $?
  fi
  return 1
}

acquire_lock() {
  exec 9>>"${LOCK_FILE}"
  if command -v flock >/dev/null 2>&1; then
    if ! flock -w 120 9; then
      echo "Error: timed out waiting 120s for lock ${LOCK_FILE}." >&2
      exit 1
    fi
    printf '%s\n' "$$" > "${LOCK_FILE}"
    return 0
  fi
  echo "Error: flock utility is required to serialize tool/drive_chrome.sh runs." >&2
  exit 1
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
  if [[ -n "${LOG_DIR}" && -d "${LOG_DIR}" ]]; then
    rm -rf "${LOG_DIR}" 2>/dev/null || true
  fi
  exec 9>&- 2>/dev/null || true
}
trap cleanup EXIT INT TERM HUP

if ! command -v flutter >/dev/null 2>&1 || ! command -v dart >/dev/null 2>&1; then
  echo "Error: flutter and dart executables are required on PATH to run tool/drive_chrome.sh." >&2
  echo "Tip: for browser-native COI/WASM verification without Flutter driver, run: node test/web/browser_e2e_harness.mjs" >&2
  exit 1
fi

CHROME_BIN=""
if ! CHROME_BIN="$(resolve_chrome_executable)"; then
  echo "Error: Could not locate Chrome/Chromium executable (checked CHROME_EXECUTABLE, google-chrome, google-chrome-stable, chromium, chromium-browser)." >&2
  echo "Install Google Chrome or Chromium, or set CHROME_EXECUTABLE=/path/to/browser." >&2
  echo "Tip: on hosts with Firefox only, run: node test/web/browser_e2e_harness.mjs --browser=firefox" >&2
  exit 1
fi
export CHROME_EXECUTABLE="${CHROME_BIN}"

die_missing_chromedriver() {
  echo "Error: chromedriver executable not found (checked CHROMEDRIVER_EXECUTABLE, CHROMEDRIVER, PATH, ~/.local/bin/chromedriver)." >&2
  echo "Found browser at ${CHROME_EXECUTABLE}, but Flutter WebDriver integration tests require a matching chromedriver binary." >&2
  echo "Install matching chromedriver or set CHROMEDRIVER_EXECUTABLE=/path/to/chromedriver." >&2
  echo "Tip: for zero-chromedriver real browser verification (Firefox or Chrome), run: node test/web/browser_e2e_harness.mjs" >&2
  exit 1
}

CHROMEDRIVER_BIN=""
if ! is_port_listening "${PORT}"; then
  if ! CHROMEDRIVER_BIN="$(resolve_chromedriver_executable)"; then
    die_missing_chromedriver
  fi
fi

acquire_lock
LOG_DIR="$(mktemp -d "${TMPDIR:-/tmp}/s3nomi_drive_chrome.XXXXXX")"

if [[ ! -f "web/pkg/rust_lib_s3nomi_app_bg.wasm" || ! -f "web/pkg/rust_lib_s3nomi_app.js" ]] || grep -Eq "maximum:[[:space:]]*16384[^0-9]" web/pkg/rust_lib_s3nomi_app.js; then
  ./tool/build_web_wasm.sh
fi
if [[ ! -f "web/pkg-oob/s3nomi_oob_wasm_bg.wasm" || ! -f "web/pkg-oob/s3nomi_oob_wasm.js" ]]; then
  ./tool/build_oob_wasm.sh
fi

all_web_test_ports_listening() {
  is_port_listening 39100 && \
  is_port_listening 39200 && \
  is_port_listening 39300 && \
  is_port_listening 9000
}

if ! all_web_test_ports_listening; then
  dart run test_driver/web_test_servers.dart >"${LOG_DIR}/web_test_servers.log" 2>&1 9>&- &
  WEB_SERVERS_PID=$!
  for _ in {1..50}; do
    if all_web_test_ports_listening; then
      break
    fi
    if ! kill -0 "${WEB_SERVERS_PID}" 2>/dev/null; then
      echo "Error: web_test_servers.dart exited prematurely before listening on ports 39100, 39200, 39300, and 9000." >&2
      cat "${LOG_DIR}/web_test_servers.log" >&2 || true
      exit 1
    fi
    sleep 0.1
  done
  if ! all_web_test_ports_listening; then
    echo "Error: web_test_servers.dart failed to listen on ports 39100, 39200, 39300, and 9000 within 5s." >&2
    cat "${LOG_DIR}/web_test_servers.log" >&2 || true
    exit 1
  fi
fi
export S3NOMI_WEB_SERVERS_EXTERNAL=1

if ! is_port_listening "${PORT}"; then
  if [[ -z "${CHROMEDRIVER_BIN}" ]]; then
    if ! CHROMEDRIVER_BIN="$(resolve_chromedriver_executable)"; then
      die_missing_chromedriver
    fi
  fi
  "${CHROMEDRIVER_BIN}" --port="${PORT}" >"${LOG_DIR}/chromedriver.log" 2>&1 9>&- &
  CHROMEDRIVER_PID=$!
  for _ in {1..50}; do
    if is_port_listening "${PORT}"; then
      break
    fi
    if ! kill -0 "${CHROMEDRIVER_PID}" 2>/dev/null; then
      echo "Error: ${CHROMEDRIVER_BIN} exited prematurely before listening on port ${PORT}." >&2
      cat "${LOG_DIR}/chromedriver.log" >&2 || true
      exit 1
    fi
    sleep 0.1
  done
  if ! is_port_listening "${PORT}"; then
    echo "Error: ${CHROMEDRIVER_BIN} failed to listen on port ${PORT} within 5s." >&2
    cat "${LOG_DIR}/chromedriver.log" >&2 || true
    exit 1
  fi
fi

if [[ $# -eq 0 ]]; then
  for target in integration_test/*_test.dart; do
    echo "=== Running ${target} on Chrome (${CHROME_EXECUTABLE}) ==="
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
  HAS_DRIVER_PORT=0
  HAS_DEVICE=0
  for arg in "$@"; do
    case "${arg}" in
      --driver|--driver=*)
        HAS_DRIVER=1
        ;;
      --headless|--no-headless)
        HAS_HEADLESS=1
        ;;
      --driver-port|--driver-port=*)
        HAS_DRIVER_PORT=1
        ;;
      -d|--device-id|--device-id=*)
        HAS_DEVICE=1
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
  if [[ "${HAS_DRIVER_PORT}" -eq 0 ]]; then
    EXTRA_ARGS+=("--driver-port=${PORT}")
  fi
  if [[ "${HAS_DEVICE}" -eq 0 ]]; then
    EXTRA_ARGS+=("-d" "chrome")
  fi
  flutter drive "${EXTRA_ARGS[@]}" "$@"
fi
