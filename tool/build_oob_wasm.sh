#!/usr/bin/env bash
# Builds the standalone single-threaded WebRTC Direct Out-of-Band WASM sidecar in `web/pkg-oob/` (`34.3`).
#
# Intentionally compiled WITHOUT `+atomics` / `--shared-memory` and outside FRB's `256 MiB`
# threaded `web/pkg/` bundle so:
#   1. `web/pkg/rust_lib_s3nomi_app_bg.wasm` remains untouched within its `< 3.5 MiB` budget,
#   2. `web/pkg-oob/s3nomi_oob_wasm_bg.wasm` stays strictly `< 1.4 MiB` (`1,468,006` bytes), and
#   3. `web/pkg-oob/s3nomi_oob_wasm.js` lazy-loads cleanly on the browser's unblocked `Window`
#      event loop (`RTCPeerConnection` + `RTCDataChannel` + page-global `ICE_GATHERING_TURN`).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

if [[ "${S3NOMI_EMBED_SERVER_VAULT:-}" == "1" || "${S3NOMI_EMBED_SERVER_VAULT:-}" == "true" || "${S3NOMI_EMBED_SERVER_VAULT:-}" == "TRUE" ]]; then
  echo "Error: S3NOMI_EMBED_SERVER_VAULT is forbidden when building WebAssembly bundles (29.10)." >&2
  exit 1
fi
unset S3NOMI_EMBED_SERVER_VAULT

# Strictly clear any ambient threaded-WASM / test-hook RUSTFLAGS so `+atomics`,
# `--shared-memory`, or `--cfg s3nomi_it_hooks` can never leak into `web/pkg-oob/`.
# Apply deterministic `--remap-path-prefix` flags so shipped `.wasm` binaries never
# embed local host `/home/<user>` or `/Users/<user>` paths (`42.4`).
unset CARGO_ENCODED_RUSTFLAGS
CARGO_HOME_PATH="${CARGO_HOME:-${HOME}/.cargo}"
RUSTUP_HOME_PATH="${RUSTUP_HOME:-${HOME}/.rustup}"
export RUSTFLAGS="--remap-path-prefix=${REPO_ROOT}=/s3nomi-src --remap-path-prefix=${CARGO_HOME_PATH}=/cargo --remap-path-prefix=${RUSTUP_HOME_PATH}=/rustup"

# Strict < 1.4 MiB = floor(1.4 * 1024 * 1024) = 1,468,006 bytes ceiling (34.3, 35.2).
MAX_OOB_WASM_BINARY_BYTES=1468006
OUT_DIR="${REPO_ROOT}/web/pkg-oob"

echo "Building standalone single-threaded WebRTC Direct WASM sidecar in web/pkg-oob/ (< 1.4 MiB budget)..."
wasm-pack build "${REPO_ROOT}/rust/s3nomi_oob_wasm" \
  --target web \
  --release \
  --no-typescript \
  --out-dir "${OUT_DIR}" \
  --out-name s3nomi_oob_wasm \
  -- --locked

rm -f "${OUT_DIR}/.gitignore" "${OUT_DIR}/README.md"

# Release-surface guard: test-only `s3nomiIt*` hooks must NEVER ship in `web/pkg-oob/`.
if grep -q "s3nomiIt" "${OUT_DIR}/s3nomi_oob_wasm.js"; then
  echo "Error: web/pkg-oob/s3nomi_oob_wasm.js exports test-only integration hooks (s3nomiIt*)." >&2
  exit 1
fi
if grep -aq "s3nomiIt" "${OUT_DIR}/s3nomi_oob_wasm_bg.wasm"; then
  echo "Error: web/pkg-oob/s3nomi_oob_wasm_bg.wasm exports test-only integration hooks (s3nomiIt*)." >&2
  exit 1
fi
if grep -aEq "(/home/[A-Za-z0-9._-]+/|/Users/[A-Za-z0-9._-]+/)" "${OUT_DIR}/s3nomi_oob_wasm_bg.wasm"; then
  echo "Error: web/pkg-oob/s3nomi_oob_wasm_bg.wasm leaks host filesystem path strings (/home/ or /Users/)." >&2
  exit 1
fi

# Single-threaded memory isolation guard: must NOT allocate shared WebAssembly.Memory.
if grep -Eq "shared:[[:space:]]*true" "${OUT_DIR}/s3nomi_oob_wasm.js"; then
  echo "Error: web/pkg-oob/s3nomi_oob_wasm.js unexpectedly enables shared WebAssembly.Memory." >&2
  exit 1
fi

for required_export in openOobRangeReader readOobWireRange oobReaderFileLength closeOobRangeReader scrubOobWebrtcCaches s3nomi_oob_get_rust_content_hash openSealedShareCapsule streamSharedObject closeShareCapsule validateShareSdpAndIce verifyCommittedDatamapSpotCheck; do
  if ! grep -Eq "export[[:space:]]+function[[:space:]]+${required_export}\b" "${OUT_DIR}/s3nomi_oob_wasm.js"; then
    echo "Error: web/pkg-oob/s3nomi_oob_wasm.js is missing required export '${required_export}'." >&2
    exit 1
  fi
done

WASM_SIZE_BYTES="$(wc -c < "${OUT_DIR}/s3nomi_oob_wasm_bg.wasm" | tr -d '[:space:]')"
if (( WASM_SIZE_BYTES > MAX_OOB_WASM_BINARY_BYTES )); then
  echo "Error: web/pkg-oob/s3nomi_oob_wasm_bg.wasm (${WASM_SIZE_BYTES} bytes) exceeds 1.4 MiB (${MAX_OOB_WASM_BINARY_BYTES} bytes) budget (35.2)." >&2
  exit 1
fi

echo "Verified web/pkg-oob/s3nomi_oob_wasm_bg.wasm single-threaded isolation and WASM size=${WASM_SIZE_BYTES} bytes (< 1.4 MiB)."
