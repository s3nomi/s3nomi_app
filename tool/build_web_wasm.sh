#!/usr/bin/env bash
# Builds the release threaded WebAssembly bundle in `web/pkg/` with a bounded
# 256 MiB (`4096` * 64 KiB pages = `268435456` bytes) shared linear memory ceiling
# instead of FRB's default 1 GiB (`16384` pages), preventing mobile Safari / WebKit
# shared-memory OOM crashes while comfortably accommodating 64 MiB Argon2id +
# bounded 8 MiB streaming workers.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

if [[ "${S3NOMI_EMBED_SERVER_VAULT:-}" == "1" || "${S3NOMI_EMBED_SERVER_VAULT:-}" == "true" || "${S3NOMI_EMBED_SERVER_VAULT:-}" == "TRUE" ]]; then
  echo "Error: S3NOMI_EMBED_SERVER_VAULT is forbidden when building WebAssembly bundles (29.10)." >&2
  exit 1
fi
unset S3NOMI_EMBED_SERVER_VAULT

# 256 MiB = 268,435,456 bytes = 4,096 WASM 64 KiB pages.
MAX_WASM_MEMORY_BYTES=268435456
MAX_WASM_MEMORY_PAGES=$((MAX_WASM_MEMORY_BYTES / 65536))
# 3.5 MiB = 3,670,016 bytes strict IP-free WASM binary ceiling (29.10d).
MAX_WASM_BINARY_BYTES=3670016

CARGO_HOME_PATH="${CARGO_HOME:-${HOME}/.cargo}"
RUSTUP_HOME_PATH="${RUSTUP_HOME:-${HOME}/.rustup}"
WASM_RUSTFLAGS="-C target-feature=+atomics,+bulk-memory,+mutable-globals \
-C codegen-units=1 \
-C link-args=--shared-memory \
-C link-args=--max-memory=${MAX_WASM_MEMORY_BYTES} \
-C link-args=--import-memory \
-C link-args=--export=__heap_base \
-C link-args=--export=__wasm_init_tls \
-C link-args=--export=__tls_size \
-C link-args=--export=__tls_align \
-C link-args=--export=__tls_base \
--remap-path-prefix=${REPO_ROOT}=/s3nomi-src \
--remap-path-prefix=${CARGO_HOME_PATH}=/cargo \
--remap-path-prefix=${RUSTUP_HOME_PATH}=/rustup"

WASM_TOOLCHAIN="${RUSTUP_TOOLCHAIN_NIGHTLY:-${WASM_NIGHTLY_TOOLCHAIN:-nightly}}"
echo "Building release WebAssembly package in web/pkg/ (toolchain: ${WASM_TOOLCHAIN}, max shared memory: ${MAX_WASM_MEMORY_PAGES} pages / 256 MiB)..."
flutter_rust_bridge_codegen build-web \
  --release \
  --wasm-pack-rustup-toolchain "${WASM_TOOLCHAIN}" \
  --wasm-pack-rustflags "${WASM_RUSTFLAGS}"

rm -f web/pkg/.gitignore

# Expose `wasm_bindgen` directly on `globalThis` without `eval`/`new Function` so
# `RustLib.init` runs under strict hash-free `script-src 'self' 'wasm-unsafe-eval'` CSP (`36.1`).
if ! grep -q "globalThis.wasm_bindgen = wasm_bindgen;" web/pkg/rust_lib_s3nomi_app.js; then
  printf '\nglobalThis.wasm_bindgen = wasm_bindgen;\n' >> web/pkg/rust_lib_s3nomi_app.js
fi

# Release-surface guard (`32.1`): the shipped bundle must NEVER contain the test-only
# `#[wasm_bindgen]` XHR integration hooks. Those live exclusively in the test-only
# `test/web/pkg-it/` artifact built by `tool/build_web_wasm_it.sh` with
# `RUSTFLAGS="--cfg s3nomi_it_hooks"`.
if grep -q "s3nomiIt" web/pkg/rust_lib_s3nomi_app.js; then
  echo "Error: web/pkg/rust_lib_s3nomi_app.js exports test-only integration hooks (s3nomiIt*). The" >&2
  echo "       production build must not pass --cfg s3nomi_it_hooks (see tool/build_web_wasm_it.sh)." >&2
  exit 1
fi
if grep -aq "s3nomiIt" web/pkg/rust_lib_s3nomi_app_bg.wasm; then
  echo "Error: web/pkg/rust_lib_s3nomi_app_bg.wasm exports test-only integration hooks (s3nomiIt*)." >&2
  exit 1
fi
if grep -aEq "(/home/[A-Za-z0-9._-]+/|/Users/[A-Za-z0-9._-]+/)" web/pkg/rust_lib_s3nomi_app_bg.wasm; then
  echo "Error: web/pkg/rust_lib_s3nomi_app_bg.wasm leaks host filesystem path strings (/home/ or /Users/)." >&2
  exit 1
fi

if ! grep -Eq "maximum:[[:space:]]*${MAX_WASM_MEMORY_PAGES}[^0-9]" web/pkg/rust_lib_s3nomi_app.js; then
  echo "Error: web/pkg/rust_lib_s3nomi_app.js does not have expected shared WebAssembly.Memory maximum=${MAX_WASM_MEMORY_PAGES}." >&2
  grep -n "WebAssembly.Memory" web/pkg/rust_lib_s3nomi_app.js >&2 || true
  exit 1
fi

WASM_SIZE_BYTES="$(wc -c < web/pkg/rust_lib_s3nomi_app_bg.wasm | tr -d '[:space:]')"
if (( WASM_SIZE_BYTES > MAX_WASM_BINARY_BYTES )); then
  echo "Error: web/pkg/rust_lib_s3nomi_app_bg.wasm (${WASM_SIZE_BYTES} bytes) exceeds 3.5 MiB (${MAX_WASM_BINARY_BYTES} bytes) budget." >&2
  exit 1
fi

echo "Verified web/pkg/rust_lib_s3nomi_app.js shared WebAssembly.Memory maximum=${MAX_WASM_MEMORY_PAGES} pages (256 MiB) and WASM size=${WASM_SIZE_BYTES} bytes (< 3.5 MiB)."

if [[ -x "${SCRIPT_DIR}/dev.sh" && -f "${REPO_ROOT}/web/pkg-oob/s3nomi_oob_wasm_bg.wasm" ]]; then
  "${SCRIPT_DIR}/dev.sh" web-manifest --dir "${REPO_ROOT}/web"
fi
