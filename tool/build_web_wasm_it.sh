#!/usr/bin/env bash
# Builds the TEST-ONLY threaded WebAssembly bundle in `test/web/pkg-it/` (`32.1`).
#
# Identical to `tool/build_web_wasm.sh` (same 256 MiB / 4096-page shared-memory ceiling and
# rustflags) EXCEPT that it additionally passes `--cfg s3nomi_it_hooks`, which compiles the
# `#[wasm_bindgen]` XHR integration hooks (`s3nomiItLimits` / `s3nomiItStreamXhr` /
# `s3nomiItBufferXhr`) in `rust/src/s3_client/wasm_http.rs`. Those hooks exist solely so
# `test/web/wasm_xhr_stream_it.mjs` can drive the genuine compiled `send()` -> bounded
# `Uint8Array::subarray(..).copy_to(..)` streaming path and the wasm32 response ceilings
# against a real artifact with a mock `XMLHttpRequest`.
#
# This artifact is NEVER shipped: it lives under `test/` (outside `web/`, which
# `flutter build web` copies into the release bundle) and `tool/build_web_wasm.sh` fails
# closed if any `s3nomiIt*` export ever leaks into the production `web/pkg/` bundle.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

if [[ "${S3NOMI_EMBED_SERVER_VAULT:-}" == "1" || "${S3NOMI_EMBED_SERVER_VAULT:-}" == "true" || "${S3NOMI_EMBED_SERVER_VAULT:-}" == "TRUE" ]]; then
  echo "Error: S3NOMI_EMBED_SERVER_VAULT is forbidden when building WebAssembly bundles (29.10)." >&2
  exit 1
fi
unset S3NOMI_EMBED_SERVER_VAULT

# 256 MiB = 268,435,456 bytes = 4,096 WASM 64 KiB pages (must match tool/build_web_wasm.sh).
MAX_WASM_MEMORY_BYTES=268435456
MAX_WASM_MEMORY_PAGES=$((MAX_WASM_MEMORY_BYTES / 65536))
# 3.5 MiB = 3,670,016 bytes strict IP-free WASM binary ceiling (29.10d).
MAX_WASM_BINARY_BYTES=3670016

IT_OUT_DIR="test/web/pkg-it"

WASM_RUSTFLAGS="--cfg s3nomi_it_hooks \
-C target-feature=+atomics,+bulk-memory,+mutable-globals \
-C codegen-units=1 \
-C link-args=--shared-memory \
-C link-args=--max-memory=${MAX_WASM_MEMORY_BYTES} \
-C link-args=--import-memory \
-C link-args=--export=__heap_base \
-C link-args=--export=__wasm_init_tls \
-C link-args=--export=__tls_size \
-C link-args=--export=__tls_align \
-C link-args=--export=__tls_base"

WASM_TOOLCHAIN="${RUSTUP_TOOLCHAIN_NIGHTLY:-${WASM_NIGHTLY_TOOLCHAIN:-nightly}}"
echo "Building TEST-ONLY WebAssembly package in ${IT_OUT_DIR}/ (--cfg s3nomi_it_hooks, toolchain: ${WASM_TOOLCHAIN}, max shared memory: ${MAX_WASM_MEMORY_PAGES} pages / 256 MiB)..."
flutter_rust_bridge_codegen build-web \
  --release \
  --output "${REPO_ROOT}/${IT_OUT_DIR}" \
  --wasm-pack-rustup-toolchain "${WASM_TOOLCHAIN}" \
  --wasm-pack-rustflags "${WASM_RUSTFLAGS}"

# FRB nests wasm-pack output under `${IT_OUT_DIR}/pkg/` when `--output` is not named `web`;
# always flatten any fresh `${IT_OUT_DIR}/pkg/*` output over `${IT_OUT_DIR}/`.
if [[ -f "${IT_OUT_DIR}/pkg/rust_lib_s3nomi_app.js" ]]; then
  mv -f "${IT_OUT_DIR}"/pkg/* "${IT_OUT_DIR}/"
  rm -f "${IT_OUT_DIR}/pkg/.gitignore"
  rmdir "${IT_OUT_DIR}/pkg"
fi

rm -f "${IT_OUT_DIR}/.gitignore"

if ! grep -q "globalThis.wasm_bindgen = wasm_bindgen;" "${IT_OUT_DIR}/rust_lib_s3nomi_app.js"; then
  printf '\nglobalThis.wasm_bindgen = wasm_bindgen;\n' >> "${IT_OUT_DIR}/rust_lib_s3nomi_app.js"
fi

if ! grep -Eq "maximum:[[:space:]]*${MAX_WASM_MEMORY_PAGES}[^0-9]" "${IT_OUT_DIR}/rust_lib_s3nomi_app.js"; then
  echo "Error: ${IT_OUT_DIR}/rust_lib_s3nomi_app.js does not have expected shared WebAssembly.Memory maximum=${MAX_WASM_MEMORY_PAGES}." >&2
  grep -n "WebAssembly.Memory" "${IT_OUT_DIR}/rust_lib_s3nomi_app.js" >&2 || true
  exit 1
fi

# The IT artifact must actually contain the integration hooks (proves the cfg landed).
for hook in s3nomiItLimits s3nomiItStreamXhr s3nomiItBufferXhr; do
  if ! grep -q "${hook}" "${IT_OUT_DIR}/rust_lib_s3nomi_app.js"; then
    echo "Error: ${IT_OUT_DIR}/rust_lib_s3nomi_app.js is missing integration hook ${hook} (--cfg s3nomi_it_hooks did not land)." >&2
    exit 1
  fi
done

WASM_SIZE_BYTES="$(wc -c < "${IT_OUT_DIR}/rust_lib_s3nomi_app_bg.wasm" | tr -d '[:space:]')"
if (( WASM_SIZE_BYTES > MAX_WASM_BINARY_BYTES )); then
  echo "Error: ${IT_OUT_DIR}/rust_lib_s3nomi_app_bg.wasm (${WASM_SIZE_BYTES} bytes) exceeds 3.5 MiB (${MAX_WASM_BINARY_BYTES} bytes) budget." >&2
  exit 1
fi

echo "Verified ${IT_OUT_DIR}/ shared WebAssembly.Memory maximum=${MAX_WASM_MEMORY_PAGES} pages (256 MiB), integration hooks present, WASM size=${WASM_SIZE_BYTES} bytes (< 3.5 MiB)."
