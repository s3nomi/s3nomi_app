#!/usr/bin/env bash
# Builds the TEST-ONLY single-threaded `s3nomi_oob_wasm` bundle in `test/web/pkg-oob-it/` (`34.3`).
#
# Identical to `tool/build_oob_wasm.sh` EXCEPT it compiles with `RUSTFLAGS="--cfg s3nomi_it_hooks"`
# into `.gitignore`d `test/web/pkg-oob-it/` so `test/web/wasm_oob_range_it.mjs` can seed real
# `self_encryption::encrypt` multi-chunk & shrunk child-DataMap containers and verify chunk-selective
# `DataMapIndex::chunks_overlapping` range reads + `4`-chunk cache reuse without shipping test hooks
# in production `web/pkg-oob/`.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

if [[ "${S3NOMI_EMBED_SERVER_VAULT:-}" == "1" || "${S3NOMI_EMBED_SERVER_VAULT:-}" == "true" || "${S3NOMI_EMBED_SERVER_VAULT:-}" == "TRUE" ]]; then
  echo "Error: S3NOMI_EMBED_SERVER_VAULT is forbidden when building WebAssembly bundles (29.10)." >&2
  exit 1
fi
unset S3NOMI_EMBED_SERVER_VAULT
unset CARGO_ENCODED_RUSTFLAGS

# Test-only `--cfg s3nomi_it_hooks` artifact additionally links `self_encryption::encrypt`'s
# ~800 KiB Brotli compressor dictionary inside `s3nomiItSeedSelfEncryptedContainer` (never present
# in the read-only production `web/pkg-oob/` bundle, which enforces the strict `< 1.4 MiB` ceiling).
MAX_OOB_IT_WASM_BINARY_BYTES=2621440
IT_OUT_DIR="${REPO_ROOT}/test/web/pkg-oob-it"

echo "Building TEST-ONLY WebRTC Direct WASM sidecar in test/web/pkg-oob-it/ (--cfg s3nomi_it_hooks)..."
RUSTFLAGS="--cfg s3nomi_it_hooks" \
  wasm-pack build "${REPO_ROOT}/rust/s3nomi_oob_wasm" \
    --target web \
    --release \
    --no-typescript \
    --out-dir "${IT_OUT_DIR}" \
    --out-name s3nomi_oob_wasm \
    -- --locked

rm -f "${IT_OUT_DIR}/.gitignore" "${IT_OUT_DIR}/README.md"

for hook in s3nomiItResetMockStore s3nomiItSeedSelfEncryptedContainer s3nomiItInjectTransientFault s3nomiItSeedPrebootstrappedReadonlyClient s3nomiItDrainFetchLog s3nomiItRegistryStats s3nomiItSeedSealedShareFixture s3nomiItSeedPrebootstrappedShareClient; do
  if ! grep -q "${hook}" "${IT_OUT_DIR}/s3nomi_oob_wasm.js"; then
    echo "Error: test/web/pkg-oob-it/s3nomi_oob_wasm.js is missing integration hook ${hook}." >&2
    exit 1
  fi
done

WASM_SIZE_BYTES="$(wc -c < "${IT_OUT_DIR}/s3nomi_oob_wasm_bg.wasm" | tr -d '[:space:]')"
if (( WASM_SIZE_BYTES > MAX_OOB_IT_WASM_BINARY_BYTES )); then
  echo "Error: test/web/pkg-oob-it/s3nomi_oob_wasm_bg.wasm (${WASM_SIZE_BYTES} bytes) exceeds 2.5 MiB (${MAX_OOB_IT_WASM_BINARY_BYTES} bytes) test-fixture ceiling." >&2
  exit 1
fi

echo "Verified test/web/pkg-oob-it/ integration hooks present and WASM size=${WASM_SIZE_BYTES} bytes (< 2.5 MiB)."
