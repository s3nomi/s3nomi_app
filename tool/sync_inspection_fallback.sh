#!/usr/bin/env bash
# Synchronizes `rust/s3nomi_inspection/fallback/` with `../s3nomi` (or `$S3NOMI_DIR`)
# so standalone builds and CI compile the exact same payload inspection & mimetype engine.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
S3NOMI_ROOT="${S3NOMI_DIR:-${REPO_ROOT}/../s3nomi}"
FALLBACK_DIR="${REPO_ROOT}/rust/s3nomi_inspection/fallback"

if [[ ! -f "${S3NOMI_ROOT}/src/gateway/inspection/mod.rs" || ! -d "${S3NOMI_ROOT}/patches/mimetype/src" ]]; then
  echo "Error: Expected s3nomi sources not found under '${S3NOMI_ROOT}'." >&2
  exit 1
fi

rm -f "${FALLBACK_DIR}/inspection.rs"
rm -rf "${FALLBACK_DIR}/inspection"
mkdir -p "${FALLBACK_DIR}/inspection"
cp -R "${S3NOMI_ROOT}/src/gateway/inspection/." "${FALLBACK_DIR}/inspection/"
rm -rf "${FALLBACK_DIR}/mimetype"
mkdir -p "${FALLBACK_DIR}/mimetype"
cp -R "${S3NOMI_ROOT}/patches/mimetype/src/." "${FALLBACK_DIR}/mimetype/"

echo "Synchronized rust/s3nomi_inspection/fallback/ from ${S3NOMI_ROOT}."
