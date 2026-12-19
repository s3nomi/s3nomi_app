#!/usr/bin/env bash
# Synchronizes `rust/s3nomi_inspection/fallback/` with `../s3nomi` (or `$S3NOMI_DIR`)
# so standalone builds and CI compile the exact same payload inspection & mimetype engine.
# Pass `--check` to assert zero drift without modifying files.
set -euo pipefail

MODE="sync"
if [[ "${1:-}" == "--check" ]]; then
  MODE="check"
elif [[ -n "${1:-}" ]]; then
  echo "Usage: $0 [--check]" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
S3NOMI_ROOT="${S3NOMI_DIR:-${REPO_ROOT}/../s3nomi}"
FALLBACK_DIR="${REPO_ROOT}/rust/s3nomi_inspection/fallback"

if [[ ! -f "${S3NOMI_ROOT}/src/gateway/inspection/mod.rs" || ! -d "${S3NOMI_ROOT}/patches/mimetype/src" ]]; then
  echo "Error: Expected s3nomi sources not found under '${S3NOMI_ROOT}'." >&2
  exit 1
fi

if [[ "${MODE}" == "check" ]]; then
  if [[ -e "${FALLBACK_DIR}/inspection.rs" ]]; then
    echo "Error: Legacy single-file fallback/inspection.rs must not exist." >&2
    exit 1
  fi
  diff -ru "${S3NOMI_ROOT}/src/gateway/inspection" "${FALLBACK_DIR}/inspection"
  diff -ru "${S3NOMI_ROOT}/patches/mimetype/src" "${FALLBACK_DIR}/mimetype"
  echo "OK: rust/s3nomi_inspection/fallback/ matches ${S3NOMI_ROOT}."
  exit 0
fi

rm -f "${FALLBACK_DIR}/inspection.rs"
rm -rf "${FALLBACK_DIR}/inspection"
mkdir -p "${FALLBACK_DIR}/inspection"
cp -R "${S3NOMI_ROOT}/src/gateway/inspection/." "${FALLBACK_DIR}/inspection/"
rm -rf "${FALLBACK_DIR}/mimetype"
mkdir -p "${FALLBACK_DIR}/mimetype"
cp -R "${S3NOMI_ROOT}/patches/mimetype/src/." "${FALLBACK_DIR}/mimetype/"

echo "Synchronized rust/s3nomi_inspection/fallback/ from ${S3NOMI_ROOT}."
