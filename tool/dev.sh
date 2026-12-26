#!/usr/bin/env bash
# Unified developer & AI-agent task runner for `s3nomi_app` (Item 30.5).
#
# Provides fast cone-scoped inner-loop checks (`quick`, `rust`, `fmt`, `verify-web-pkg`),
# deterministic binding/localization regeneration (`codegen`, `wasm`), and a full
# pre-PR verification gate (`ci`) mirroring `.github/workflows/ci.yml`.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

# Keep real Rust panic backtraces active while suppressing 26-frame `anyhow::Error`
# capture on expected negative FFI/HTTP tests (`flutter_rust_bridge::setup_default_user_utils`
# exports `RUST_BACKTRACE=1` automatically inside `init_app()`).
export RUST_LIB_BACKTRACE="${RUST_LIB_BACKTRACE:-0}"

CLEANUP_DIRS=()
ACTIVE_SNAPSHOT_DIR=""
ACTIVE_SNAPSHOT_KIND=""

register_cleanup_dir() {
  CLEANUP_DIRS+=("$1")
}

run_py_helper() {
  python3 - "$@" <<'PY'
from __future__ import annotations

from pathlib import Path
import hashlib
import json
import os
import re
import shutil
import signal
import struct
import subprocess
import sys
import tempfile

REQUIRED_CORE_WASM_EXPORTS = {
    "WorkerPool",
    "frb_dart_fn_deliver_output",
    "frb_dart_opaque_dart2rust_encode",
    "frb_dart_opaque_drop_thread_box_persistent_handle",
    "frb_dart_opaque_rust2dart_decode",
    "frb_get_rust_content_hash",
    "frb_pde_ffi_dispatcher_primary",
    "frb_pde_ffi_dispatcher_sync",
    "receive_transfer_closure",
    "wasm_start_callback",
}

MAX_WASM_BINARY_BYTES = 3_670_016  # 3.5 MiB strict WASM binary size ceiling (29.10d)
MAX_OOB_WASM_BINARY_BYTES = 1_468_006  # 1.4 MiB strict sidecar WASM binary size ceiling (34.3, 35.2)

REQUIRED_OOB_WASM_EXPORTS = {
    "openOobRangeReader",
    "readOobWireRange",
    "oobReaderFileLength",
    "closeOobRangeReader",
    "scrubOobWebrtcCaches",
    "s3nomi_oob_get_rust_content_hash",
    "openSealedShareCapsule",
    "streamSharedObject",
    "closeShareCapsule",
    "validateShareSdpAndIce",
}

OOB_HASH_SOURCE_PATHS = (
    "rust/s3nomi_oob_wasm/Cargo.toml",
    "rust/s3nomi_oob_wasm/Cargo.lock",
    "rust/s3nomi_oob_wasm/src/lib.rs",
    "rust/s3nomi_oob_wasm/src/error.rs",
    "rust/s3nomi_oob_wasm/src/reader.rs",
    "rust/s3nomi_oob_wasm/src/seeds.rs",
    "rust/s3nomi_oob_wasm/src/share_capsule.rs",
    "rust/s3nomi_oob_wasm/src/wasm_api.rs",
    "rust/patches/ant-core/Cargo.toml",
    "rust/patches/ant-core/src/browser.rs",
    "rust/patches/ant-core/src/browser/wasm_transport.rs",
)

FORBIDDEN_WASM_SERVER_AND_DRM_STRINGS = (
    b"src/admin_client.rs",
    b"src/bin/onboard.rs",
    b"src/bin/storm.rs",
    b"src/bin/recover.rs",
    b"benches/payload_inspection.rs",
    b"tests/security_redteam_test.rs",
    b"s3nomi-drm-vault-aead",
    b"vault_ciphertexts.bin",
    b"crateApiDrm",
)

SNAPSHOT_TARGETS = {
    "codegen": [
        "rust/src/frb_generated.rs",
        "lib/src/rust",
        "lib/src/l10n",
    ],
    "wasm": [
        "web/pkg",
        "web/pkg-oob",
        "web/web-assets-manifest.json",
    ],
}

PROTECTED_PREFIXES = (
    "rust/s3nomi_inspection/fallback/",
    "rust/patches/",
    "rust/s3nomi_oob_wasm/target/",
    "lib/src/rust/",
    "rust_builder/cargokit/",
    "build/",
    "rust/target/",
    "web/pkg/",
    "web/pkg-oob/",
    ".dart_tool/",
)

PROTECTED_EXACT = {
    "rust/src/frb_generated.rs",
}


def normalize_rel_posix(rel_posix: str) -> str:
    norm = rel_posix.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def is_protected_fmt_path(
    rel_posix: str,
    extra_prefixes: tuple[str, ...] = (),
) -> bool:
    norm = normalize_rel_posix(rel_posix)
    if norm in PROTECTED_EXACT:
        return True
    trimmed_dir = norm.rstrip("/") + "/"
    for prefix in PROTECTED_PREFIXES + extra_prefixes:
        if norm.startswith(prefix) or trimmed_dir == prefix:
            return True
    if norm.startswith("lib/src/l10n/app_localizations") and norm.endswith(".dart"):
        return True
    return False


def strip_dart_comments(src: str) -> str:
    """Strips `//` and `/* ... */` comments outside string literals for structural checks."""
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            while i < n and src[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            end = src.find("*/", i + 2)
            i = n if end == -1 else end + 2
            out.append(" ")
            continue
        if ch in ("'", '"'):
            quote = src[i : i + 3] if src[i : i + 3] in ("'''", '"""') else ch
            out.append(quote)
            i += len(quote)
            while i < n:
                if src[i] == "\\":
                    out.append(src[i : i + 2])
                    i += 2
                    continue
                if src.startswith(quote, i):
                    out.append(quote)
                    i += len(quote)
                    break
                out.append(src[i])
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def parse_rust_lib_wasm_module_externals(web_dart_src: str, frb_web_dart_path: Path) -> set[str]:
    cleaned = strip_dart_comments(web_dart_src)
    mod_match = re.search(
        r"extension\s+type\s+RustLibWasmModule\b[^{]*\{",
        cleaned,
        flags=re.S,
    )
    if not mod_match:
        raise RuntimeError(
            f"Could not locate `extension type RustLibWasmModule` in {frb_web_dart_path}"
        )
    # Extract balanced `{ ... }` body of `RustLibWasmModule`.
    brace_start = mod_match.end() - 1
    depth = 0
    body_end = -1
    for idx in range(brace_start, len(cleaned)):
        if cleaned[idx] == "{":
            depth += 1
        elif cleaned[idx] == "}":
            depth -= 1
            if depth == 0:
                body_end = idx
                break
    if body_end == -1:
        raise RuntimeError(f"Unclosed `RustLibWasmModule` brace block in {frb_web_dart_path}")

    body = cleaned[brace_start + 1 : body_end]
    total_external_kw = len(re.findall(r"\bexternal\b", body))
    if total_external_kw == 0:
        raise RuntimeError(
            f"Found zero `external` declarations on `RustLibWasmModule` in {frb_web_dart_path}"
        )

    parsed_names: list[str] = []
    for stmt in body.split(";"):
        stmt_stripped = stmt.strip()
        if not stmt_stripped:
            continue
        if re.search(r"\bexternal\b", stmt_stripped):
            m = re.search(
                r"\bexternal\s+.+?\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(",
                stmt_stripped,
                flags=re.S,
            )
            if not m:
                raise RuntimeError(
                    f"Failed to parse `external` declaration in {frb_web_dart_path}: {stmt_stripped!r}"
                )
            parsed_names.append(m.group(1))

    if len(parsed_names) != total_external_kw:
        raise RuntimeError(
            f"`RustLibWasmModule` external count mismatch in {frb_web_dart_path}: "
            f"parsed {len(parsed_names)} of {total_external_kw}"
        )
    return set(parsed_names)


def normalize_wbg_import_stem(name: str) -> str:
    """Normalizes a `wasm-bindgen` import name across table-slot/hash variations."""
    if name.startswith("__wbindgen_generic_"):
        return "__wbindgen_generic"
    return re.sub(r"_[0-9a-f]{16}$", "", name)


def read_uleb128(buf: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    n = len(buf)
    while True:
        if pos >= n:
            raise ValueError("Truncated ULEB128 in WASM binary")
        byte = buf[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            return result, pos
        shift += 7
        if shift > 70:
            raise ValueError("Overflowing ULEB128 in WASM binary")


def read_sleb128_i32(buf: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    n = len(buf)
    while True:
        if pos >= n:
            raise ValueError("Truncated SLEB128 in WASM binary")
        byte = buf[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        shift += 7
        if (byte & 0x80) == 0:
            if shift < 32 and (byte & 0x40) != 0:
                result |= -(1 << shift)
            result &= 0xFFFFFFFF
            if result >= 0x80000000:
                result -= 0x100000000
            return result, pos
        if shift > 35:
            raise ValueError("Overflowing i32 SLEB128 in WASM binary")


def compute_oob_rust_content_hash(repo_root: Path) -> int:
    """Computes the exact signed 32-bit FNV-1a hash matching `S3NOMI_OOB_RUST_CONTENT_HASH`."""
    h = 0x811C9DC5
    for rel in OOB_HASH_SOURCE_PATHS:
        src_path = repo_root / rel
        if not src_path.is_file():
            raise RuntimeError(f"Missing OOB WASM hash input file: {src_path}")
        for b in src_path.read_bytes():
            if b != 0x0D:
                h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
        h = ((h ^ 0xFF) * 0x01000193) & 0xFFFFFFFF
    if h >= 0x80000000:
        h -= 0x100000000
    return h


def inspect_wasm_binary(
    wasm_path: Path,
    hash_export_name: str = "frb_get_rust_content_hash",
) -> tuple[
    int,
    set[str],
    list[tuple[str, str]],
    list[tuple[str, str, int, int, int | None]],
    list[tuple[int, int, int | None]],
]:
    """Extracts `(content_hash, exported_func_names, func_imports, memory_imports, internal_memories)`."""
    data = wasm_path.read_bytes()
    if len(data) < 8 or data[:8] != b"\x00asm\x01\x00\x00\x00":
        raise RuntimeError(f"{wasm_path} does not have a valid WebAssembly v1 header")

    pos = 8
    n = len(data)
    imported_funcs = 0
    func_imports: list[tuple[str, str]] = []
    memory_imports: list[tuple[str, str, int, int, int | None]] = []
    internal_memories: list[tuple[int, int, int | None]] = []
    exported_funcs: dict[str, int] = {}
    code_section: tuple[int, int] | None = None

    while pos < n:
        sec_id = data[pos]
        pos += 1
        sec_len, pos = read_uleb128(data, pos)
        sec_end = pos + sec_len
        if sec_end > n:
            raise RuntimeError(f"Truncated section {sec_id} in {wasm_path}")

        if sec_id == 2:  # Import section
            count, p = read_uleb128(data, pos)
            for _ in range(count):
                mod_len, p = read_uleb128(data, p)
                mod_name = data[p : p + mod_len].decode("utf-8", errors="replace")
                p += mod_len
                name_len, p = read_uleb128(data, p)
                imp_name = data[p : p + name_len].decode("utf-8", errors="replace")
                p += name_len
                if p >= sec_end:
                    raise RuntimeError(f"Truncated import entry in {wasm_path}")
                kind = data[p]
                p += 1
                if kind == 0:  # func: typeidx
                    imported_funcs += 1
                    _, p = read_uleb128(data, p)
                    func_imports.append((mod_name, imp_name))
                elif kind == 1:  # table: reftype + limits
                    p += 1
                    flags, p = read_uleb128(data, p)
                    _, p = read_uleb128(data, p)
                    if flags & 0x01:
                        _, p = read_uleb128(data, p)
                elif kind == 2:  # memory: limits (bit 0 = has_max, bit 1 = shared)
                    flags, p = read_uleb128(data, p)
                    init_pages, p = read_uleb128(data, p)
                    max_pages: int | None = None
                    if flags & 0x01:
                        max_pages, p = read_uleb128(data, p)
                    memory_imports.append((mod_name, imp_name, flags, init_pages, max_pages))
                elif kind == 3:  # global: valtype + mut
                    p += 2
                elif kind == 4:  # tag: attr + typeidx
                    p += 1
                    _, p = read_uleb128(data, p)
                else:
                    raise RuntimeError(f"Unsupported WASM import kind {kind} in {wasm_path}")
        elif sec_id == 5:  # Memory section (internal memories)
            count, p = read_uleb128(data, pos)
            for _ in range(count):
                flags, p = read_uleb128(data, p)
                init_pages, p = read_uleb128(data, p)
                max_pages = None
                if flags & 0x01:
                    max_pages, p = read_uleb128(data, p)
                internal_memories.append((flags, init_pages, max_pages))
        elif sec_id == 7:  # Export section
            count, p = read_uleb128(data, pos)
            for _ in range(count):
                name_len, p = read_uleb128(data, p)
                name = data[p : p + name_len].decode("utf-8", errors="replace")
                p += name_len
                kind = data[p]
                p += 1
                idx, p = read_uleb128(data, p)
                if kind == 0:
                    exported_funcs[name] = idx
        elif sec_id == 10:  # Code section
            code_section = (pos, sec_end)

        pos = sec_end

    if hash_export_name not in exported_funcs:
        raise RuntimeError(
            f"{wasm_path} does not export `{hash_export_name}`"
        )
    if code_section is None:
        raise RuntimeError(f"{wasm_path} is missing WASM Code section (id=10)")

    target_body_idx = exported_funcs[hash_export_name] - imported_funcs
    if target_body_idx < 0:
        raise RuntimeError(f"`{hash_export_name}` resolved to an imported function")

    p, sec_end = code_section
    body_count, p = read_uleb128(data, p)
    if target_body_idx >= body_count:
        raise RuntimeError(
            f"`{hash_export_name}` body index {target_body_idx} >= {body_count}"
        )

    content_hash: int | None = None
    for idx in range(body_count):
        body_len, p = read_uleb128(data, p)
        if idx == target_body_idx:
            body = data[p : p + body_len]
            local_decl_count, bp = read_uleb128(body, 0)
            for _ in range(local_decl_count):
                _, bp = read_uleb128(body, bp)
                bp += 1
            if bp >= len(body) or body[bp] != 0x41:  # i32.const
                raise RuntimeError(
                    f"Unexpected bytecode in `{hash_export_name}`: {body.hex()}"
                )
            val, bp = read_sleb128_i32(body, bp + 1)
            if bp != len(body) - 1 or body[bp] != 0x0B:
                raise RuntimeError(
                    f"Unexpected trailing instructions in `{hash_export_name}`: {body.hex()}"
                )
            content_hash = val
            break
        p += body_len

    if content_hash is None:
        raise RuntimeError(f"Failed to decode `{hash_export_name}` from {wasm_path}")

    return (
        content_hash,
        set(exported_funcs.keys()),
        func_imports,
        memory_imports,
        internal_memories,
    )


def verify_oob_web_pkg(repo_root: Path) -> dict:
    oob_dir = repo_root / "web/pkg-oob"
    wasm_path = oob_dir / "s3nomi_oob_wasm_bg.wasm"
    js_path = oob_dir / "s3nomi_oob_wasm.js"
    pkg_json_path = oob_dir / "package.json"
    gitignore_path = oob_dir / ".gitignore"

    for required in (wasm_path, js_path, pkg_json_path):
        if not required.is_file():
            raise RuntimeError(
                f"Missing required WebRTC Out-of-Band WASM sidecar artifact: {required} "
                f"(run ./tool/build_oob_wasm.sh or ./tool/dev.sh wasm)"
            )

    if gitignore_path.exists():
        raise RuntimeError(
            f"Unexpected {gitignore_path} present (run ./tool/build_oob_wasm.sh to clean it)"
        )

    pkg_meta = json.loads(pkg_json_path.read_text(encoding="utf-8"))
    expected_files = {"s3nomi_oob_wasm_bg.wasm", "s3nomi_oob_wasm.js"}
    if not expected_files.issubset(set(pkg_meta.get("files", []))):
        raise RuntimeError(f"{pkg_json_path} `files` field is missing expected WASM/JS entries")

    js_src = js_path.read_text(encoding="utf-8")
    if re.search(r"\bshared\s*:\s*true\b", js_src):
        raise RuntimeError(
            f"{js_path} must remain single-threaded and never allocate shared WebAssembly.Memory"
        )
    if "s3nomiIt" in js_src:
        raise RuntimeError(
            f"{js_path} exports test-only integration hooks (s3nomiIt*) into shipped web/pkg-oob/"
        )

    js_exports = set(
        re.findall(r"\bexport\s+function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", js_src)
    )
    missing_oob_exports = sorted(REQUIRED_OOB_WASM_EXPORTS - js_exports)
    if missing_oob_exports:
        raise RuntimeError(
            f"{js_path} is missing required WebRTC Out-of-Band JS export(s): "
            f"{', '.join(missing_oob_exports)}"
        )

    wasm_raw_bytes = wasm_path.read_bytes()
    if len(wasm_raw_bytes) > MAX_OOB_WASM_BINARY_BYTES:
        raise RuntimeError(
            f"{wasm_path} is {len(wasm_raw_bytes)} bytes, exceeding the 1.4 MiB "
            f"({MAX_OOB_WASM_BINARY_BYTES} bytes) sidecar WASM size ceiling (34.3)"
        )
    if b"s3nomiIt" in wasm_raw_bytes:
        raise RuntimeError(
            f"{wasm_path} embeds test-only integration hooks (s3nomiIt*) in shipped web/pkg-oob/"
        )

    js_raw_bytes = js_src.encode("utf-8")
    for forbidden in FORBIDDEN_WASM_SERVER_AND_DRM_STRINGS:
        if forbidden in wasm_raw_bytes:
            raise RuntimeError(
                f"{wasm_path} contains forbidden server IP or retired DRM marker "
                f"{forbidden.decode('utf-8', errors='replace')!r} (29.10d)"
            )
        if forbidden in js_raw_bytes:
            raise RuntimeError(
                f"{js_path} contains forbidden server IP or retired DRM marker "
                f"{forbidden.decode('utf-8', errors='replace')!r} (29.10d)"
            )

    expected_oob_hash = compute_oob_rust_content_hash(repo_root)
    (
        oob_wasm_hash,
        oob_wasm_exports,
        oob_func_imports,
        oob_memory_imports,
        oob_internal_memories,
    ) = inspect_wasm_binary(
        wasm_path,
        hash_export_name="s3nomi_oob_get_rust_content_hash",
    )
    if oob_wasm_hash != expected_oob_hash:
        raise RuntimeError(
            f"Stale OOB sidecar WASM binary in {wasm_path}: "
            f"s3nomi_oob_get_rust_content_hash() == {oob_wasm_hash}, but current "
            f"rust/s3nomi_oob_wasm sources hash to {expected_oob_hash} "
            f"(re-run ./tool/build_oob_wasm.sh or ./tool/dev.sh wasm)"
        )

    if not oob_memory_imports and not oob_internal_memories:
        raise RuntimeError(
            f"{wasm_path} defines neither Section 2 imported memory nor Section 5 internal memory"
        )
    for mod_name, imp_name, flags, _, _ in oob_memory_imports:
        if (flags & 0x02) != 0:
            raise RuntimeError(
                f"{wasm_path} Section 2 memory import {mod_name}.{imp_name} must remain "
                f"single-threaded/unshared (got flags=0x{flags:02x})"
            )
    for flags, _, _ in oob_internal_memories:
        if (flags & 0x02) != 0:
            raise RuntimeError(
                f"{wasm_path} Section 5 internal memory must remain "
                f"single-threaded/unshared (got flags=0x{flags:02x})"
            )

    missing_oob_wasm_exports = sorted(REQUIRED_OOB_WASM_EXPORTS - oob_wasm_exports)
    if missing_oob_wasm_exports:
        raise RuntimeError(
            f"{wasm_path} is missing exported WASM function(s): "
            f"{', '.join(missing_oob_wasm_exports)}"
        )

    js_import_defs = set(
        re.findall(r"(?:^|[,{\s])([A-Za-z_$][A-Za-z0-9_$]*)\s*:", js_src, flags=re.M)
    )
    missing_oob_imports = sorted(
        f"{mod_name}.{imp_name}"
        for mod_name, imp_name in oob_func_imports
        if imp_name not in js_import_defs
    )
    if missing_oob_imports:
        raise RuntimeError(
            f"{js_path} is missing WASM Section 2 function import shim(s) required by "
            f"{wasm_path}: {', '.join(missing_oob_imports)} (re-run ./tool/build_oob_wasm.sh)"
        )

    oob_wbg_stems = sorted(
        {normalize_wbg_import_stem(imp_name) for _, imp_name in oob_func_imports}
    )

    return {
        "rust_content_hash": oob_wasm_hash,
        "js_exports": sorted(js_exports),
        "wbg_import_stems": oob_wbg_stems,
        "package_json": pkg_meta,
    }


WEB_ASSETS_MANIFEST_SCHEMA = "s3nomi-web-assets-v1"
WEB_ASSETS_MANIFEST_NAME = "web-assets-manifest.json"
EXCLUDED_WEB_MANIFEST_PATHS = frozenset({"pkg/package.json", "pkg-oob/package.json"})
FORBIDDEN_WEB_CDN_SUBSTRINGS = (b"gstatic.com", b"googleapis.com")
FLUTTER_SDK_BUILD_CDN_FILES = frozenset({
    "flutter.js",
    "flutter.js.map",
    "flutter_bootstrap.js",
    "main.dart.js",
})
ALLOWED_FLUTTER_SDK_CDN_PATTERNS = (
    re.compile(r'https://www\.gstatic\.com/flutter-canvaskit'),
    re.compile(r'https://fonts\.gstatic\.com/s/'),
)


def classify_web_asset_surface(rel: str) -> str:
    if rel in ("share.html", "share.js"):
        return "share"
    if rel == "favicon.png" or rel.startswith("pkg-oob/") or rel.startswith("icons/"):
        return "shared"
    return "vault"


def assert_no_external_font_cdn_refs(web_dir: Path) -> None:
    if not web_dir.is_dir():
        return
    is_build_web = web_dir.name == "web" and web_dir.parent.name == "build"
    hits: list[str] = []
    for child in sorted(web_dir.rglob("*")):
        if child.is_symlink() or not child.is_file():
            continue
        rel_parts = child.relative_to(web_dir).parts
        if any(part.startswith(".") for part in rel_parts):
            continue
        rel = child.relative_to(web_dir).as_posix()
        if rel == WEB_ASSETS_MANIFEST_NAME or rel in EXCLUDED_WEB_MANIFEST_PATHS:
            continue
        raw_bytes = child.read_bytes()
        raw_lower = raw_bytes.lower()
        if is_build_web and rel in FLUTTER_SDK_BUILD_CDN_FILES:
            # Strip only Flutter's own unreachable SDK fallback literals (guarded by
            # `useLocalCanvasKit: true` and `fontFallbackBaseUrl: "assets/fonts/fallback/"`).
            cleaned = raw_bytes.decode("latin-1")
            for pat in ALLOWED_FLUTTER_SDK_CDN_PATTERNS:
                cleaned = pat.sub("", cleaned)
            raw_lower = cleaned.lower().encode("latin-1")
        for needle in FORBIDDEN_WEB_CDN_SUBSTRINGS:
            if needle in raw_lower:
                hits.append(f"{rel} ({needle.decode('ascii')})")
    if hits:
        raise RuntimeError(
            f"Forbidden external CDN/font reference(s) found in {web_dir}: {', '.join(hits)}"
        )
    if is_build_web:
        bootstrap_path = web_dir / "flutter_bootstrap.js"
        if bootstrap_path.is_file():
            bs_text = bootstrap_path.read_text(encoding="utf-8", errors="replace")
            if '"useLocalCanvasKit":true' not in bs_text:
                raise RuntimeError(
                    f"{bootstrap_path} is missing \"useLocalCanvasKit\":true "
                    "(build with `--no-web-resources-cdn`)."
                )
            if "fontFallbackBaseUrl" not in bs_text:
                raise RuntimeError(
                    f"{bootstrap_path} is missing fontFallbackBaseUrl override "
                    "(required to prevent runtime fonts.gstatic.com requests)."
                )
        font_manifest_path = web_dir / "assets/FontManifest.json"
        if font_manifest_path.is_file():
            fm_text = font_manifest_path.read_text(encoding="utf-8")
            for fam in ("NotoSans", "NotoSansArabic", "NotoSansDevanagari", "NotoSansMono"):
                if f'"family":"{fam}"' not in fm_text:
                    raise RuntimeError(
                        f"{font_manifest_path} is missing bundled offline font family '{fam}'."
                    )

BLAKE3_IV = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)
BLAKE3_MSG_PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
BLAKE3_CHUNK_START = 1
BLAKE3_CHUNK_END = 2
BLAKE3_PARENT = 4
BLAKE3_ROOT = 8


def _blake3_compress(
    cv: tuple[int, ...],
    m: list[int],
    counter: int,
    block_len: int,
    flags: int,
) -> tuple[int, ...]:
    iv = BLAKE3_IV
    s = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        iv[0], iv[1], iv[2], iv[3],
        counter & 0xFFFFFFFF, (counter >> 32) & 0xFFFFFFFF, block_len, flags,
    ]
    w = list(m)
    for r in range(7):
        for a, b, c, d, mx, my in (
            (0, 4, 8, 12, w[0], w[1]),
            (1, 5, 9, 13, w[2], w[3]),
            (2, 6, 10, 14, w[4], w[5]),
            (3, 7, 11, 15, w[6], w[7]),
            (0, 5, 10, 15, w[8], w[9]),
            (1, 6, 11, 12, w[10], w[11]),
            (2, 7, 8, 13, w[12], w[13]),
            (3, 4, 9, 14, w[14], w[15]),
        ):
            sa = (s[a] + s[b] + mx) & 0xFFFFFFFF
            sd = s[d] ^ sa
            sd = ((sd >> 16) | (sd << 16)) & 0xFFFFFFFF
            sc = (s[c] + sd) & 0xFFFFFFFF
            sb = s[b] ^ sc
            sb = ((sb >> 12) | (sb << 20)) & 0xFFFFFFFF
            sa = (sa + sb + my) & 0xFFFFFFFF
            sd = sd ^ sa
            sd = ((sd >> 8) | (sd << 24)) & 0xFFFFFFFF
            sc = (sc + sd) & 0xFFFFFFFF
            sb = sb ^ sc
            sb = ((sb >> 7) | (sb << 25)) & 0xFFFFFFFF
            s[a], s[b], s[c], s[d] = sa, sb, sc, sd
        if r < 6:
            w = [w[i] for i in BLAKE3_MSG_PERM]
    return tuple((s[i] ^ s[i + 8]) & 0xFFFFFFFF for i in range(8))


def _blake3_chunk_node(
    chunk: bytes,
    counter: int,
) -> tuple[tuple[int, ...], list[int], int, int, int]:
    cv = BLAKE3_IV
    n = len(chunk)
    block_count = 1 if n == 0 else (n + 63) // 64
    for b in range(block_count - 1):
        words = list(struct.unpack("<16I", chunk[b * 64 : (b + 1) * 64]))
        fl = BLAKE3_CHUNK_START if b == 0 else 0
        cv = _blake3_compress(cv, words, counter, 64, fl)
    last_raw = chunk[(block_count - 1) * 64 :]
    last_padded = last_raw + b"\x00" * (64 - len(last_raw))
    last_words = list(struct.unpack("<16I", last_padded))
    last_flags = BLAKE3_CHUNK_END | (BLAKE3_CHUNK_START if block_count == 1 else 0)
    return (cv, last_words, counter, len(last_raw), last_flags)


def blake3_hex(data: bytes) -> str:
    cv_stack: list[tuple[int, ...]] = []
    n = len(data)
    offset = 0
    chunk_idx = 0
    while n - offset > 1024:
        in_cv, words, cnt, blen, fl = _blake3_chunk_node(
            data[offset : offset + 1024],
            chunk_idx,
        )
        cv = _blake3_compress(in_cv, words, cnt, blen, fl)
        total_chunks = chunk_idx + 1
        while (total_chunks & 1) == 0:
            left_cv = cv_stack.pop()
            cv = _blake3_compress(
                BLAKE3_IV,
                list(left_cv) + list(cv),
                0,
                64,
                BLAKE3_PARENT,
            )
            total_chunks >>= 1
        cv_stack.append(cv)
        offset += 1024
        chunk_idx += 1

    in_cv, words, cnt, blen, fl = _blake3_chunk_node(data[offset:], chunk_idx)
    while cv_stack:
        right_cv = _blake3_compress(in_cv, words, cnt, blen, fl)
        left_cv = cv_stack.pop()
        in_cv = BLAKE3_IV
        words = list(left_cv) + list(right_cv)
        cnt = 0
        blen = 64
        fl = BLAKE3_PARENT
    root_cv = _blake3_compress(in_cv, words, cnt, blen, fl | BLAKE3_ROOT)
    return struct.pack("<8I", *root_cv).hex()


def build_web_assets_manifest(web_dir: Path) -> tuple[dict, str]:
    if not web_dir.is_dir():
        raise RuntimeError(f"Web asset directory does not exist: {web_dir}")
    if not (web_dir / "index.html").is_file():
        raise RuntimeError(f"Missing index.html in web asset directory: {web_dir}")

    collected: list[tuple[str, Path]] = []
    for child in web_dir.rglob("*"):
        if child.is_symlink():
            raise RuntimeError(f"Unexpected symlink in web asset directory: {child}")
        if not child.is_file():
            continue
        rel_parts = child.relative_to(web_dir).parts
        if any(part.startswith(".") for part in rel_parts):
            continue
        rel = child.relative_to(web_dir).as_posix()
        if rel == WEB_ASSETS_MANIFEST_NAME or rel in EXCLUDED_WEB_MANIFEST_PATHS:
            continue
        collected.append((rel, child))

    collected.sort(key=lambda item: item[0])
    assets: dict[str, dict] = {}
    for rel, file_path in collected:
        raw = file_path.read_bytes()
        assets[rel] = {
            "size": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "blake3": blake3_hex(raw),
            "surface": classify_web_asset_surface(rel),
        }

    manifest = {
        "schema": WEB_ASSETS_MANIFEST_SCHEMA,
        "assets": assets,
    }
    rendered = json.dumps(manifest, indent=2) + "\n"
    return manifest, rendered


def assert_custom_service_worker_intact(repo_root: Path, web_dir: Path) -> None:
    src_sw = repo_root / "web/flutter_service_worker.js"
    dst_sw = web_dir / "flutter_service_worker.js"
    if not src_sw.is_file() or src_sw.resolve() == dst_sw.resolve():
        return
    if not dst_sw.is_file():
        raise RuntimeError(
            f"Missing custom COI service worker {dst_sw} (expected copy of {src_sw})."
        )
    if src_sw.read_bytes() != dst_sw.read_bytes():
        raise RuntimeError(
            f"Service worker mismatch: {dst_sw} does not match {src_sw} "
            "(Flutter's service-worker generator must not overwrite the custom COI worker; "
            "pass `--pwa-strategy=none` if using an older Flutter SDK)."
        )


def verify_or_write_web_assets_manifest(
    web_dir: Path,
    check_only: bool = False,
    repo_root: Path | None = None,
) -> dict:
    assert_no_external_font_cdn_refs(web_dir)
    if web_dir.name == "web" and web_dir.parent.name == "build":
        effective_root = repo_root if repo_root is not None else web_dir.parent.parent
        assert_custom_service_worker_intact(effective_root, web_dir)
    manifest, rendered = build_web_assets_manifest(web_dir)
    manifest_path = web_dir / WEB_ASSETS_MANIFEST_NAME
    if check_only:
        if not manifest_path.is_file():
            raise RuntimeError(
                f"Missing {manifest_path} (run `./tool/dev.sh web-manifest` or `./tool/dev.sh wasm`)"
            )
        existing_raw = manifest_path.read_text(encoding="utf-8")
        try:
            existing_obj = json.loads(existing_raw)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"Invalid JSON in {manifest_path}: {exc}") from exc
        if existing_obj != manifest:
            old_assets = existing_obj.get("assets", {}) if isinstance(existing_obj, dict) else {}
            new_assets = manifest["assets"]
            missing = sorted(set(new_assets.keys()) - set(old_assets.keys()))
            extra = sorted(set(old_assets.keys()) - set(new_assets.keys()))
            changed = sorted(
                k for k in set(new_assets.keys()) & set(old_assets.keys()) if old_assets[k] != new_assets[k]
            )
            raise RuntimeError(
                f"Stale {manifest_path} (missing={missing}, extra={extra}, changed={changed}); "
                "run `./tool/dev.sh web-manifest` or `./tool/dev.sh wasm`."
            )
        if existing_raw != rendered:
            raise RuntimeError(
                f"Non-canonical formatting in {manifest_path}; run `./tool/dev.sh web-manifest`."
            )
        return manifest

    staged = manifest_path.with_name(f".{manifest_path.name}.tmp.{os.getpid()}")
    staged.write_text(rendered, encoding="utf-8")
    os.replace(staged, manifest_path)
    return manifest


def verify_web_pkg(
    repo_root: Path,
    save_manifest: Path | None = None,
    compare_manifest: Path | None = None,
) -> dict:
    pkg_dir = repo_root / "web/pkg"
    wasm_path = pkg_dir / "rust_lib_s3nomi_app_bg.wasm"
    js_path = pkg_dir / "rust_lib_s3nomi_app.js"
    pkg_json_path = pkg_dir / "package.json"
    gitignore_path = pkg_dir / ".gitignore"
    frb_dart_path = repo_root / "lib/src/rust/frb_generated.dart"
    frb_web_dart_path = repo_root / "lib/src/rust/frb_generated.web.dart"

    for required in (wasm_path, js_path, pkg_json_path, frb_dart_path, frb_web_dart_path):
        if not required.is_file():
            raise RuntimeError(f"Missing required artifact: {required}")

    if gitignore_path.exists():
        raise RuntimeError(
            f"Unexpected {gitignore_path} present (run ./tool/build_web_wasm.sh to clean it)"
        )

    pkg_meta = json.loads(pkg_json_path.read_text(encoding="utf-8"))
    expected_files = {"rust_lib_s3nomi_app_bg.wasm", "rust_lib_s3nomi_app.js"}
    if not expected_files.issubset(set(pkg_meta.get("files", []))):
        raise RuntimeError(f"{pkg_json_path} `files` field is missing expected WASM/JS entries")

    js_src = js_path.read_text(encoding="utf-8")
    mem_matches = re.findall(r"new\s+WebAssembly\.Memory\s*\(\s*\{([^}]*)\}\s*\)", js_src)
    if not mem_matches:
        raise RuntimeError(f"No `new WebAssembly.Memory({{...}})` declaration found in {js_path}")
    for mem_cfg in mem_matches:
        if not re.search(r"\bmaximum\s*:\s*4096\b", mem_cfg):
            raise RuntimeError(
                f"{js_path} WebAssembly.Memory does not enforce maximum=4096 pages (256 MiB): {{{mem_cfg}}}"
            )
        if not re.search(r"\bshared\s*:\s*true\b", mem_cfg):
            raise RuntimeError(
                f"{js_path} WebAssembly.Memory is missing shared=true: {{{mem_cfg}}}"
            )

    js_exports = set(re.findall(r"\bexports\.([A-Za-z_][A-Za-z0-9_]*)\s*=", js_src))
    missing_core = sorted(REQUIRED_CORE_WASM_EXPORTS - js_exports)
    if missing_core:
        raise RuntimeError(
            f"{js_path} is missing core FRB WebAssembly JS exports: {', '.join(missing_core)}"
        )

    web_dart_src = frb_web_dart_path.read_text(encoding="utf-8")
    declared_web_externals = parse_rust_lib_wasm_module_externals(web_dart_src, frb_web_dart_path)

    missing_js_externals = sorted(declared_web_externals - js_exports)
    if missing_js_externals:
        raise RuntimeError(
            f"{js_path} is missing `RustLibWasmModule` symbol(s) required by "
            f"{frb_web_dart_path}: {', '.join(missing_js_externals)} "
            f"(re-run ./tool/dev.sh wasm)"
        )

    frb_dart_src = frb_dart_path.read_text(encoding="utf-8")
    hash_match = re.search(r"\bint\s+get\s+rustContentHash\s*=>\s*(-?\d+)\s*;", frb_dart_src)
    if not hash_match:
        raise RuntimeError(f"Could not parse `rustContentHash` from {frb_dart_path}")
    expected_hash = int(hash_match.group(1))

    wasm_raw_bytes = wasm_path.read_bytes()
    if len(wasm_raw_bytes) > MAX_WASM_BINARY_BYTES:
        raise RuntimeError(
            f"{wasm_path} is {len(wasm_raw_bytes)} bytes, exceeding the 3.5 MiB "
            f"({MAX_WASM_BINARY_BYTES} bytes) WASM size budget (29.10d)"
        )
    js_raw_bytes = js_src.encode("utf-8")
    for forbidden in FORBIDDEN_WASM_SERVER_AND_DRM_STRINGS:
        if forbidden in wasm_raw_bytes:
            raise RuntimeError(
                f"{wasm_path} contains forbidden server IP or retired DRM marker "
                f"{forbidden.decode('utf-8', errors='replace')!r} (29.10d)"
            )
        if forbidden in js_raw_bytes:
            raise RuntimeError(
                f"{js_path} contains forbidden server IP or retired DRM marker "
                f"{forbidden.decode('utf-8', errors='replace')!r} (29.10d)"
            )

    wasm_hash, wasm_exports, func_imports, memory_imports, _ = inspect_wasm_binary(wasm_path)
    if wasm_hash != expected_hash:
        raise RuntimeError(
            f"Stale WASM binary in {wasm_path}: frb_get_rust_content_hash() == {wasm_hash}, "
            f"but {frb_dart_path} expects {expected_hash} (re-run ./tool/dev.sh wasm)"
        )

    # Verify WASM binary Section 2 imports a shared 4096-page bounded linear memory (`flags == 0x03`).
    if not memory_imports:
        raise RuntimeError(
            f"{wasm_path} does not import shared WebAssembly.Memory in WASM Section 2"
        )
    for mod_name, imp_name, flags, init_pages, max_pages in memory_imports:
        if (flags & 0x03) != 0x03 or max_pages != 4096:
            raise RuntimeError(
                f"{wasm_path} memory import {mod_name}.{imp_name} does not enforce "
                f"shared bounded 4096-page memory (got flags=0x{flags:02x}, init={init_pages}, max={max_pages})"
            )

    # Verify every WASM function import (`__wbg_*`, `__wbindgen_*`, etc.) is provided by `rust_lib_s3nomi_app.js`.
    js_import_defs = set(
        re.findall(r"(?:^|[,{\s])([A-Za-z_$][A-Za-z0-9_$]*)\s*:", js_src, flags=re.M)
    )
    missing_wasm_imports = sorted(
        f"{mod_name}.{imp_name}"
        for mod_name, imp_name in func_imports
        if imp_name not in js_import_defs
    )
    if missing_wasm_imports:
        raise RuntimeError(
            f"{js_path} is missing WASM Section 2 function import shim(s) required by "
            f"{wasm_path}: {', '.join(missing_wasm_imports)} (re-run ./tool/dev.sh wasm)"
        )

    missing_wasm_externals = sorted(declared_web_externals - wasm_exports)
    if missing_wasm_externals:
        raise RuntimeError(
            f"{wasm_path} is missing exported WASM function(s): {', '.join(missing_wasm_externals)}"
        )

    wbg_import_stems = sorted({normalize_wbg_import_stem(imp_name) for _, imp_name in func_imports})

    manifest: dict = {
        "rust_content_hash": wasm_hash,
        "js_exports": sorted(js_exports),
        "declared_web_externals": sorted(declared_web_externals),
        "wbg_import_stems": wbg_import_stems,
        "package_json": pkg_meta,
    }
    if (repo_root / "rust/s3nomi_oob_wasm").is_dir() or (repo_root / "web/pkg-oob").exists():
        manifest["oob_pkg"] = verify_oob_web_pkg(repo_root)

    if compare_manifest is None and (
        (repo_root / "web/index.html").is_file()
        or (repo_root / "web" / WEB_ASSETS_MANIFEST_NAME).is_file()
    ):
        verify_or_write_web_assets_manifest(repo_root / "web", check_only=True)

    if save_manifest is not None:
        save_manifest.parent.mkdir(parents=True, exist_ok=True)
        save_manifest.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    if compare_manifest is not None:
        prior = json.loads(compare_manifest.read_text(encoding="utf-8"))
        if prior != manifest:
            raise RuntimeError(
                "Freshly built web/pkg/ ABI/import/export manifest drifted from committed web/pkg/!\n"
                f"Committed: {json.dumps(prior, sort_keys=True)}\n"
                f"Built:     {json.dumps(manifest, sort_keys=True)}\n"
                "Re-run `./tool/dev.sh wasm` and commit the updated `web/pkg/` files."
            )

    return manifest


def take_snapshot(repo_root: Path, snap_dir: Path, kind: str) -> None:
    dest_root = snap_dir / "before"
    dest_root.mkdir(parents=True, exist_ok=True)
    for rel in SNAPSHOT_TARGETS[kind]:
        src = repo_root / rel
        dst = dest_root / rel
        if src.is_dir() and not src.is_symlink():
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(src, dst, copy_function=shutil.copy2)
        elif src.exists():
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)


def restore_snapshot(repo_root: Path, snap_dir: Path, kind: str) -> None:
    """Signal-shielded atomic restore preserving exact `mtime`s (`shutil.copy2`)."""
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    snap_base = snap_dir / "before"
    if not snap_base.is_dir():
        return
    pid = os.getpid()
    for rel in SNAPSHOT_TARGETS[kind]:
        src = snap_base / rel
        dst = repo_root / rel
        if src.is_dir() and not src.is_symlink():
            dst.parent.mkdir(parents=True, exist_ok=True)
            staged = dst.with_name(f".{dst.name}.restore.{pid}")
            displaced = dst.with_name(f".{dst.name}.displaced.{pid}")
            if staged.exists():
                shutil.rmtree(staged)
            if displaced.exists():
                shutil.rmtree(displaced)
            shutil.copytree(src, staged, copy_function=shutil.copy2)
            if dst.is_dir() and not dst.is_symlink():
                os.replace(dst, displaced)
                os.replace(staged, dst)
                shutil.rmtree(displaced)
            else:
                if dst.exists() or dst.is_symlink():
                    dst.unlink()
                os.replace(staged, dst)
        elif src.exists():
            dst.parent.mkdir(parents=True, exist_ok=True)
            staged = dst.with_name(f".{dst.name}.restore.{pid}")
            shutil.copy2(src, staged)
            if dst.is_dir() and not dst.is_symlink():
                shutil.rmtree(dst)
            os.replace(staged, dst)
        else:
            if dst.is_dir() and not dst.is_symlink():
                shutil.rmtree(dst)
            elif dst.exists() or dst.is_symlink():
                dst.unlink()


def collect_tree_hashes(root: Path, targets: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for rel in targets:
        p = root / rel
        if p.is_file():
            out[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file():
                    sub_rel = child.relative_to(root).as_posix()
                    out[sub_rel] = hashlib.sha256(child.read_bytes()).hexdigest()
    return out


def compare_snapshot(repo_root: Path, snap_dir: Path, kind: str) -> list[str]:
    targets = SNAPSHOT_TARGETS[kind]
    before = collect_tree_hashes(snap_dir / "before", targets)
    after = collect_tree_hashes(repo_root, targets)
    diffs: list[str] = []
    for k in sorted(set(before.keys()) | set(after.keys())):
        b_hash = before.get(k)
        a_hash = after.get(k)
        if b_hash is None:
            diffs.append(f"+ added   {k}")
        elif a_hash is None:
            diffs.append(f"- removed {k}")
        elif b_hash != a_hash:
            diffs.append(f"M changed {k}")
    return diffs


def format_rust_file_isolated(file_path: Path, rel_label: str, edition: str, check_only: bool) -> bool:
    """Formats a single `.rs` file via `rustfmt` stdin so `mod ...;` children are never traversed."""
    original = file_path.read_bytes()
    res = subprocess.run(
        ["rustfmt", "--edition", edition, "--emit", "stdout"],
        input=original,
        capture_output=True,
    )
    if res.returncode != 0:
        sys.stderr.write(
            f"rustfmt failed on {rel_label} (exit {res.returncode}):\n"
            f"{res.stderr.decode('utf-8', errors='replace')}"
        )
        return False
    formatted = res.stdout
    if formatted != original:
        if check_only:
            print(f"Would reformat {rel_label}", file=sys.stderr)
            return False
        staged = file_path.with_name(f".{file_path.name}.fmt.{os.getpid()}")
        staged.write_bytes(formatted)
        os.replace(staged, file_path)
    return True


def dynamic_protected_target_prefixes(repo_root: Path) -> tuple[str, ...]:
    repo_resolved = repo_root.resolve()
    prefixes: list[str] = []
    raw_env = os.environ.get("CARGO_TARGET_DIR", "").strip()
    candidate_dirs = [resolve_cargo_target_dir(repo_root)]
    if raw_env and not Path(raw_env).is_absolute():
        candidate_dirs.append((repo_resolved / raw_env).resolve())
    for cand in candidate_dirs:
        try:
            rel = cand.resolve().relative_to(repo_resolved).as_posix().rstrip("/")
            if rel:
                prefixes.append(rel + "/")
        except ValueError:
            pass
    return tuple(sorted(set(prefixes)))


def walk_eligible_sources(
    base_dir: Path,
    repo_resolved: Path,
    extra_prefixes: tuple[str, ...],
) -> list[str]:
    found: list[str] = []
    for cur_root, dirnames, filenames in os.walk(base_dir):
        cur_path = Path(cur_root)
        # Prune `.git` and protected directories in-place so `rust/target` and `.dart_tool` are never walked.
        pruned_dirs: list[str] = []
        for d in sorted(dirnames):
            if d == ".git":
                continue
            rel_dir = (cur_path / d).resolve().relative_to(repo_resolved).as_posix()
            if is_protected_fmt_path(rel_dir + "/", extra_prefixes):
                continue
            pruned_dirs.append(d)
        dirnames[:] = pruned_dirs
        for fname in sorted(filenames):
            if fname.endswith((".rs", ".dart")):
                rel_file = (cur_path / fname).resolve().relative_to(repo_resolved).as_posix()
                found.append(rel_file)
    return found


def run_fmt(repo_root: Path, check_only: bool, all_files: bool, raw_paths: list[str]) -> int:
    repo_resolved = repo_root.resolve()
    extra_prefixes = dynamic_protected_target_prefixes(repo_resolved)
    candidates: list[str] = []
    skipped_protected: list[str] = []
    if all_files:
        for base in ("rust", "lib", "test", "integration_test", "test_driver"):
            base_dir = repo_resolved / base
            if not base_dir.is_dir():
                continue
            candidates.extend(walk_eligible_sources(base_dir, repo_resolved, extra_prefixes))
    elif raw_paths:
        for raw in raw_paths:
            p = (repo_resolved / raw).resolve() if not Path(raw).is_absolute() else Path(raw).resolve()
            try:
                rel = p.relative_to(repo_resolved).as_posix()
            except ValueError:
                raise RuntimeError(f"Path outside repository root: {raw}")
            if p.is_file():
                candidates.append(rel)
            elif p.is_dir():
                if rel and is_protected_fmt_path(rel + "/", extra_prefixes):
                    skipped_protected.append(rel + "/")
                else:
                    candidates.extend(walk_eligible_sources(p, repo_resolved, extra_prefixes))
            else:
                raise RuntimeError(f"Path does not exist: {raw}")
    else:
        diff_res = subprocess.run(
            ["git", "diff", "--name-only", "--diff-filter=ACMR", "HEAD"],
            cwd=repo_resolved,
            check=True,
            capture_output=True,
            text=True,
        )
        untracked_res = subprocess.run(
            ["git", "ls-files", "--others", "--exclude-standard"],
            cwd=repo_resolved,
            check=True,
            capture_output=True,
            text=True,
        )
        seen: set[str] = set()
        for line in (diff_res.stdout + "\n" + untracked_res.stdout).splitlines():
            rel = line.strip()
            if rel and rel not in seen and (repo_resolved / rel).is_file():
                seen.add(rel)
                candidates.append(rel)

    rs_2021: list[str] = []
    rs_2024: list[str] = []
    dart_files: list[str] = []

    for rel in sorted(set(candidates)):
        if not (rel.endswith(".rs") or rel.endswith(".dart")):
            continue
        if is_protected_fmt_path(rel, extra_prefixes):
            skipped_protected.append(rel)
            continue
        if rel.endswith(".rs"):
            if rel.startswith("rust/s3nomi_inspection/"):
                rs_2024.append(rel)
            else:
                rs_2021.append(rel)
        elif rel.endswith(".dart"):
            dart_files.append(rel)

    if skipped_protected and raw_paths:
        print(
            f"Skipping {len(skipped_protected)} generated/synced path(s): "
            f"{', '.join(sorted(set(skipped_protected)))}"
        )

    if not rs_2021 and not rs_2024 and not dart_files:
        print("fmt: no eligible hand-written .rs or .dart files to process.")
        return 0

    failed = False
    for edition, group in (("2021", rs_2021), ("2024", rs_2024)):
        for rel in group:
            if not format_rust_file_isolated(repo_resolved / rel, rel, edition, check_only):
                failed = True

    if dart_files:
        cmd = ["dart", "format"]
        if check_only:
            cmd.extend(["--output=none", "--set-exit-if-changed"])
        cmd.extend(dart_files)
        res = subprocess.run(cmd, cwd=repo_resolved)
        if res.returncode != 0:
            failed = True

    return 1 if failed else 0


def resolve_test_concurrency() -> int:
    raw = os.environ.get("S3NOMI_TEST_CONCURRENCY", "").strip()
    if raw:
        val = int(raw)
        if val < 1:
            raise RuntimeError(f"S3NOMI_TEST_CONCURRENCY must be >= 1, got {raw}")
        return val
    cpus = os.cpu_count() or 2
    return max(1, min(4, cpus // 2))


def resolve_cargo_target_dir(repo_root: Path) -> Path:
    raw_env = os.environ.get("CARGO_TARGET_DIR", "").strip()
    if raw_env:
        base = Path(raw_env)
        if not base.is_absolute():
            base = (repo_root / "rust" / base).resolve()
        return base
    return (repo_root / "rust/target").resolve()


def resolve_dev_ffi_dylib(repo_root: Path) -> Path:
    if sys.platform == "win32":
        lib_name = "rust_lib_s3nomi_app.dll"
    elif sys.platform == "darwin":
        lib_name = "librust_lib_s3nomi_app.dylib"
    else:
        lib_name = "librust_lib_s3nomi_app.so"
    dylib = resolve_cargo_target_dir(repo_root) / "dev-ffi" / lib_name
    if not dylib.is_file():
        raise RuntimeError(f"Expected dev-ffi library not found at {dylib}")
    return dylib.resolve()


def encode_uleb128(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def encode_sleb128_i32(val: int) -> bytes:
    out = bytearray()
    more = True
    while more:
        b = val & 0x7F
        val >>= 7
        if (val == 0 and (b & 0x40) == 0) or (val == -1 and (b & 0x40) != 0):
            more = False
        else:
            b |= 0x80
        out.append(b)
    return bytes(out)


def build_synthetic_wasm(
    content_hash: int,
    extra_exports: list[str],
    func_imports: list[str] | None = None,
    mem_flags: int = 0x03,
    mem_max: int = 4096,
    hash_export_name: str = "frb_get_rust_content_hash",
    use_internal_memory: bool = False,
) -> bytes:
    """Constructs a minimal valid WASM binary with configurable Section 2/5 memory & Section 7 exports."""
    if func_imports is None:
        func_imports = ["__wbg_new_1dbf7428bba60a42", "__wbindgen_object_drop_ref"]

    def section(sec_id: int, payload: bytes) -> bytes:
        return bytes([sec_id]) + encode_uleb128(len(payload)) + payload

    type_payload = bytes([
        2,
        0x60, 0, 1, 0x7F,
        0x60, 1, 0x7F, 0,
    ])
    mod_bytes = b"./rust_lib_s3nomi_app_bg.js"
    imp_entries = bytearray()
    for fn_imp in func_imports:
        fb = fn_imp.encode("utf-8")
        imp_entries += (
            encode_uleb128(len(mod_bytes))
            + mod_bytes
            + encode_uleb128(len(fb))
            + fb
            + b"\x00"
            + encode_uleb128(1)
        )
    if use_internal_memory:
        import_payload = encode_uleb128(len(func_imports)) + bytes(imp_entries)
        mem_sec_payload = (
            encode_uleb128(1)
            + encode_uleb128(mem_flags)
            + encode_uleb128(17)
            + (encode_uleb128(mem_max) if (mem_flags & 0x01) else b"")
        )
        mem_section_bytes = section(5, mem_sec_payload)
    else:
        mem_name = b"memory"
        imp_mem = (
            encode_uleb128(len(mod_bytes))
            + mod_bytes
            + encode_uleb128(len(mem_name))
            + mem_name
            + b"\x02"
            + encode_uleb128(mem_flags)
            + encode_uleb128(38)
            + (encode_uleb128(mem_max) if (mem_flags & 0x01) else b"")
        )
        import_payload = encode_uleb128(len(func_imports) + 1) + bytes(imp_entries) + imp_mem
        mem_section_bytes = b""

    fn_count = 1 + len(extra_exports)
    func_payload = encode_uleb128(fn_count) + b"\x00" + (b"\x01" * len(extra_exports))

    base_fn_idx = len(func_imports)
    exports_buf = bytearray(encode_uleb128(fn_count))
    first_name = hash_export_name.encode("utf-8")
    exports_buf += (
        encode_uleb128(len(first_name))
        + first_name
        + b"\x00"
        + encode_uleb128(base_fn_idx)
    )
    for i, name in enumerate(extra_exports):
        nb = name.encode("utf-8")
        exports_buf += (
            encode_uleb128(len(nb))
            + nb
            + b"\x00"
            + encode_uleb128(base_fn_idx + 1 + i)
        )

    hash_body = b"\x00\x41" + encode_sleb128_i32(content_hash) + b"\x0b"
    nop_body = b"\x00\x0b"
    code_buf = bytearray(encode_uleb128(fn_count))
    code_buf += encode_uleb128(len(hash_body)) + hash_body
    for _ in extra_exports:
        code_buf += encode_uleb128(len(nop_body)) + nop_body

    return (
        b"\x00asm\x01\x00\x00\x00"
        + section(1, type_payload)
        + section(2, import_payload)
        + section(3, func_payload)
        + mem_section_bytes
        + section(7, bytes(exports_buf))
        + section(10, bytes(code_buf))
    )


ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def strip_rust_comments_and_literals(src: str) -> str:
    """Replaces Rust comments and string/char literals with spaces while preserving newlines and lifetimes."""
    out: list[str] = []
    i = 0
    n = len(src)

    def emit_masked(start: int, end: int) -> None:
        for idx in range(start, end):
            out.append("\n" if src[idx] == "\n" else " ")

    while i < n:
        ch = src[i]
        # Line comment.
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            end = src.find("\n", i + 2)
            end = n if end == -1 else end
            emit_masked(i, end)
            i = end
            continue
        # Nested block comment.
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if src[j] == "/" and j + 1 < n and src[j + 1] == "*":
                    depth += 1
                    j += 2
                elif src[j] == "*" and j + 1 < n and src[j + 1] == "/":
                    depth -= 1
                    j += 2
                else:
                    j += 1
            emit_masked(i, j)
            i = j
            continue

        # Raw / byte-raw / c-raw string literals: r#"..."#, br#"..."#, cr#"..."#.
        raw_prefix_len = 0
        if (
            ch in ("r", "b", "c")
            and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_"))
        ):
            if ch == "r":
                raw_prefix_len = 1
            elif i + 1 < n and src[i + 1] == "r":
                raw_prefix_len = 2
        if raw_prefix_len > 0:
            j = i + raw_prefix_len
            hashes = 0
            while j < n and src[j] == "#":
                hashes += 1
                j += 1
            if j < n and src[j] == '"':
                close = '"' + ("#" * hashes)
                end_idx = src.find(close, j + 1)
                end_pos = n if end_idx == -1 else end_idx + len(close)
                emit_masked(i, end_pos)
                i = end_pos
                continue

        # Byte or C string literal (`b"..."`, `c"..."`) or regular string literal (`"..."`).
        str_start = -1
        if (
            ch in ("b", "c")
            and i + 1 < n
            and src[i + 1] == '"'
            and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_"))
        ):
            str_start = i + 1
        elif ch == '"':
            str_start = i
        if str_start != -1:
            j = str_start + 1
            while j < n:
                if src[j] == "\\":
                    j += 2
                    continue
                if src[j] == '"':
                    j += 1
                    break
                j += 1
            emit_masked(i, j)
            i = j
            continue

        # Byte char literal (`b'a'`, `b'\x..'`) or char literal (`'a'`, `'\u{...}'`), avoiding lifetimes like `'a`.
        char_tick = -1
        if (
            ch == "b"
            and i + 1 < n
            and src[i + 1] == "'"
            and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_"))
        ):
            char_tick = i + 1
        elif ch == "'":
            char_tick = i
        if char_tick != -1:
            if char_tick + 1 < n and src[char_tick + 1] == "\\":
                j = char_tick + 3
                while j < n and src[j] != "'" and src[j] != "\n":
                    j += 1
                if j < n and src[j] == "'":
                    j += 1
                emit_masked(i, j)
                i = j
                continue
            if (
                char_tick + 2 < n
                and src[char_tick + 1] != "'"
                and src[char_tick + 1] != "\n"
                and src[char_tick + 2] == "'"
            ):
                emit_masked(i, char_tick + 3)
                i = char_tick + 3
                continue

        out.append(ch)
        i += 1

    return "".join(out)


def scan_rust_ignored_tests(repo_root: Path) -> list[str]:
    """Scans hand-written Rust sources under `rust/` for forbidden `#[ignore]` test attributes."""
    rust_root = repo_root / "rust"
    if not rust_root.is_dir():
        return []
    excluded_prefixes = (
        "rust/patches/",
        "rust/s3nomi_inspection/fallback/",
    )
    excluded_exact = {
        "rust/src/frb_generated.rs",
    }
    target_dir_env = os.environ.get("CARGO_TARGET_DIR", "").strip()
    custom_target_rel = ""
    if target_dir_env:
        cand = Path(target_dir_env)
        if not cand.is_absolute():
            cand = (rust_root / cand).resolve()
        try:
            custom_target_rel = cand.relative_to(repo_root).as_posix().rstrip("/") + "/"
        except ValueError:
            custom_target_rel = ""

    violations: list[str] = []
    for rs_path in sorted(rust_root.rglob("*.rs")):
        rel = normalize_rel_posix(rs_path.relative_to(repo_root).as_posix())
        if rel in excluded_exact or any(rel.startswith(p) for p in excluded_prefixes):
            continue
        rel_parts = Path(rel).parts
        if "target" in rel_parts or (custom_target_rel and rel.startswith(custom_target_rel)):
            continue
        src = rs_path.read_text(encoding="utf-8", errors="replace")
        cleaned = strip_rust_comments_and_literals(src)
        n = len(cleaned)
        i = 0
        while i < n:
            if cleaned[i] == "#":
                j = i + 1
                while j < n and cleaned[j].isspace():
                    j += 1
                if j < n and cleaned[j] == "[":
                    depth = 1
                    k = j + 1
                    while k < n and depth > 0:
                        if cleaned[k] == "[":
                            depth += 1
                        elif cleaned[k] == "]":
                            depth -= 1
                        k += 1
                    body = cleaned[j + 1 : k - 1].strip() if depth == 0 else ""
                    if not (
                        body.startswith("frb(")
                        or body.startswith("frb ")
                        or body.startswith("flutter_rust_bridge::frb(")
                    ):
                        is_direct_ignore = bool(
                            re.match(r"^(?:[A-Za-z_][A-Za-z0-9_:]*::)?ignore(?:\s*=|\s*$|\s*\()", body)
                        )
                        is_cfg_attr_ignore = bool(
                            body.startswith("cfg_attr")
                            and re.search(r"(?:^|[,\(\s:])ignore\b", body)
                        )
                        if is_direct_ignore or is_cfg_attr_ignore:
                            line_no = cleaned.count("\n", 0, i) + 1
                            violations.append(
                                f"{rel}:{line_no}: forbidden Rust `#[{body}]` attribute"
                            )
                    i = k
                    continue
            i += 1
    return violations


def _consume_dart_string_literal(src: str, start: int) -> int:
    """If a Dart string literal starts at `start`, returns index after closing quote; else -1."""
    n = len(src)
    if start >= n:
        return -1
    is_raw = False
    quote_start = start
    if (
        src[start] == "r"
        and start + 1 < n
        and src[start + 1] in ("'", '"')
        and (start == 0 or not (src[start - 1].isalnum() or src[start - 1] in "_$"))
    ):
        is_raw = True
        quote_start = start + 1
    if quote_start >= n or src[quote_start] not in ("'", '"'):
        return -1
    quote = (
        src[quote_start : quote_start + 3]
        if src[quote_start : quote_start + 3] in ("'''", '"""')
        else src[quote_start]
    )
    i = quote_start + len(quote)
    while i < n:
        if not is_raw and src[i] == "\\":
            i += 2
            continue
        if src.startswith(quote, i):
            return i + len(quote)
        i += 1
    return n


def _strip_dart_comments_preserving_strings(src: str) -> str:
    """Strips Dart `//` and nested `/* ... */` comments outside raw and non-raw strings."""
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            while i < n and src[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if src[j] == "/" and j + 1 < n and src[j + 1] == "*":
                    depth += 1
                    j += 2
                elif src[j] == "*" and j + 1 < n and src[j + 1] == "/":
                    depth -= 1
                    j += 2
                else:
                    if src[j] == "\n":
                        out.append("\n")
                    j += 1
            out.append(" ")
            i = j
            continue
        end_str = _consume_dart_string_literal(src, i)
        if end_str != -1:
            out.append(src[i:end_str])
            i = end_str
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _unwrap_matching_outer_parens(expr: str) -> str:
    s = expr.strip()
    while len(s) >= 2 and s[0] == "(" and s[-1] == ")":
        depth = 0
        matched_end = -1
        i = 0
        n = len(s)
        while i < n:
            end_str = _consume_dart_string_literal(s, i)
            if end_str != -1:
                i = end_str
                continue
            if s[i] == "(":
                depth += 1
            elif s[i] == ")":
                depth -= 1
                if depth == 0:
                    matched_end = i
                    break
            i += 1
        if matched_end == n - 1:
            s = s[1:-1].strip()
        else:
            break
    return s


def _mask_dart_strings_for_skip_check(expr: str) -> str:
    """Replaces Dart string literals in `expr` with `"__STR__"` while preserving structure."""
    out: list[str] = []
    i = 0
    n = len(expr)
    while i < n:
        end_str = _consume_dart_string_literal(expr, i)
        if end_str != -1:
            out.append('"__STR__"')
            i = end_str
            continue
        out.append(expr[i])
        i += 1
    return "".join(out)


def _split_top_level_dart_ternary(masked_expr: str) -> tuple[str, str, str] | None:
    """Splits `cond ? branch_a : branch_b` at nesting depth 0, ignoring `??`."""
    n = len(masked_expr)
    p_depth = 0
    b_depth = 0
    c_depth = 0
    q_idx = -1
    i = 0
    while i < n:
        ch = masked_expr[i]
        if ch == '"':
            end_q = masked_expr.find('"', i + 1)
            i = n if end_q == -1 else end_q + 1
            continue
        if ch == "(":
            p_depth += 1
        elif ch == ")":
            p_depth = max(0, p_depth - 1)
        elif ch == "[":
            b_depth += 1
        elif ch == "]":
            b_depth = max(0, b_depth - 1)
        elif ch == "{":
            c_depth += 1
        elif ch == "}":
            c_depth = max(0, c_depth - 1)
        elif ch == "?" and p_depth == 0 and b_depth == 0 and c_depth == 0:
            if (i + 1 < n and masked_expr[i + 1] == "?") or (i > 0 and masked_expr[i - 1] == "?"):
                i += 1
                continue
            q_idx = i
            break
        i += 1
    if q_idx == -1:
        return None

    q_nesting = 0
    p_depth = 0
    b_depth = 0
    c_depth = 0
    i = q_idx + 1
    while i < n:
        ch = masked_expr[i]
        if ch == '"':
            end_q = masked_expr.find('"', i + 1)
            i = n if end_q == -1 else end_q + 1
            continue
        if ch == "(":
            p_depth += 1
        elif ch == ")":
            p_depth = max(0, p_depth - 1)
        elif ch == "[":
            b_depth += 1
        elif ch == "]":
            b_depth = max(0, b_depth - 1)
        elif ch == "{":
            c_depth += 1
        elif ch == "}":
            c_depth = max(0, c_depth - 1)
        elif p_depth == 0 and b_depth == 0 and c_depth == 0:
            if ch == "?":
                if not ((i + 1 < n and masked_expr[i + 1] == "?") or (i > 0 and masked_expr[i - 1] == "?")):
                    q_nesting += 1
            elif ch == ":":
                if q_nesting == 0:
                    return (
                        masked_expr[:q_idx].strip(),
                        masked_expr[q_idx + 1 : i].strip(),
                        masked_expr[i + 1 :].strip(),
                    )
                q_nesting -= 1
        i += 1
    return None


def _split_top_level_logical_clauses(masked_expr: str) -> list[str]:
    """Splits a boolean condition on top-level `&&` / `||` operators."""
    clauses: list[str] = []
    n = len(masked_expr)
    p_depth = 0
    b_depth = 0
    c_depth = 0
    start = 0
    i = 0
    while i < n:
        ch = masked_expr[i]
        if ch == '"':
            end_q = masked_expr.find('"', i + 1)
            i = n if end_q == -1 else end_q + 1
            continue
        if ch == "(":
            p_depth += 1
        elif ch == ")":
            p_depth = max(0, p_depth - 1)
        elif ch == "[":
            b_depth += 1
        elif ch == "]":
            b_depth = max(0, b_depth - 1)
        elif ch == "{":
            c_depth += 1
        elif ch == "}":
            c_depth = max(0, c_depth - 1)
        elif (
            p_depth == 0
            and b_depth == 0
            and c_depth == 0
            and i + 1 < n
            and masked_expr[i : i + 2] in ("&&", "||")
        ):
            clauses.append(masked_expr[start:i].strip())
            i += 2
            start = i
            continue
        i += 1
    clauses.append(masked_expr[start:].strip())
    return [c for c in clauses if c]


ENV_GATE_SYMBOL_RE = re.compile(
    r"\b(?:Platform\.(?:is[A-Z][A-Za-z0-9_]*|environment|operatingSystem|localeName|version)"
    r"|S3nomiTestFixture\.liveDaemonSkipReason"
    r"|liveSkip"
    r"|kIsWeb"
    r"|defaultTargetPlatform"
    r"|TargetPlatform\.[A-Za-z0-9_]+"
    r"|(?:bool|String|int)\.fromEnvironment)\b"
)

ALLOWED_DART_SKIP_ROOT_IDENTS = {
    "Platform",
    "S3nomiTestFixture",
    "liveSkip",
    "kIsWeb",
    "defaultTargetPlatform",
    "TargetPlatform",
    "bool",
    "String",
    "int",
    "null",
    "const",
    "__STR__",
}


def _is_valid_env_gate_condition(masked_cond: str) -> bool:
    """Returns True strictly when `masked_cond` is composed solely of allowlisted env/platform gates."""
    cond = _unwrap_matching_outer_parens(masked_cond)
    if not cond:
        return False
    # Never allow literal `true` or `false` boolean constants in skip gate conditions
    # (defeats `!false`, `true && true`, `true || Platform.isLinux`, `false ? ... : ...`).
    if re.search(r"\b(?:true|false)\b", cond):
        return False

    clauses = _split_top_level_logical_clauses(cond)
    if not clauses:
        return False

    for raw_clause in clauses:
        clause = _unwrap_matching_outer_parens(raw_clause)
        while clause.startswith("!"):
            clause = _unwrap_matching_outer_parens(clause[1:].strip())
        # Reject static numeric-only or non-env clauses such as `1 == 1` or arbitrary variables.
        if not ENV_GATE_SYMBOL_RE.search(clause):
            return False
        # Inspect every root identifier (not preceded by `.`) and disallow unknown identifiers/numbers
        # outside `[]` subscript keys and safe `== null` / `== "__STR__"` comparisons.
        scrubbed = re.sub(r'"__STR__"', "", clause)
        # Disallow bare numeric literals outside `==` / `>` / `<` comparisons against env calls unless comparing `.length` or `int.fromEnvironment`
        if re.search(r"(?<![A-Za-z0-9_.])\d+(?:\.\d+)?\s*(?:==|!=|<=|>=|<|>)\s*\d+", scrubbed):
            return False
        for m in re.finditer(r"(?<![A-Za-z0-9_$.])([A-Za-z_][A-Za-z0-9_]*)", scrubbed):
            ident = m.group(1)
            if ident not in ALLOWED_DART_SKIP_ROOT_IDENTS:
                return False
    return True


def _is_allowed_dart_skip_expr(raw_rhs: str) -> bool:
    """Fail-closed allowlist for Dart `skip:` expressions in `test/**/*.dart`."""
    cleaned = _strip_dart_comments_preserving_strings(raw_rhs)
    expr = _unwrap_matching_outer_parens(cleaned)
    if expr in ("false", "null"):
        return True
    masked = _unwrap_matching_outer_parens(_mask_dart_strings_for_skip_check(expr))
    if not masked:
        return False
    if masked == '"__STR__"' or re.fullmatch(r'"__STR__"(?:\s*\+?\s*"__STR__")*', masked):
        return False

    ternary = _split_top_level_dart_ternary(masked)
    if ternary is not None:
        cond, branch_a, branch_b = ternary
        if not _is_valid_env_gate_condition(cond):
            return False

        def _valid_branch(b: str) -> bool:
            ub = _unwrap_matching_outer_parens(b)
            if ub in ("false", "null", '"__STR__"'):
                return True
            if _split_top_level_dart_ternary(ub) is not None:
                return _is_allowed_dart_skip_expr(ub)
            return _is_valid_env_gate_condition(ub)

        if not (_valid_branch(branch_a) and _valid_branch(branch_b)):
            return False
        # At least one branch must be capable of evaluating to non-skip (`false` or `null` or dynamic).
        ub_a = _unwrap_matching_outer_parens(branch_a)
        ub_b = _unwrap_matching_outer_parens(branch_b)
        if ub_a in ('"__STR__"', "true") and ub_b in ('"__STR__"', "true"):
            return False
        return True

    return _is_valid_env_gate_condition(masked)


def scan_dart_skips(repo_root: Path) -> list[str]:
    """Fail-closed scanner for `test/**/*.dart` rejecting all `skip:` bypasses outside allowlisted env/platform gates."""
    test_root = repo_root / "test"
    if not test_root.is_dir():
        return []
    violations: list[str] = []
    for dart_path in sorted(test_root.rglob("*.dart")):
        rel = normalize_rel_posix(dart_path.relative_to(repo_root).as_posix())
        src = dart_path.read_text(encoding="utf-8", errors="replace")
        # Strip comments while preserving exact line counts and string literals.
        code = _strip_dart_comments_preserving_strings(src)
        n = len(code)
        i = 0
        while i < n:
            end_str = _consume_dart_string_literal(code, i)
            if end_str != -1:
                i = end_str
                continue
            if (
                code.startswith("skip", i)
                and (i == 0 or not (code[i - 1].isalnum() or code[i - 1] in "_$"))
            ):
                j = i + 4
                while j < n and code[j].isspace():
                    j += 1
                if j < n and code[j] == ":":
                    # Extract RHS expression up to top-level comma, closing paren/bracket/brace, or semicolon.
                    rhs_start = j + 1
                    k = rhs_start
                    p_depth = 0
                    b_depth = 0
                    c_depth = 0
                    while k < n:
                        end_rhs_str = _consume_dart_string_literal(code, k)
                        if end_rhs_str != -1:
                            k = end_rhs_str
                            continue
                        ch = code[k]
                        if ch == "(":
                            p_depth += 1
                        elif ch == ")":
                            if p_depth == 0 and b_depth == 0 and c_depth == 0:
                                break
                            p_depth = max(0, p_depth - 1)
                        elif ch == "[":
                            b_depth += 1
                        elif ch == "]":
                            if p_depth == 0 and b_depth == 0 and c_depth == 0:
                                break
                            b_depth = max(0, b_depth - 1)
                        elif ch == "{":
                            c_depth += 1
                        elif ch == "}":
                            if p_depth == 0 and b_depth == 0 and c_depth == 0:
                                break
                            c_depth = max(0, c_depth - 1)
                        elif ch in (",", ";") and p_depth == 0 and b_depth == 0 and c_depth == 0:
                            break
                        k += 1

                    rhs = code[rhs_start:k].strip()
                    line_no = code.count("\n", 0, i) + 1
                    if not _is_allowed_dart_skip_expr(rhs):
                        violations.append(
                            f"{rel}:{line_no}: forbidden unallowlisted `skip:` expression ({_unwrap_matching_outer_parens(rhs)})"
                        )
                    i = j + 1
                    continue
            i += 1
    return violations


def parse_rust_test_summaries(output: str) -> tuple[int, int, int, int]:
    """Parses `cargo test` summary lines, returning `(suite_count, passed, failed, ignored)`."""
    clean = ANSI_ESCAPE_RE.sub("", output)
    pattern = re.compile(
        r"test result:\s+(?:ok|FAILED)\.\s+(\d+)\s+passed;\s+(\d+)\s+failed;\s+(\d+)\s+ignored;"
    )
    suites = 0
    passed = 0
    failed = 0
    ignored = 0
    for m in pattern.finditer(clean):
        suites += 1
        passed += int(m.group(1))
        failed += int(m.group(2))
        ignored += int(m.group(3))
    return suites, passed, failed, ignored


def parse_flutter_test_summary(output: str) -> tuple[int, int, int, str]:
    """Parses the terminal summary line from `flutter test`, failing on vacuous/skipped/missing summaries."""
    clean = ANSI_ESCAPE_RE.sub("", output).replace("\r", "\n")
    summary_re = re.compile(
        r"^\s*\d+:\d+\s+\+(\d+)(?:\s+~(\d+))?(?:\s+-(\d+))?:\s*(All tests passed!|All tests skipped\.|Some tests failed\.)\s*$"
    )
    gh_passed_re = re.compile(r"^\s*🎉\s+(\d+)\s+tests?\s+passed\.\s*$")
    gh_summary_re = re.compile(
        r"^\s*(?:🎉|❌|⚠️)\s+(\d+)\s+tests?\s+passed(?:,\s+(\d+)\s+failed)?(?:,\s+(\d+)\s+skipped)?\.\s*$"
    )
    for line in reversed(clean.splitlines()):
        m = summary_re.match(line)
        if m:
            passed = int(m.group(1))
            skipped = int(m.group(2) or 0)
            failed = int(m.group(3) or 0)
            status = m.group(4)
            return passed, skipped, failed, status
        m_gh = gh_passed_re.match(line)
        if m_gh:
            return int(m_gh.group(1)), 0, 0, "All tests passed!"
        m_gh_full = gh_summary_re.match(line)
        if m_gh_full:
            passed = int(m_gh_full.group(1))
            failed = int(m_gh_full.group(2) or 0)
            skipped = int(m_gh_full.group(3) or 0)
            status = (
                "Some tests failed."
                if failed > 0
                else ("All tests skipped." if passed == 0 and skipped > 0 else "All tests passed!")
            )
            return passed, skipped, failed, status
    if "No tests ran." in clean:
        raise RuntimeError("`flutter test` reported `No tests ran.` (0 executed tests).")
    raise RuntimeError(
        "Failed to locate final `flutter test` summary line (`All tests passed!` / `+N`); refusing unverified pass."
    )


def stream_command_capture(cmd: list[str], cwd: Path) -> tuple[int, str]:
    """Executes `cmd` streaming combined stdout/stderr live while capturing full output."""
    proc = subprocess.Popen(
        cmd,
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
        bufsize=1,
    )
    chunks: list[str] = []
    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            sys.stdout.write(line)
            sys.stdout.flush()
            chunks.append(line)
        rc = proc.wait()
    except BaseException:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)
        raise
    return rc, "".join(chunks)


def run_anti_dilution_scan(repo_root: Path) -> None:
    rust_violations = scan_rust_ignored_tests(repo_root)
    dart_violations = scan_dart_skips(repo_root)
    all_violations = rust_violations + dart_violations
    if all_violations:
        for v in all_violations:
            print(f"ANTI-DILUTION VIOLATION: {v}", file=sys.stderr)
        raise RuntimeError(
            f"Anti-test-dilution scan rejected {len(all_violations)} forbidden `#[ignore]` / `skip:` bypass(es)."
        )


def resolve_rust_test_floor(extra_args: list[str], default_floor: int) -> tuple[int, bool]:
    """Determines effective Rust test floor and whether the run is filtered by crate/target or test name."""
    if not extra_args:
        return default_floor, False

    cargo_scope_flags = {
        "-p",
        "--package",
        "--bin",
        "--test",
        "--example",
        "--bench",
        "--lib",
        "--bins",
        "--tests",
        "--examples",
        "--benches",
        "--doc",
    }
    cargo_value_flags = {
        "-j",
        "--jobs",
        "--features",
        "--manifest-path",
        "--target",
        "--target-dir",
        "--color",
        "--message-format",
        "-Z",
    }
    libtest_value_flags = {
        "--test-threads",
        "--format",
        "--color",
        "--logfile",
        "--skip",
    }

    in_libtest_args = False
    expect_value = False
    for arg in extra_args:
        if expect_value:
            expect_value = False
            continue
        if not in_libtest_args:
            if arg == "--":
                in_libtest_args = True
                continue
            base = arg.split("=", 1)[0]
            if base in cargo_scope_flags:
                return 1, True
            if base in cargo_value_flags:
                if "=" not in arg:
                    expect_value = True
                continue
            if arg.startswith("-"):
                continue
            return 1, True
        else:
            base = arg.split("=", 1)[0]
            if base in libtest_value_flags:
                if "=" not in arg:
                    expect_value = True
                continue
            if arg.startswith("-"):
                continue
            return 1, True

    return default_floor, False


def run_rust_tests_with_floor(repo_root: Path, default_floor: int, extra_args: list[str]) -> int:
    rust_violations = scan_rust_ignored_tests(repo_root)
    if rust_violations:
        for v in rust_violations:
            print(f"ANTI-DILUTION VIOLATION: {v}", file=sys.stderr)
        return 1

    min_tests, is_filtered = resolve_rust_test_floor(extra_args, default_floor)

    print("==> [1/2] Running Rust workspace unit tests (cargo test --workspace --locked)...", flush=True)
    rc_ws, out_ws = stream_command_capture(
        ["cargo", "test", "--workspace", "--locked", *extra_args],
        repo_root / "rust",
    )
    combined_out = out_ws
    if rc_ws != 0:
        return rc_ws

    if not is_filtered:
        print("==> [1b/2] Running standalone s3nomi_oob_wasm unit tests...", flush=True)
        rc_oob, out_oob = stream_command_capture(
            ["cargo", "test", "--locked", *extra_args],
            repo_root / "rust/s3nomi_oob_wasm",
        )
        combined_out += "\n" + out_oob
        if rc_oob != 0:
            return rc_oob

        print(
            "==> [1c/2] Running standalone s3nomi_cli tests without frb-ffi feature unification...",
            flush=True,
        )
        rc_cli, out_cli = stream_command_capture(
            ["cargo", "test", "--locked", "-p", "s3nomi_cli", *extra_args],
            repo_root / "rust",
        )
        if rc_cli != 0:
            return rc_cli
        cli_suites, cli_passed, cli_failed, cli_ignored = parse_rust_test_summaries(out_cli)
        if cli_suites == 0:
            raise RuntimeError(
                "No `test result:` summary lines found in standalone `s3nomi_cli` test output."
            )
        if cli_failed > 0:
            raise RuntimeError(
                f"Standalone `s3nomi_cli` test run reported {cli_failed} failed test(s)."
            )
        if cli_ignored > 0:
            raise RuntimeError(
                f"Standalone `s3nomi_cli` test run reported {cli_ignored} ignored test(s); zero `#[ignore]` tests permitted."
            )
        if cli_passed < 1:
            raise RuntimeError("Standalone `s3nomi_cli` test run executed 0 tests.")
        print(
            f"==> [anti-dilution] Standalone s3nomi_cli verified: {cli_passed} passed, {cli_ignored} ignored across {cli_suites} suite(s) (no frb-ffi unification).",
            flush=True,
        )

    suites, passed, failed, ignored = parse_rust_test_summaries(combined_out)
    if suites == 0:
        raise RuntimeError("No `test result:` summary lines found in `cargo test` output.")
    if failed > 0:
        raise RuntimeError(f"Rust test run reported {failed} failed test(s).")
    if ignored > 0:
        raise RuntimeError(
            f"Rust test run reported {ignored} ignored test(s); zero `#[ignore]` tests permitted."
        )
    if passed < min_tests:
        raise RuntimeError(
            f"Rust executed test count {passed} is below minimum floor {min_tests} (`S3NOMI_APP_MIN_RUST_TESTS`)."
        )
    print(
        f"==> [anti-dilution] Rust verified: {passed} passed, {ignored} ignored across {suites} suite(s) (floor >= {min_tests}).",
        flush=True,
    )
    return 0


def run_flutter_tests_with_floor(
    repo_root: Path,
    min_tests: int,
    forbid_skipped: bool,
    flutter_args: list[str],
) -> int:
    run_anti_dilution_scan(repo_root)
    has_reporter = any(
        arg in ("-r", "--reporter")
        or arg.startswith("-r=")
        or arg.startswith("--reporter=")
        for arg in flutter_args
    )
    effective_args = flutter_args if has_reporter else ["--reporter=compact", *flutter_args]
    rc, output = stream_command_capture(["flutter", "test", *effective_args], repo_root)
    if rc != 0:
        return rc
    passed, skipped, failed, status = parse_flutter_test_summary(output)
    if status != "All tests passed!":
        raise RuntimeError(f"Unexpected flutter test status `{status}` (passed={passed}, skipped={skipped}, failed={failed}).")
    if failed > 0:
        raise RuntimeError(f"`flutter test` reported {failed} failure(s).")
    if forbid_skipped and skipped > 0:
        raise RuntimeError(f"`flutter test` skipped {skipped} test(s), which is forbidden in this gate.")
    if passed < min_tests:
        raise RuntimeError(
            f"Dart executed test count {passed} is below minimum floor {min_tests} (`S3NOMI_APP_MIN_DART_TESTS`)."
        )
    print(
        f"==> [anti-dilution] Dart verified: {passed} passed, {skipped} skipped (floor >= {min_tests}).",
        flush=True,
    )
    return 0


def run_self_tests(repo_root: Path) -> None:
    # 0. Verify PEP 563 deferred annotations (`from __future__ import annotations`) for Python 3.9 compatibility.
    assert isinstance(
        inspect_wasm_binary.__annotations__["return"],
        str,
    ), "PEP 563 `from __future__ import annotations` must remain enabled for macOS Python 3.9 compatibility"

    # 1. Protected path filter invariants (including `.dart_tool/` dot-prefix and custom `CARGO_TARGET_DIR`).
    assert is_protected_fmt_path("rust/src/frb_generated.rs")
    assert is_protected_fmt_path("./rust/s3nomi_inspection/fallback/inspection.rs")
    assert is_protected_fmt_path("rust/patches/bincode/src/lib.rs")
    assert is_protected_fmt_path("./rust/patches/curve25519-dalek/src/lib.rs")
    assert is_protected_fmt_path("rust/s3nomi_oob_wasm/target/debug/build/out.rs")
    assert is_protected_fmt_path("web/pkg-oob/s3nomi_oob_wasm.js")
    assert not is_protected_fmt_path("rust/s3nomi_oob_wasm/src/lib.rs")
    assert is_protected_fmt_path("lib/src/rust/api/client/session.dart")
    assert is_protected_fmt_path("lib/src/l10n/app_localizations.dart")
    assert is_protected_fmt_path("lib/src/l10n/app_localizations_es.dart")
    assert is_protected_fmt_path(".dart_tool/flutter_build/dart_plugin_registrant.dart")
    assert is_protected_fmt_path("./.dart_tool/foo.dart")
    assert is_protected_fmt_path("rust/custom-target/debug/build/out/vault_data.rs", ("rust/custom-target/",))
    assert not is_protected_fmt_path("lib/src/l10n/l10n.dart")
    assert not is_protected_fmt_path("rust/src/api/payload.rs")
    assert not is_protected_fmt_path("rust/s3nomi_inspection/src/lib.rs")
    assert not is_protected_fmt_path("lib/main.dart")

    # 2. Synthetic WASM & JS bridge parity verification across i32 boundaries (`INT32_MIN`, `INT32_MAX`, `0`).
    arc_inc = "rust_arc_increment_strong_count_RustOpaque_TestHandle"
    arc_dec = "rust_arc_decrement_strong_count_RustOpaque_TestHandle"
    default_imports = [
        "__wbg_new_1dbf7428bba60a42",
        "__wbindgen_object_drop_ref",
        "__wbindgen_generic_0000000000000001",
    ]

    def make_valid_js(exports_set: set[str], imp_names: list[str], max_pages: int = 4096) -> str:
        imp_lines = [f"            {imp}: function() {{}}," for imp in imp_names]
        exp_lines = [f"exports.{sym} = {sym};" for sym in sorted(exports_set)]
        return "\n".join([
            "function __wbg_get_imports(memory) {",
            "    return {",
            "        './rust_lib_s3nomi_app_bg.js': {",
            *imp_lines,
            f"            memory: memory || new WebAssembly.Memory({{initial:38,maximum:{max_pages},shared:true}}),",
            "        }",
            "    };",
            "}",
            *exp_lines,
        ])

    for test_hash in (1026589061, -2147483648, 2147483647, -1, 0):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "web/pkg").mkdir(parents=True)
            (root / "lib/src/rust").mkdir(parents=True)

            wasm_bytes = build_synthetic_wasm(test_hash, [arc_inc, arc_dec], func_imports=default_imports)
            (root / "web/pkg/rust_lib_s3nomi_app_bg.wasm").write_bytes(wasm_bytes)
            (root / "web/pkg/package.json").write_text(
                json.dumps({
                    "name": "rust_lib_s3nomi_app",
                    "files": ["rust_lib_s3nomi_app_bg.wasm", "rust_lib_s3nomi_app.js"],
                }),
                encoding="utf-8",
            )
            all_js_exports = REQUIRED_CORE_WASM_EXPORTS | {arc_inc, arc_dec}
            (root / "web/pkg/rust_lib_s3nomi_app.js").write_text(
                make_valid_js(all_js_exports, default_imports),
                encoding="utf-8",
            )
            (root / "lib/src/rust/frb_generated.dart").write_text(
                f"class RustLib {{\n  @override\n  int get rustContentHash => {test_hash};\n}}\n",
                encoding="utf-8",
            )
            # Include dotted/record return types and comments inside `RustLibWasmModule`.
            (root / "lib/src/rust/frb_generated.web.dart").write_text(
                "extension type RustLibWasmModule._(JSObject _) implements JSObject {\n"
                "  // external fake_in_comment();\n"
                f"  external pkg.FutureOr<(int, String)>\n  {arc_inc}(\n    int ptr,\n  );\n"
                f"  external void {arc_dec}(int ptr);\n"
                "}\n",
                encoding="utf-8",
            )

            manifest_file = root / "saved.manifest.json"
            verify_web_pkg(root, save_manifest=manifest_file)
            verify_web_pkg(root, compare_manifest=manifest_file)

            # Negative 2a: stale `rustContentHash` in `frb_generated.dart` fails closed.
            mutated_hash = 0 if test_hash == 2147483647 else test_hash + 1
            (root / "lib/src/rust/frb_generated.dart").write_text(
                f"class RustLib {{\n  int get rustContentHash => {mutated_hash};\n}}\n",
                encoding="utf-8",
            )
            try:
                verify_web_pkg(root)
                raise AssertionError("Expected RuntimeError on mismatched rustContentHash")
            except RuntimeError as exc:
                assert "Stale WASM binary" in str(exc)
            (root / "lib/src/rust/frb_generated.dart").write_text(
                f"class RustLib {{\n  int get rustContentHash => {test_hash};\n}}\n",
                encoding="utf-8",
            )

            # Negative 2a-ip: forbidden proprietary server path or DRM marker in WASM/JS fails closed (29.10d).
            (root / "web/pkg/rust_lib_s3nomi_app.js").write_text(
                make_valid_js(all_js_exports, default_imports) + "\n// leaked src/bin/onboard.rs\n",
                encoding="utf-8",
            )
            try:
                verify_web_pkg(root)
                raise AssertionError("Expected RuntimeError on forbidden server IP path in JS")
            except RuntimeError as exc:
                assert "forbidden server IP or retired DRM marker" in str(exc)
            (root / "web/pkg/rust_lib_s3nomi_app.js").write_text(
                make_valid_js(all_js_exports, default_imports),
                encoding="utf-8",
            )

            # Negative 2b: JS `maximum:16384` regression fails closed.
            (root / "web/pkg/rust_lib_s3nomi_app.js").write_text(
                make_valid_js(all_js_exports, default_imports, max_pages=16384),
                encoding="utf-8",
            )
            try:
                verify_web_pkg(root)
                raise AssertionError("Expected RuntimeError on JS maximum:16384")
            except RuntimeError as exc:
                assert "maximum=4096" in str(exc)
            (root / "web/pkg/rust_lib_s3nomi_app.js").write_text(
                make_valid_js(all_js_exports, default_imports),
                encoding="utf-8",
            )

            # Negative 2c: WASM Section 2 unshared or wrong-max memory import fails closed.
            (root / "web/pkg/rust_lib_s3nomi_app_bg.wasm").write_bytes(
                build_synthetic_wasm(test_hash, [arc_inc, arc_dec], func_imports=default_imports, mem_flags=0x01, mem_max=4096)
            )
            try:
                verify_web_pkg(root)
                raise AssertionError("Expected RuntimeError on unshared WASM Section 2 memory")
            except RuntimeError as exc:
                assert "shared bounded 4096-page memory" in str(exc)

            # Negative 2d: WASM Section 2 missing JS `wbg` import shim (`LinkError` hazard) fails closed.
            (root / "web/pkg/rust_lib_s3nomi_app_bg.wasm").write_bytes(
                build_synthetic_wasm(
                    test_hash,
                    [arc_inc, arc_dec],
                    func_imports=default_imports + ["__wbg_missing_import_deadbeef12345678"],
                )
            )
            try:
                verify_web_pkg(root)
                raise AssertionError("Expected RuntimeError on missing JS wbg import shim")
            except RuntimeError as exc:
                assert "__wbg_missing_import_deadbeef12345678" in str(exc)

            # Negative 2e: WASM missing exported function while JS still exports it fails closed.
            (root / "web/pkg/rust_lib_s3nomi_app_bg.wasm").write_bytes(
                build_synthetic_wasm(test_hash, [arc_inc], func_imports=default_imports)
            )
            try:
                verify_web_pkg(root)
                raise AssertionError("Expected RuntimeError on missing WASM export")
            except RuntimeError as exc:
                assert "missing exported WASM function" in str(exc) and arc_dec in str(exc)

            # Negative 2f: `wbg_import_stems` drift (non-`crate::api` `js_sys`/`wasm_bindgen` change) fails `--compare-manifest`.
            new_imports = default_imports + ["__wbg_fetch_abcdef0123456789"]
            (root / "web/pkg/rust_lib_s3nomi_app_bg.wasm").write_bytes(
                build_synthetic_wasm(test_hash, [arc_inc, arc_dec], func_imports=new_imports)
            )
            (root / "web/pkg/rust_lib_s3nomi_app.js").write_text(
                make_valid_js(all_js_exports, new_imports),
                encoding="utf-8",
            )
            try:
                verify_web_pkg(root, compare_manifest=manifest_file)
                raise AssertionError("Expected RuntimeError on wbg_import_stems manifest drift")
            except RuntimeError as exc:
                assert "drifted" in str(exc)

            # Negative 2g: Unparseable `external` member inside `RustLibWasmModule` fails closed.
            (root / "lib/src/rust/frb_generated.web.dart").write_text(
                "extension type RustLibWasmModule._(JSObject _) implements JSObject {\n"
                "  external int get unexpectedGetterProperty;\n"
                f"  external void {arc_dec}(int ptr);\n"
                "}\n",
                encoding="utf-8",
            )
            try:
                verify_web_pkg(root)
                raise AssertionError("Expected RuntimeError on unparseable external getter")
            except RuntimeError as exc:
                assert "Failed to parse `external` declaration" in str(exc)

    # 2h. Verify `verify_oob_web_pkg` positive & negative checks (< 1.4 MiB, Section 5 unshared memory,
    #     Section 2 `__wbg_*` JS import parity, `s3nomi_oob_get_rust_content_hash` source-freshness, no test hooks).
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        oob = root / "web/pkg-oob"
        oob.mkdir(parents=True)
        for idx, rel in enumerate(OOB_HASH_SOURCE_PATHS):
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(f"// synthetic source {idx}: {rel}\n", encoding="utf-8")
        expected_oob_hash = compute_oob_rust_content_hash(root)
        oob_extra_exports = sorted(
            REQUIRED_OOB_WASM_EXPORTS - {"s3nomi_oob_get_rust_content_hash"}
        )
        oob_imports = ["__wbg_new_1dbf7428bba60a42", "__wbindgen_object_drop_ref"]
        valid_oob_js = "\n".join(
            [f"export function {fn}() {{}}" for fn in sorted(REQUIRED_OOB_WASM_EXPORTS)]
            + [
                "function __wbg_get_imports() {",
                "    return {",
                *(f"        {imp}: function() {{}}," for imp in oob_imports),
                "    };",
                "}",
            ]
        )
        valid_oob_wasm = build_synthetic_wasm(
            expected_oob_hash,
            oob_extra_exports,
            func_imports=oob_imports,
            mem_flags=0x00,
            hash_export_name="s3nomi_oob_get_rust_content_hash",
            use_internal_memory=True,
        )
        (oob / "s3nomi_oob_wasm.js").write_text(valid_oob_js, encoding="utf-8")
        (oob / "s3nomi_oob_wasm_bg.wasm").write_bytes(valid_oob_wasm)
        (oob / "package.json").write_text(
            json.dumps({
                "name": "s3nomi_oob_wasm",
                "files": ["s3nomi_oob_wasm_bg.wasm", "s3nomi_oob_wasm.js"],
            }),
            encoding="utf-8",
        )
        verify_oob_web_pkg(root)

        # Negative: editing `rust/s3nomi_oob_wasm/src/reader.rs` without rebuilding fails closed.
        reader_rs = root / "rust/s3nomi_oob_wasm/src/reader.rs"
        orig_reader = reader_rs.read_text(encoding="utf-8")
        reader_rs.write_text(orig_reader + "// unbuilt change\n", encoding="utf-8")
        try:
            verify_oob_web_pkg(root)
            raise AssertionError("Expected RuntimeError on stale web/pkg-oob WASM source hash")
        except RuntimeError as exc:
            assert "Stale OOB sidecar WASM binary" in str(exc)
        reader_rs.write_text(orig_reader, encoding="utf-8")

        # Negative: shared Section 5 internal memory (`flags=0x03`) fails closed at WASM binary level.
        (oob / "s3nomi_oob_wasm_bg.wasm").write_bytes(
            build_synthetic_wasm(
                expected_oob_hash,
                oob_extra_exports,
                func_imports=oob_imports,
                mem_flags=0x03,
                mem_max=256,
                hash_export_name="s3nomi_oob_get_rust_content_hash",
                use_internal_memory=True,
            )
        )
        try:
            verify_oob_web_pkg(root)
            raise AssertionError("Expected RuntimeError on shared Section 5 WASM memory")
        except RuntimeError as exc:
            assert "single-threaded/unshared" in str(exc)
        (oob / "s3nomi_oob_wasm_bg.wasm").write_bytes(valid_oob_wasm)

        # Negative: missing WASM Section 2 function import shim in JS fails closed.
        (oob / "s3nomi_oob_wasm_bg.wasm").write_bytes(
            build_synthetic_wasm(
                expected_oob_hash,
                oob_extra_exports,
                func_imports=oob_imports + ["__wbg_missing_oob_shim_1122334455667788"],
                mem_flags=0x00,
                hash_export_name="s3nomi_oob_get_rust_content_hash",
                use_internal_memory=True,
            )
        )
        try:
            verify_oob_web_pkg(root)
            raise AssertionError("Expected RuntimeError on missing OOB JS wbg import shim")
        except RuntimeError as exc:
            assert "__wbg_missing_oob_shim_1122334455667788" in str(exc)
        (oob / "s3nomi_oob_wasm_bg.wasm").write_bytes(valid_oob_wasm)

        # Negative: shared:true in sidecar JS fails closed.
        (oob / "s3nomi_oob_wasm.js").write_text(
            valid_oob_js + "\nnew WebAssembly.Memory({initial:17,shared:true});\n",
            encoding="utf-8",
        )
        try:
            verify_oob_web_pkg(root)
            raise AssertionError("Expected RuntimeError on shared:true in web/pkg-oob")
        except RuntimeError as exc:
            assert "single-threaded" in str(exc)

        # Negative: leaked s3nomiIt test hook fails closed.
        (oob / "s3nomi_oob_wasm.js").write_text(
            valid_oob_js + "\nexport function s3nomiItResetMockStore() {}\n",
            encoding="utf-8",
        )
        try:
            verify_oob_web_pkg(root)
            raise AssertionError("Expected RuntimeError on s3nomiIt hook in web/pkg-oob")
        except RuntimeError as exc:
            assert "s3nomiIt" in str(exc)
        (oob / "s3nomi_oob_wasm.js").write_text(valid_oob_js, encoding="utf-8")

    # 2i. Verify pure-Python standard BLAKE3 against official BLAKE3 test vectors & deterministic web-assets-manifest.json checks.
    blake3_vectors = {
        0: "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
        1: "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
        63: "e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b",
        64: "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
        65: "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee",
        1023: "10108970eeda3eb932baac1428c7a2163b0e924c9a9e25b35bba72b28f70bd11",
        1024: "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
        1025: "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
        2047: "58830fbf51a4423c573b164471690570e544cfe793bead46225664796b4b1467",
        2048: "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a",
        2049: "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030",
        4096: "015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969",
        8192: "aae792484c8efe4f19e2ca7d371d8c467ffb10748d8a5a1ae579948f718a2a63",
        16385: "1dabe216be2578830263b049de1639f39f05a4da616b9b78c7a5e4e41662fd1f",
    }
    for vec_len, want_hex in blake3_vectors.items():
        got_hex = blake3_hex(bytes(i % 251 for i in range(vec_len)))
        assert got_hex == want_hex, f"BLAKE3 mismatch at {vec_len} B: {got_hex} != {want_hex}"

    with tempfile.TemporaryDirectory() as tmp:
        wdir = Path(tmp) / "web"
        (wdir / "pkg").mkdir(parents=True)
        (wdir / "pkg-oob").mkdir(parents=True)
        (wdir / "icons").mkdir(parents=True)
        (wdir / "index.html").write_text("<html></html>\n", encoding="utf-8")
        (wdir / "coi_bootstrap.js").write_text("// boot\n", encoding="utf-8")
        (wdir / "share.html").write_text("<html>share</html>\n", encoding="utf-8")
        (wdir / "share.js").write_text("// share\n", encoding="utf-8")
        (wdir / "favicon.png").write_bytes(b"\x89PNG")
        (wdir / "icons/Icon-192.png").write_bytes(b"\x89PNG")
        (wdir / "pkg/package.json").write_text("{}\n", encoding="utf-8")
        (wdir / "pkg/rust_lib_s3nomi_app_bg.wasm").write_bytes(bytes(i % 251 for i in range(2048)))
        (wdir / "pkg/.gitignore").write_text("*\n", encoding="utf-8")
        (wdir / "pkg-oob/package.json").write_text("{}\n", encoding="utf-8")
        (wdir / "pkg-oob/s3nomi_oob_wasm.js").write_text("// oob\n", encoding="utf-8")
        (wdir / ".DS_Store").write_bytes(b"junk")

        m1 = verify_or_write_web_assets_manifest(wdir, check_only=False)
        assert m1["schema"] == WEB_ASSETS_MANIFEST_SCHEMA
        assert list(m1["assets"].keys()) == [
            "coi_bootstrap.js",
            "favicon.png",
            "icons/Icon-192.png",
            "index.html",
            "pkg-oob/s3nomi_oob_wasm.js",
            "pkg/rust_lib_s3nomi_app_bg.wasm",
            "share.html",
            "share.js",
        ]
        assert m1["assets"]["index.html"]["surface"] == "vault"
        assert m1["assets"]["coi_bootstrap.js"]["surface"] == "vault"
        assert m1["assets"]["pkg/rust_lib_s3nomi_app_bg.wasm"]["surface"] == "vault"
        assert m1["assets"]["share.html"]["surface"] == "share"
        assert m1["assets"]["share.js"]["surface"] == "share"
        assert m1["assets"]["favicon.png"]["surface"] == "shared"
        assert m1["assets"]["icons/Icon-192.png"]["surface"] == "shared"
        assert m1["assets"]["pkg-oob/s3nomi_oob_wasm.js"]["surface"] == "shared"
        assert m1["assets"]["pkg/rust_lib_s3nomi_app_bg.wasm"]["blake3"] == blake3_vectors[2048]
        assert m1["assets"]["pkg/rust_lib_s3nomi_app_bg.wasm"]["size"] == 2048
        verify_or_write_web_assets_manifest(wdir, check_only=True)

        # Forbidden external CDN font reference fails closed.
        (wdir / "bad.js").write_text("fetch('https://fonts.gstatic.com/s/roboto.woff2')", encoding="utf-8")
        try:
            verify_or_write_web_assets_manifest(wdir, check_only=True)
            raise AssertionError("Expected RuntimeError on gstatic.com reference")
        except RuntimeError as exc:
            assert "gstatic.com" in str(exc)
        (wdir / "bad.js").unlink()

        # Overwritten or missing build/web/flutter_service_worker.js fails closed against web/flutter_service_worker.js.
        build_wdir = Path(tmp) / "build/web"
        build_wdir.mkdir(parents=True)
        (wdir / "flutter_service_worker.js").write_text("// custom COI worker\n", encoding="utf-8")
        (build_wdir / "index.html").write_text("<html></html>\n", encoding="utf-8")
        try:
            verify_or_write_web_assets_manifest(build_wdir, check_only=False, repo_root=Path(tmp))
            raise AssertionError("Expected RuntimeError on missing flutter_service_worker.js")
        except RuntimeError as exc:
            assert "Missing custom COI service worker" in str(exc)
        (build_wdir / "flutter_service_worker.js").write_text("// generated overwrite\n", encoding="utf-8")
        try:
            verify_or_write_web_assets_manifest(build_wdir, check_only=False, repo_root=Path(tmp))
            raise AssertionError("Expected RuntimeError on overwritten flutter_service_worker.js")
        except RuntimeError as exc:
            assert "Service worker mismatch" in str(exc)
        (build_wdir / "flutter_service_worker.js").write_text("// custom COI worker\n", encoding="utf-8")
        verify_or_write_web_assets_manifest(build_wdir, check_only=False, repo_root=Path(tmp))
        (wdir / "flutter_service_worker.js").unlink()

        raw_m1 = (wdir / WEB_ASSETS_MANIFEST_NAME).read_text(encoding="utf-8")
        m2 = verify_or_write_web_assets_manifest(wdir, check_only=False)
        assert m1 == m2
        assert (wdir / WEB_ASSETS_MANIFEST_NAME).read_text(encoding="utf-8") == raw_m1

        # Mutate an asset -> --check fails closed.
        (wdir / "coi_bootstrap.js").write_text("// mutated\n", encoding="utf-8")
        try:
            verify_or_write_web_assets_manifest(wdir, check_only=True)
            raise AssertionError("Expected RuntimeError on mutated web asset")
        except RuntimeError as exc:
            assert "Stale" in str(exc) and "coi_bootstrap.js" in str(exc)

        # Missing manifest -> --check fails closed.
        (wdir / WEB_ASSETS_MANIFEST_NAME).unlink()
        try:
            verify_or_write_web_assets_manifest(wdir, check_only=True)
            raise AssertionError("Expected RuntimeError on missing web-assets-manifest.json")
        except RuntimeError as exc:
            assert "Missing" in str(exc)

    # 3. Snapshot take + diff + atomic `restore_snapshot` (including exact `mtime_ns` preservation).
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp) / "repo"
        snap = Path(tmp) / "snap"
        (repo / "rust/src").mkdir(parents=True)
        (repo / "lib/src/rust").mkdir(parents=True)
        (repo / "lib/src/l10n").mkdir(parents=True)
        frb_rs = repo / "rust/src/frb_generated.rs"
        dart_a = repo / "lib/src/rust/a.dart"
        l10n_f = repo / "lib/src/l10n/app_localizations.dart"
        frb_rs.write_text("// v1\n", encoding="utf-8")
        dart_a.write_text("// dart a\n", encoding="utf-8")
        l10n_f.write_text("// l10n\n", encoding="utf-8")
        past_ns = 1_700_000_000_000_000_000
        os.utime(frb_rs, ns=(past_ns, past_ns))

        take_snapshot(repo, snap, "codegen")
        assert compare_snapshot(repo, snap, "codegen") == []

        # Mutate, add untracked file, delete tracked file, then restore atomically.
        frb_rs.write_text("// mutated\n", encoding="utf-8")
        (repo / "lib/src/rust/new_untracked.dart").write_text("// new\n", encoding="utf-8")
        dart_a.unlink()
        shutil.rmtree(repo / "lib/src/l10n")
        diffs = compare_snapshot(repo, snap, "codegen")
        assert "M changed rust/src/frb_generated.rs" in diffs
        assert "+ added   lib/src/rust/new_untracked.dart" in diffs
        assert "- removed lib/src/rust/a.dart" in diffs
        assert "- removed lib/src/l10n/app_localizations.dart" in diffs

        restore_snapshot(repo, snap, "codegen")
        assert compare_snapshot(repo, snap, "codegen") == []
        assert not (repo / "lib/src/rust/new_untracked.dart").exists()
        assert frb_rs.read_text(encoding="utf-8") == "// v1\n"
        # Verify exact second-level mtime preservation on `frb_generated.rs`.
        assert int(frb_rs.stat().st_mtime) == 1_700_000_000

        # Verify `wasm` snapshot also tracks & restores `web/web-assets-manifest.json`.
        (repo / "web/pkg").mkdir(parents=True)
        (repo / "web/pkg-oob").mkdir(parents=True)
        (repo / "web/pkg/rust_lib_s3nomi_app.js").write_text("// pkg\n", encoding="utf-8")
        (repo / "web/pkg-oob/s3nomi_oob_wasm.js").write_text("// oob\n", encoding="utf-8")
        (repo / "web/web-assets-manifest.json").write_text('{"schema":"v1"}\n', encoding="utf-8")
        take_snapshot(repo, snap, "wasm")
        (repo / "web/web-assets-manifest.json").write_text('{"schema":"mutated"}\n', encoding="utf-8")
        wasm_diffs = compare_snapshot(repo, snap, "wasm")
        assert "M changed web/web-assets-manifest.json" in wasm_diffs
        restore_snapshot(repo, snap, "wasm")
        assert compare_snapshot(repo, snap, "wasm") == []
        assert (repo / "web/web-assets-manifest.json").read_text(encoding="utf-8") == '{"schema":"v1"}\n'

    # 4. Verify `run_fmt` stdin isolation never traverses `mod frb_generated;` into protected files.
    if shutil.which("rustfmt"):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "fmt_repo"
            (repo / "rust/src").mkdir(parents=True)
            unformatted_frb = (
                "impl IntoDart for Foo {\n"
                "    fn into_dart(mut self) -> i32 { [std::mem::take(&mut self.a), std::mem::take(&mut self.b), std::mem::take(&mut self.c), std::mem::take(&mut self.d)][0] }\n"
                "}\n"
            )
            (repo / "rust/src/frb_generated.rs").write_text(unformatted_frb, encoding="utf-8")
            (repo / "rust/src/lib.rs").write_text(
                "mod frb_generated;\npub fn   badly_spaced( x:i32 )->i32{x+1}\n",
                encoding="utf-8",
            )
            (repo / ".dart_tool/gen").mkdir(parents=True)
            unformatted_dart_tool = "class   GeneratedToolFile{int x=1;}\n"
            (repo / ".dart_tool/gen/plug.dart").write_text(unformatted_dart_tool, encoding="utf-8")
            (repo / "rust/custom_tgt/out").mkdir(parents=True)
            unformatted_out_rs = "pub fn   out_dir_generated( )->u8{0}\n"
            (repo / "rust/custom_tgt/out/gen.rs").write_text(unformatted_out_rs, encoding="utf-8")
            prev_target_env = os.environ.get("CARGO_TARGET_DIR")
            os.environ["CARGO_TARGET_DIR"] = "custom_tgt"
            try:
                assert run_fmt(repo, check_only=True, all_files=False, raw_paths=["."]) == 1
                assert (repo / "rust/src/frb_generated.rs").read_text(encoding="utf-8") == unformatted_frb
                assert (repo / ".dart_tool/gen/plug.dart").read_text(encoding="utf-8") == unformatted_dart_tool
                assert (repo / "rust/custom_tgt/out/gen.rs").read_text(encoding="utf-8") == unformatted_out_rs
                assert run_fmt(repo, check_only=False, all_files=True, raw_paths=[]) == 0
                assert "pub fn badly_spaced(x: i32) -> i32" in (repo / "rust/src/lib.rs").read_text(encoding="utf-8")
                assert (repo / "rust/src/frb_generated.rs").read_text(encoding="utf-8") == unformatted_frb
                assert (repo / ".dart_tool/gen/plug.dart").read_text(encoding="utf-8") == unformatted_dart_tool
                assert (repo / "rust/custom_tgt/out/gen.rs").read_text(encoding="utf-8") == unformatted_out_rs
                assert run_fmt(repo, check_only=True, all_files=True, raw_paths=[]) == 0
            finally:
                if prev_target_env is None:
                    os.environ.pop("CARGO_TARGET_DIR", None)
                else:
                    os.environ["CARGO_TARGET_DIR"] = prev_target_env

    # 5. Anti-test-dilution scanner + test-count floor parser tests (positive & negative).
    with tempfile.TemporaryDirectory() as tmp:
        probe_repo = Path(tmp)
        (probe_repo / "rust/src").mkdir(parents=True)
        (probe_repo / "rust/s3nomi_inspection/src").mkdir(parents=True)
        (probe_repo / "rust/patches/upstream").mkdir(parents=True)
        (probe_repo / "rust/s3nomi_inspection/fallback").mkdir(parents=True)
        (probe_repo / "rust/target/debug").mkdir(parents=True)
        (probe_repo / "test/support").mkdir(parents=True)

        # Legitimate Rust & Dart patterns must pass cleanly.
        (probe_repo / "rust/src/frb_generated.rs").write_text("#[ignore]\nfn gen() {}\n", encoding="utf-8")
        (probe_repo / "rust/patches/upstream/lib.rs").write_text("#[ignore]\nfn upstream() {}\n", encoding="utf-8")
        (probe_repo / "rust/s3nomi_inspection/fallback/lib.rs").write_text("#[ignore]\nfn fb() {}\n", encoding="utf-8")
        (probe_repo / "rust/target/debug/out.rs").write_text("#[ignore]\nfn built() {}\n", encoding="utf-8")
        (probe_repo / "rust/src/ok.rs").write_text(
            "use std::marker::PhantomData;\n"
            "pub struct Lifetimed<'a>(PhantomData<&'a str>);\n"
            "#[frb(ignore)]\npub fn frb_helper() {}\n"
            "#[flutter_rust_bridge::frb(ignore)]\npub fn frb_helper2() {}\n"
            "// #[ignore]\n"
            "/* nested /* #[ignore] */ comment */\n"
            "const S: &str = r#\"#[ignore]\"#;\n"
            "const C: char = '\"';\n",
            encoding="utf-8",
        )
        (probe_repo / "test/ok_test.dart").write_text(
            "import 'dart:io';\n"
            "// skip: true\n"
            "/* skip: 'commented' /* nested */ */\n"
            "const msg = 'skip: true';\n"
            "final liveSkip = Platform.environment['X'] == '1' ? null : 'gate';\n"
            "void run(dynamic group, dynamic test, dynamic kIsWeb) {\n"
            "  group('live', skip: liveSkip, () {});\n"
            "  test('off', () {}, skip: false);\n"
            "  test('null', () {}, skip: null);\n"
            "  test('win', () {}, skip: !Platform.isWindows);\n"
            "  test('linux', () {}, skip: Platform.isLinux ? null : 'Linux only');\n"
            "  test('ternary', () {}, skip: (Platform.isMacOS) ? 'mac skip' : null);\n"
            "  test('env', () {}, skip: Platform.environment['CI'] == 'true' && !kIsWeb);\n"
            "}\n",
            encoding="utf-8",
        )
        assert scan_rust_ignored_tests(probe_repo) == []
        assert scan_dart_skips(probe_repo) == []

        # Forbidden Rust `#[ignore]` and `#[cfg_attr(..., ignore)]` must fail closed.
        bad_rust = probe_repo / "rust/s3nomi_inspection/src/bad.rs"
        for bad_attr in (
            "#[test]\n#[ignore]\nfn disabled() {}\n",
            '#[test]\n#[ignore = "slow"]\nfn disabled2() {}\n',
            "#[cfg_attr(not(miri), ignore)]\nfn disabled3() {}\n",
        ):
            bad_rust.write_text(bad_attr, encoding="utf-8")
            hits = scan_rust_ignored_tests(probe_repo)
            assert len(hits) == 1, f"Expected violation for {bad_attr!r}, got {hits!r}"
        bad_rust.unlink()

        # Forbidden Dart `skip:` bypasses (boolean/tautology/string/non-env ternaries) must fail closed.
        bad_dart = probe_repo / "test/bad_test.dart"
        for bad_skip in (
            "void f(dynamic t) { t('x', () {}, skip: true); }\n",
            "void f(dynamic t) { t('x', () {}, skip: (true)); }\n",
            "void f(dynamic t) { t('x', () {}, skip: !false); }\n",
            "void f(dynamic t) { t('x', () {}, skip: true && true); }\n",
            "void f(dynamic t) { t('x', () {}, skip: 1 == 1); }\n",
            "void f(dynamic t) { t('x', () {}, skip: false ? null : 'todo'); }\n",
            "void f(dynamic t, dynamic Platform) { t('x', () {}, skip: true || Platform.isLinux); }\n",
            "void f(dynamic t, dynamic Platform) { t('x', () {}, skip: Platform.isLinux ? 'a' : 'b'); }\n",
            "void f(dynamic t, bool custom) { t('x', () {}, skip: custom); }\n",
            "void f(dynamic t) { t('x', () {}, skip: 'todo'); }\n",
            'void f(dynamic t) { t("x", () {}, skip: "temporarily disabled"); }\n',
            "void f(dynamic t) { t('x', () {}, skip: r'raw todo'); }\n",
        ):
            bad_dart.write_text(bad_skip, encoding="utf-8")
            hits = scan_dart_skips(probe_repo)
            assert len(hits) == 1, f"Expected Dart skip violation for {bad_skip!r}, got {hits!r}"
        bad_dart.unlink()

    assert resolve_rust_test_floor(["--", "--nocapture"], 395) == (395, False)
    assert resolve_rust_test_floor(["--quiet", "--", "--show-output"], 395) == (395, False)
    assert resolve_rust_test_floor(["crypto_v3"], 395) == (1, True)
    assert resolve_rust_test_floor(["-p", "s3nomi_inspection"], 395) == (1, True)
    assert resolve_rust_test_floor(["--", "test_canary"], 395) == (1, True)

    # Verify Rust & Flutter output summary parsers catch ignored/skipped/vacuous counts.
    suites, passed, failed, ignored = parse_rust_test_summaries(
        "\x1b[32mtest result: ok.\x1b[0m 376 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n"
        "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured;\n"
        "test result: ok. 15 passed; 0 failed; 1 ignored; 0 measured;\n"
    )
    assert (suites, passed, failed, ignored) == (3, 391, 0, 1)

    p, s, f, status = parse_flutter_test_summary(
        "\x1b[32m00:04 +285: All tests passed!\x1b[0m\n"
    )
    assert (p, s, f, status) == (285, 0, 0, "All tests passed!")
    p2, s2, f2, status2 = parse_flutter_test_summary("00:01 +0 ~3: All tests skipped.\r\n")
    assert (p2, s2, f2, status2) == (0, 3, 0, "All tests skipped.")
    p_gh, s_gh, f_gh, st_gh = parse_flutter_test_summary("✅ Passing tests\n🎉 1 test passed.\n")
    assert (p_gh, s_gh, f_gh, st_gh) == (1, 0, 0, "All tests passed!")
    for vacuous in ("00:00 +0: loading ...\nNo tests ran.\n", "unrelated output"):
        try:
            parse_flutter_test_summary(vacuous)
            raise AssertionError(f"Expected failure for vacuous flutter output: {vacuous!r}")
        except RuntimeError:
            pass

    # 6. End-to-end `SIGINT` (130) & `SIGTERM` (143) process-group termination + temp-dir cleanup probe on `tool/dev.sh`.
    if os.name == "posix":
        dev_sh = repo_root / "tool/dev.sh"

        def _reset_default_signals() -> None:
            # POSIX §2.11: non-interactive shells ignore `trap ... INT` if `SIGINT` was
            # `SIG_IGN` on entry (e.g. inside background CI/runner jobs). Resetting to
            # `SIG_DFL` pre-exec models a real interactive terminal session.
            signal.signal(signal.SIGINT, signal.SIG_DFL)
            signal.signal(signal.SIGTERM, signal.SIG_DFL)

        for sig, expected_rc in ((signal.SIGINT, 130), (signal.SIGTERM, 143)):
            with tempfile.TemporaryDirectory() as tmp:
                probe_dir = Path(tmp)
                marker = probe_dir / "post_sleep_ran"
                proc = subprocess.Popen(
                    ["bash", str(dev_sh), "_internal-signal-probe", str(marker)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    start_new_session=True,
                    preexec_fn=_reset_default_signals,
                )
                try:
                    ready_line = proc.stdout.readline().strip() if proc.stdout else ""
                    assert ready_line.startswith("ready:"), f"Unexpected probe handshake: {ready_line!r}"
                    probe_temp_dir = Path(ready_line.split(":", 1)[1])
                    assert probe_temp_dir.is_dir()
                    os.killpg(proc.pid, sig)
                    rc = proc.wait(timeout=5)
                    assert rc == expected_rc, f"Expected exit {expected_rc} on {sig.name}, got {rc}"
                    assert not marker.exists(), f"Commands after interrupted step ran under {sig.name}!"
                    assert not probe_temp_dir.exists(), f"EXIT cleanup failed to remove temp dir on {sig.name}!"
                finally:
                    if proc.poll() is None:
                        try:
                            os.killpg(proc.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        proc.wait(timeout=2)

    print("dev.sh --self-test passed all WASM ABI, Section-2 import, fmt-stdin, anti-dilution, snapshot, and signal invariants.")


mode = sys.argv[1]
try:
    if mode == "--self-test":
        run_self_tests(Path(sys.argv[2]))
    elif mode == "scan-anti-dilution":
        run_anti_dilution_scan(Path(sys.argv[2]).resolve())
    elif mode == "run-rust-tests":
        sys.exit(
            run_rust_tests_with_floor(
                Path(sys.argv[2]).resolve(),
                int(sys.argv[3]),
                sys.argv[4:],
            )
        )
    elif mode == "run-flutter-tests":
        sys.exit(
            run_flutter_tests_with_floor(
                Path(sys.argv[2]).resolve(),
                int(sys.argv[3]),
                sys.argv[4] == "1",
                sys.argv[5:],
            )
        )
    elif mode == "verify-web-pkg":
        repo_root = Path(sys.argv[2])
        save_p: Path | None = None
        cmp_p: Path | None = None
        i = 3
        while i < len(sys.argv):
            arg = sys.argv[i]
            if arg == "--save-manifest":
                if i + 1 >= len(sys.argv):
                    raise RuntimeError("--save-manifest requires a file path")
                save_p = Path(sys.argv[i + 1])
                i += 2
            elif arg == "--compare-manifest":
                if i + 1 >= len(sys.argv):
                    raise RuntimeError("--compare-manifest requires a file path")
                cmp_p = Path(sys.argv[i + 1])
                i += 2
            else:
                raise RuntimeError(f"Unknown verify-web-pkg option: {arg}")
        info = verify_web_pkg(repo_root, save_manifest=save_p, compare_manifest=cmp_p)
        print(
            f"Verified web/pkg/ ABI parity (rustContentHash={info['rust_content_hash']}, "
            f"{len(info['declared_web_externals'])} RustLibWasmModule externals, "
            f"{len(info['wbg_import_stems'])} wbg import stems, 4096-page shared memory)."
        )
    elif mode == "web-manifest":
        target_dir = Path(sys.argv[2])
        check_only = len(sys.argv) > 3 and sys.argv[3] == "1"
        explicit_repo = Path(sys.argv[4]) if len(sys.argv) > 4 else None
        manifest = verify_or_write_web_assets_manifest(
            target_dir, check_only=check_only, repo_root=explicit_repo
        )
        verb = "Verified" if check_only else "Generated"
        print(
            f"{verb} {target_dir / WEB_ASSETS_MANIFEST_NAME} "
            f"({len(manifest['assets'])} assets, SHA-256 + BLAKE3)."
        )
    elif mode == "take-snapshot":
        take_snapshot(Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4])
    elif mode == "restore-snapshot":
        restore_snapshot(Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4])
    elif mode == "compare-snapshot":
        diffs = compare_snapshot(Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4])
        if diffs:
            for d in diffs:
                print(f"  {d}", file=sys.stderr)
            sys.exit(1)
    elif mode == "fmt":
        check_only = sys.argv[3] == "1"
        all_files = sys.argv[4] == "1"
        sys.exit(run_fmt(Path(sys.argv[2]), check_only, all_files, sys.argv[5:]))
    elif mode == "resolve-hermetic-target":
        print(str(resolve_cargo_target_dir(Path(sys.argv[2]).resolve()) / "hermetic-check"))
    elif mode == "resolve-dev-ffi-dylib":
        print(str(resolve_dev_ffi_dylib(Path(sys.argv[2]).resolve())))
    elif mode == "resolve-test-concurrency":
        print(str(resolve_test_concurrency()))
    elif mode == "sha256":
        print(hashlib.sha256(Path(sys.argv[2]).read_bytes()).hexdigest())
    else:
        raise RuntimeError(f"Unknown internal mode: {mode}")
except RuntimeError as exc:
    print(f"Error: {exc}", file=sys.stderr)
    sys.exit(1)
PY
}

restore_active_snapshot() {
  if [[ -z "${ACTIVE_SNAPSHOT_KIND}" || -z "${ACTIVE_SNAPSHOT_DIR}" || ! -d "${ACTIVE_SNAPSHOT_DIR}" ]]; then
    return 0
  fi
  run_py_helper "restore-snapshot" "${REPO_ROOT}" "${ACTIVE_SNAPSHOT_DIR}" "${ACTIVE_SNAPSHOT_KIND}"
  ACTIVE_SNAPSHOT_KIND=""
  ACTIVE_SNAPSHOT_DIR=""
}

on_signal() {
  local code="$1"
  trap '' INT TERM
  exit "${code}"
}

cleanup() {
  local exit_code=$?
  set +e
  trap '' INT TERM
  if [[ -n "${ACTIVE_SNAPSHOT_KIND}" ]]; then
    restore_active_snapshot >/dev/null 2>&1 || true
  fi
  local d
  for d in ${CLEANUP_DIRS[@]+"${CLEANUP_DIRS[@]}"}; do
    if [[ -n "${d}" && -d "${d}" ]]; then
      rm -rf "${d}"
    fi
  done
  exit "${exit_code}"
}
trap cleanup EXIT
trap 'on_signal 130' INT
trap 'on_signal 143' TERM

print_usage() {
  cat <<'EOF'
Usage: ./tool/dev.sh <subcommand> [options]

Fast Inner-Loop & Cone-Scoped Subcommands:
  quick [--skip-wasm] [flutter-test-args...]
      Regenerates l10n, checks web/pkg <-> FRB ABI parity (<15ms; non-blocking
      warning when cone test args or `--skip-wasm` / `S3NOMI_SKIP_WASM=1` are
      passed during FFI iteration), runs `flutter analyze --fatal-infos
      --fatal-warnings`, workspace `cargo check`, and parallel
      `flutter test --exclude-tags=live-daemon,build-smoke`.
      Pass optional test paths/flags to scope to a cone, e.g.:
        ./tool/dev.sh quick test/payload_crypto_test.dart

  rust [cargo-test-args...]
      Scans hand-written Rust sources for forbidden `#[ignore]` attributes,
      runs `cargo test --workspace --locked`, `s3nomi_oob_wasm`, and standalone
      `cargo test --locked -p s3nomi_cli` (without `frb-ffi` unification),
      enforces `S3NOMI_APP_MIN_RUST_TESTS` (default `455`; `1` when filtered)
      and `0` ignored tests, then runs `cargo clippy` plus
      `cargo check --no-default-features --lib --locked` & `s3nomi_cli` clippy.

  linux-smoke [flutter-test-args...]
      Linux-only headless bundle & `--s3nomi-self-test` verification via
      `flutter test --tags=build-smoke test/linux_and_windows_packaging_test.dart`.

  web-e2e [harness-args...]
      Runs Playwright/Node browser WASM E2E checks via
      `node test/web/browser_e2e_harness.mjs`.

  live-daemon [flutter-test-args...]
      Fail-closed live `s3nomi --devnet` integration suite against sibling
      `${S3NOMI_DIR:-../s3nomi}` (`s3nomi`, `onboard`/`s3nomi-onboard`, and `anvil`).
      Exits non-zero immediately if any required binary is missing, and enforces
      `0` skipped / `>= 1` executed tests on `test/s3nomi_backend_test.dart`.

  fmt [--check] [--all | paths...]
      Formats (or checks with `--check`) hand-written Rust & Dart files in
      isolation (`rustfmt --emit stdout` via stdin so `mod ...;` children are
      never traversed), protecting `rust/src/frb_generated.rs`,
      `rust/s3nomi_inspection/fallback/**`, `rust/patches/**`, `lib/src/rust/**`,
      `lib/src/l10n/app_localizations*.dart`, and `rust_builder/cargokit/**`.
      Defaults to files changed/untracked since `HEAD` when no paths are given.

  verify-web-pkg [--save-manifest <file>] [--compare-manifest <file>]
      Verifies in <15ms (without compiling WASM) that `web/pkg/` exists, has no
      lingering `.gitignore`, enforces `WebAssembly.Memory` `maximum: 4096`
      (`256 MiB`, `shared: true`) in both JS and WASM Section 2 imports, defines
      every WASM Section 2 `wbg` import shim, exports every `RustLibWasmModule`
      symbol in `lib/src/rust/frb_generated.web.dart`, embeds a compiled
      `frb_get_rust_content_hash` matching `lib/src/rust/frb_generated.dart`,
      and verifies `web/web-assets-manifest.json` SHA-256 + BLAKE3 freshness.

  web-manifest [--dir <dir>] [--check]
      Generates (or verifies with `--check`) deterministic `web-assets-manifest.json`
      (`schema: "s3nomi-web-assets-v1"`, sorted POSIX paths -> `{ size, sha256, blake3, surface }`,
      excluding `pkg/package.json` and `pkg-oob/package.json`, and asserting zero
      `gstatic.com` / `googleapis.com` references) for `<dir>` (default: `web`).

Codegen, WASM & Full Pre-PR Gate Subcommands:
  codegen [--check] [--git-clean]
      Runs `./tool/generate_frb.sh --self-test`, `./tool/generate_frb.sh`, and
      `flutter gen-l10n`. With `--check`, verifies generated FRB & l10n files
      are already 100% fresh (preserving exact `mtime`s so Cargo stays warm)
      and verifies `web/pkg/` parity (`--git-clean` also enforces clean
      `git diff` and zero untracked files).

  wasm [--check]
      Builds the release 256 MiB threaded WebAssembly bundle via
      `./tool/build_web_wasm.sh` (plus the test-only `--cfg s3nomi_it_hooks`
      artifact in `test/web/pkg-it/` via `./tool/build_web_wasm_it.sh`, `32.1`)
      and runs `verify-web-pkg`. With `--check`, verifies pre-build and
      post-build ABI/import/export manifest parity non-destructively (the
      test-only artifact is left to `wasm-it` / `ci`).

  wasm-it
      Rebuilds ONLY the test-only `--cfg s3nomi_it_hooks` WebAssembly artifact
      in `test/web/pkg-it/` via `./tool/build_web_wasm_it.sh` (drives
      `test/web/wasm_xhr_stream_it.mjs`; never shipped, `32.1`).

  ci [--skip-wasm]
      Full local pre-PR gate mirroring `.github/workflows/ci.yml`:
      `codegen --check` -> isolated hermetic standalone `cargo check` ->
      `rust` (`cargo test` + `clippy`) -> `cargo audit` -> `wasm --check` ->
      `cargo build --profile dev-ffi --lib --locked` -> `flutter analyze` ->
      parallel `flutter test --exclude-tags=live-daemon,build-smoke` pinned to
      the freshly verified `dev-ffi` library (`S3NOMI_TEST_FFI_LIB_PATH`).

  --self-test
      Runs hermetic unit tests for `tool/dev.sh` internal verifiers & helpers.

  help | -h | --help
      Prints this usage guide.

Environment Knobs:
  S3NOMI_DIR=<path>              Override sibling `s3nomi` checkout (used strictly by `live-daemon` and `tool/sync_inspection_fallback.sh`)
  S3NOMI_SKIP_CARGO_BUILD=1      Reuse prebuilt `rust/target/{dev-ffi,release}/` in `flutter test`
  S3NOMI_TEST_CONCURRENCY=<N>    Override hardware-paced `flutter test --concurrency` (default: min(4, cpus/2))
  S3NOMI_APP_MIN_RUST_TESTS=<N>  Minimum executed Rust test floor in unfiltered `./tool/dev.sh rust`/`ci` (default: 455)
  S3NOMI_APP_MIN_DART_TESTS=<N>  Minimum executed Dart test floor in unfiltered `./tool/dev.sh quick`/`ci` (default: 285)
  S3NOMI_SKIP_WASM=1             Skip strict WASM checks in `quick` / WASM build in `ci`
  S3NOMI_OFFLINE=1               Run `cargo audit --no-fetch --stale` in `./tool/dev.sh ci`
EOF
}

cmd_verify_web_pkg() {
  run_py_helper "verify-web-pkg" "${REPO_ROOT}" "$@"
}

cmd_web_manifest() {
  local target_dir="web"
  local check_only=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --dir)
        if [[ $# -lt 2 ]]; then
          echo "Error: '--dir' requires a directory path" >&2
          exit 2
        fi
        target_dir="$2"
        shift 2
        ;;
      --dir=*)
        target_dir="${1#--dir=}"
        shift
        ;;
      --check)
        check_only=1
        shift
        ;;
      *)
        echo "Error: Unknown option for 'web-manifest': $1" >&2
        exit 2
        ;;
    esac
  done
  if [[ "${target_dir}" != /* ]]; then
    target_dir="${REPO_ROOT}/${target_dir}"
  fi
  run_py_helper "web-manifest" "${target_dir}" "${check_only}" "${REPO_ROOT}"
}

cmd_quick() {
  local skip_wasm=0
  if [[ "${S3NOMI_SKIP_WASM:-0}" == "1" || "${S3NOMI_SKIP_WASM:-}" == "true" ]]; then
    skip_wasm=1
  fi
  if [[ "${1:-}" == "--skip-wasm" ]]; then
    skip_wasm=1
    shift
  fi

  echo "==> [1/5] Generating Flutter localizations (flutter gen-l10n)..."
  flutter gen-l10n

  echo "==> [2/5] Checking web/pkg <-> FRB ABI parity..."
  if [[ "${skip_wasm}" -eq 1 || $# -gt 0 ]]; then
    if ! cmd_verify_web_pkg; then
      echo "Warning: web/pkg/ is out of sync with FRB bindings; run './tool/dev.sh wasm' before full pre-PR checks." >&2
    fi
  else
    cmd_verify_web_pkg
  fi

  echo "==> [3/5] Running flutter analyze (--fatal-infos --fatal-warnings)..."
  flutter analyze --fatal-infos --fatal-warnings

  echo "==> [4/5] Checking Rust workspace targets (cargo check --workspace --all-targets)..."
  (cd "${REPO_ROOT}/rust" && cargo check --workspace --all-targets)

  local test_jobs
  test_jobs="$(run_py_helper "resolve-test-concurrency")"
  local has_explicit_concurrency=0
  local has_filter_arg=0
  local expect_flag_value=0
  local arg
  for arg in "$@"; do
    if [[ "${expect_flag_value}" -eq 1 ]]; then
      expect_flag_value=0
      continue
    fi
    case "${arg}" in
      --concurrency|--concurrency=*|-j|-j*)
        has_explicit_concurrency=1
        if [[ "${arg}" == "--concurrency" || "${arg}" == "-j" ]]; then
          expect_flag_value=1
        fi
        ;;
      -n|--name|-N|--plain-name|-t|--tags|-x|--exclude-tags)
        if [[ "${arg}" == "-n" || "${arg}" == "--name" || "${arg}" == "-N" || "${arg}" == "--plain-name" || "${arg}" == "-t" || "${arg}" == "--tags" ]]; then
          has_filter_arg=1
        fi
        expect_flag_value=1
        ;;
      --name=*|--plain-name=*|--tags=*)
        has_filter_arg=1
        ;;
      -r|--reporter|-P|--preset|--timeout|--test-randomize-ordering-seed)
        expect_flag_value=1
        ;;
      -*)
        ;;
      *)
        has_filter_arg=1
        ;;
    esac
  done

  local min_dart_tests="${S3NOMI_APP_MIN_DART_TESTS:-285}"
  local test_args=(--exclude-tags=live-daemon,build-smoke)
  if [[ "${has_explicit_concurrency}" -eq 0 ]]; then
    test_args+=(--concurrency="${test_jobs}")
  fi
  if [[ "${has_filter_arg}" -eq 1 ]]; then
    min_dart_tests=1
    test_args+=("$@")
  elif [[ $# -gt 0 ]]; then
    test_args+=("$@" test/)
  else
    test_args+=(test/)
  fi

  echo "==> [5/5] Running fast parallel Dart & widget tests (--exclude-tags=live-daemon,build-smoke, floor >= ${min_dart_tests})..."
  run_py_helper "run-flutter-tests" "${REPO_ROOT}" "${min_dart_tests}" "0" "${test_args[@]}"
}

cmd_rust() {
  local default_rust_floor="${S3NOMI_APP_MIN_RUST_TESTS:-455}"
  run_py_helper "run-rust-tests" "${REPO_ROOT}" "${default_rust_floor}" "$@"

  local is_filtered=0
  local arg
  local expect_flag_value=0
  local in_libtest_args=0
  for arg in "$@"; do
    if [[ "${expect_flag_value}" -eq 1 ]]; then
      expect_flag_value=0
      continue
    fi
    if [[ "${in_libtest_args}" -eq 0 ]]; then
      if [[ "${arg}" == "--" ]]; then
        in_libtest_args=1
        continue
      fi
      case "${arg%%=*}" in
        -p|--package|--bin|--test|--example|--bench|--lib|--bins|--tests|--examples|--benches|--doc)
          is_filtered=1
          break
          ;;
        -j|--jobs|--features|--manifest-path|--target|--target-dir|--color|--message-format|-Z)
          [[ "${arg}" == *=* ]] || expect_flag_value=1
          ;;
        -*)
          ;;
        *)
          is_filtered=1
          break
          ;;
      esac
    else
      case "${arg%%=*}" in
        --test-threads|--format|--color|--logfile|--skip)
          [[ "${arg}" == *=* ]] || expect_flag_value=1
          ;;
        -*)
          ;;
        *)
          is_filtered=1
          break
          ;;
      esac
    fi
  done

  echo "==> [2/2] Running Rust workspace clippy (cargo clippy --workspace --all-targets --locked -- -D warnings)..."
  (cd "${REPO_ROOT}/rust" && cargo clippy --workspace --all-targets --locked -- -D warnings)
  if [[ "${is_filtered}" -eq 0 ]]; then
    echo "==> [2b/2] Running standalone s3nomi_oob_wasm clippy..."
    (cd "${REPO_ROOT}/rust/s3nomi_oob_wasm" && cargo clippy --all-targets --locked -- -D warnings)
    echo "==> [2c/2] Verifying --no-default-features lib check & standalone s3nomi_cli clippy..."
    (
      cd "${REPO_ROOT}/rust"
      cargo check --no-default-features --lib --locked
      cargo clippy -p s3nomi_cli --all-targets --locked --no-deps -- -D warnings
    )
  fi
}

cmd_linux_smoke() {
  if [[ "$(uname -s)" != "Linux" ]]; then
    echo "Error: ./tool/dev.sh linux-smoke requires a Linux host (found $(uname -s))." >&2
    return 1
  fi
  echo "==> Running Linux bundle & headless --s3nomi-self-test smoke suite..."
  run_py_helper "run-flutter-tests" "${REPO_ROOT}" "1" "1" \
    --tags=build-smoke test/linux_and_windows_packaging_test.dart "$@"
}

cmd_web_e2e() {
  if ! command -v node >/dev/null 2>&1; then
    echo "Error: Node.js ('node') is required for ./tool/dev.sh web-e2e." >&2
    return 1
  fi
  echo "==> Running Playwright/Node web browser WASM E2E suite..."
  node test/web/browser_e2e_harness.mjs "$@"
}

cmd_live_daemon() {
  local with_site=0
  local -a forward_args=()
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --with-site)
        with_site=1
        shift
        ;;
      --)
        shift
        forward_args+=("$@")
        break
        ;;
      *)
        forward_args+=("$1")
        shift
        ;;
    esac
  done

  local default_s3nomi_dir="${REPO_ROOT}/../s3nomi"
  local fallback_s3nomi_dir="${REPO_ROOT}/../../s3nomi"
  if [[ -z "${S3NOMI_DIR:-}" || ! -d "${S3NOMI_DIR}" ]]; then
    if [[ -d "${default_s3nomi_dir}" ]]; then
      export S3NOMI_DIR="${default_s3nomi_dir}"
    elif [[ -d "${fallback_s3nomi_dir}" ]]; then
      export S3NOMI_DIR="${fallback_s3nomi_dir}"
    else
      export S3NOMI_DIR="${default_s3nomi_dir}"
    fi
  fi

  local default_site_dir="${REPO_ROOT}/../s3nomi_site"
  local fallback_site_dir="${REPO_ROOT}/../../s3nomi_site"
  if [[ -z "${S3NOMI_SITE_DIR:-}" || ! -d "${S3NOMI_SITE_DIR}" ]]; then
    if [[ -d "${default_site_dir}" ]]; then
      export S3NOMI_SITE_DIR="${default_site_dir}"
    elif [[ -d "${fallback_site_dir}" ]]; then
      export S3NOMI_SITE_DIR="${fallback_site_dir}"
    else
      export S3NOMI_SITE_DIR="${default_site_dir}"
    fi
  fi

  local s3nomi_bin="${S3NOMI_BIN:-}"
  local onboard_bin="${ONBOARD_BIN:-}"
  local anvil_bin="${ANVIL_BIN:-}"
  local site_bin="${S3NOMI_SITE_BIN:-}"

  if [[ -n "${s3nomi_bin}" ]]; then
    [[ -x "${s3nomi_bin}" ]] || s3nomi_bin=""
  elif [[ -x "${S3NOMI_DIR}/target/release/s3nomi" ]]; then
    s3nomi_bin="${S3NOMI_DIR}/target/release/s3nomi"
  elif [[ -x "${S3NOMI_DIR}/target/debug/s3nomi" ]]; then
    s3nomi_bin="${S3NOMI_DIR}/target/debug/s3nomi"
  fi

  if [[ -n "${onboard_bin}" ]]; then
    [[ -x "${onboard_bin}" ]] || onboard_bin=""
  else
    local candidate
    for candidate in \
      "${S3NOMI_DIR}/target/release/onboard" \
      "${S3NOMI_DIR}/target/release/s3nomi-onboard" \
      "${S3NOMI_DIR}/target/debug/onboard" \
      "${S3NOMI_DIR}/target/debug/s3nomi-onboard"; do
      if [[ -x "${candidate}" ]]; then
        onboard_bin="${candidate}"
        break
      fi
    done
  fi

  if [[ -n "${anvil_bin}" ]]; then
    [[ -x "${anvil_bin}" ]] || anvil_bin=""
  elif [[ -x "${S3NOMI_DIR}/target/release/anvil" ]]; then
    anvil_bin="${S3NOMI_DIR}/target/release/anvil"
  elif [[ -x "${S3NOMI_DIR}/target/debug/anvil" ]]; then
    anvil_bin="${S3NOMI_DIR}/target/debug/anvil"
  elif command -v anvil >/dev/null 2>&1; then
    anvil_bin="$(command -v anvil)"
  elif [[ -x "${HOME:-}/.foundry/bin/anvil" ]]; then
    anvil_bin="${HOME}/.foundry/bin/anvil"
  fi

  if [[ -n "${site_bin}" ]]; then
    [[ -x "${site_bin}" ]] || site_bin=""
  elif [[ -x "${S3NOMI_SITE_DIR}/target/release/s3nomi_site" ]]; then
    site_bin="${S3NOMI_SITE_DIR}/target/release/s3nomi_site"
  elif [[ -x "${S3NOMI_SITE_DIR}/target/debug/s3nomi_site" ]]; then
    site_bin="${S3NOMI_SITE_DIR}/target/debug/s3nomi_site"
  fi

  if [[ -z "${s3nomi_bin}" || -z "${onboard_bin}" || -z "${anvil_bin}" ]] || \
     [[ "${with_site}" -eq 1 && -z "${site_bin}" ]]; then
    echo "Error: ./tool/dev.sh live-daemon refused to run (fail-closed preflight)." >&2
    echo "Resolved S3NOMI_DIR=${S3NOMI_DIR}" >&2
    echo "Resolved S3NOMI_SITE_DIR=${S3NOMI_SITE_DIR}" >&2
    [[ -n "${s3nomi_bin}" ]] || echo "  Missing executable: s3nomi (expected in \${S3NOMI_DIR}/target/{release,debug}/s3nomi or S3NOMI_BIN)" >&2
    [[ -n "${onboard_bin}" ]] || echo "  Missing executable: onboard / s3nomi-onboard (expected in \${S3NOMI_DIR}/target/{release,debug}/ or ONBOARD_BIN)" >&2
    [[ -n "${anvil_bin}" ]] || echo "  Missing executable: anvil (expected in ANVIL_BIN, \${S3NOMI_DIR}/target/{release,debug}/anvil, PATH, or ~/.foundry/bin/anvil)" >&2
    if [[ "${with_site}" -eq 1 && -z "${site_bin}" ]]; then
      echo "  Missing executable: s3nomi_site (expected in \${S3NOMI_SITE_DIR}/target/{release,debug}/s3nomi_site or S3NOMI_SITE_BIN)" >&2
    fi
    echo "Build ../s3nomi binaries and install Foundry anvil, then re-run ./tool/dev.sh live-daemon." >&2
    return 1
  fi

  local anvil_dir
  anvil_dir="$(dirname "${anvil_bin}")"
  echo "==> Running fail-closed live s3nomi --devnet integration tests..."
  echo "    S3NOMI_DIR=${S3NOMI_DIR}"
  echo "    S3NOMI_SITE_DIR=${S3NOMI_SITE_DIR}"
  echo "    s3nomi=${s3nomi_bin}"
  echo "    onboard=${onboard_bin}"
  echo "    anvil=${anvil_bin}"
  [[ -n "${site_bin}" ]] && echo "    s3nomi_site=${site_bin}"
  PATH="${anvil_dir}:${PATH}" \
  S3NOMI_DIR="${S3NOMI_DIR}" \
  S3NOMI_BIN="${s3nomi_bin}" \
  ONBOARD_BIN="${onboard_bin}" \
  ANVIL_BIN="${anvil_bin}" \
  S3NOMI_SITE_DIR="${S3NOMI_SITE_DIR}" \
  S3NOMI_SITE_BIN="${site_bin}" \
  S3NOMI_REQUIRE_LIVE_DAEMON=1 \
    run_py_helper "run-flutter-tests" "${REPO_ROOT}" "1" "1" \
      --tags=live-daemon --concurrency=1 test/s3nomi_backend_test.dart "${forward_args[@]}"
}

cmd_codegen() {
  local check_only=0
  local git_clean=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --check)
        check_only=1
        shift
        ;;
      --git-clean)
        git_clean=1
        shift
        ;;
      *)
        echo "Error: Unknown option for 'codegen': $1" >&2
        exit 2
        ;;
    esac
  done

  echo "==> Running generate_frb.sh --self-test..."
  ./tool/generate_frb.sh --self-test

  if [[ "${check_only}" -eq 1 ]]; then
    local snap_dir
    snap_dir="$(mktemp -d "${TMPDIR:-/tmp}/s3nomi_codegen_snap.XXXXXX")"
    register_cleanup_dir "${snap_dir}"
    run_py_helper "take-snapshot" "${REPO_ROOT}" "${snap_dir}" "codegen"
    ACTIVE_SNAPSHOT_DIR="${snap_dir}"
    ACTIVE_SNAPSHOT_KIND="codegen"

    echo "==> Checking FRB bindings & Flutter l10n freshness..."
    if ! ( ./tool/generate_frb.sh && flutter gen-l10n ); then
      restore_active_snapshot
      exit 1
    fi

    if ! run_py_helper "compare-snapshot" "${REPO_ROOT}" "${snap_dir}" "codegen"; then
      echo "Error: Generated FRB bindings or l10n files are out of date. Run './tool/dev.sh codegen' to update." >&2
      restore_active_snapshot
      exit 1
    fi

    # Restore exact pre-check `mtime`s (`shutil.copy2`) so `rust/src/frb_generated.rs`
    # does not needlessly invalidate Cargo's incremental build fingerprint.
    restore_active_snapshot

    if [[ "${git_clean}" -eq 1 ]]; then
      git diff --exit-code -- rust/src/frb_generated.rs lib/src/rust/ lib/src/l10n/
      if [[ -n "$(git ls-files --others --exclude-standard -- rust/src/frb_generated.rs lib/src/rust/ lib/src/l10n/)" ]]; then
        echo "Error: Untracked files present under generated FRB or l10n directories:" >&2
        git ls-files --others --exclude-standard -- rust/src/frb_generated.rs lib/src/rust/ lib/src/l10n/ >&2
        exit 1
      fi
    fi

    cmd_verify_web_pkg
  else
    echo "==> Regenerating FRB bindings (./tool/generate_frb.sh)..."
    ./tool/generate_frb.sh

    echo "==> Regenerating Flutter localizations (flutter gen-l10n)..."
    flutter gen-l10n

    if ! cmd_verify_web_pkg >/dev/null 2>&1; then
      echo "Note: web/pkg/ now differs from updated FRB bindings; run './tool/dev.sh wasm' to rebuild web/pkg/." >&2
    else
      echo "Verified web/pkg/ remains in sync with FRB bindings."
    fi
  fi
}

cmd_wasm() {
  local check_only=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --check)
        check_only=1
        shift
        ;;
      *)
        echo "Error: Unknown option for 'wasm': $1" >&2
        exit 2
        ;;
    esac
  done

  if [[ "${check_only}" -eq 1 ]]; then
    local snap_dir
    snap_dir="$(mktemp -d "${TMPDIR:-/tmp}/s3nomi_wasm_snap.XXXXXX")"
    register_cleanup_dir "${snap_dir}"
    local manifest_path="${snap_dir}/pre_wasm.manifest.json"

    echo "==> Verifying existing web/pkg/ before WASM rebuild..."
    cmd_verify_web_pkg --save-manifest "${manifest_path}"

    run_py_helper "take-snapshot" "${REPO_ROOT}" "${snap_dir}" "wasm"
    ACTIVE_SNAPSHOT_DIR="${snap_dir}"
    ACTIVE_SNAPSHOT_KIND="wasm"

    if ! ./tool/build_web_wasm.sh; then
      restore_active_snapshot
      exit 1
    fi

    if ! ./tool/build_oob_wasm.sh; then
      restore_active_snapshot
      exit 1
    fi

    if ! run_py_helper "web-manifest" "${REPO_ROOT}/web" "0"; then
      restore_active_snapshot
      exit 1
    fi

    if ! run_py_helper "web-manifest" "${REPO_ROOT}/web" "1"; then
      restore_active_snapshot
      exit 1
    fi

    if ! cmd_verify_web_pkg --compare-manifest "${manifest_path}"; then
      restore_active_snapshot
      exit 1
    fi

    # Rebuild the test-only `--cfg s3nomi_it_hooks` artifacts fresh from source and run
    # the real-artifact Node integration tests, so `cmd_wasm --check` (and therefore CI
    # `wasm-verification`) always exercises the CURRENT compiled streaming/ceiling/OOB paths
    # regardless of whether `flutter test` runs afterwards (`32.1`, `34.3`).
    if ! ./tool/build_web_wasm_it.sh; then
      restore_active_snapshot
      exit 1
    fi
    if ! node test/web/wasm_xhr_stream_it.mjs; then
      restore_active_snapshot
      exit 1
    fi
    if ! ./tool/build_oob_wasm_it.sh; then
      restore_active_snapshot
      exit 1
    fi
    if ! node test/web/wasm_oob_range_it.mjs; then
      restore_active_snapshot
      exit 1
    fi

    # Restore original `web/pkg/`, `web/pkg-oob/`, and `web/web-assets-manifest.json` after
    # non-destructive `--check` verification so standalone/nightly builds never dirty `git status`.
    restore_active_snapshot
  else
    ./tool/build_web_wasm.sh
    ./tool/build_oob_wasm.sh
    cmd_web_manifest --dir "${REPO_ROOT}/web"
    if [[ -f "${REPO_ROOT}/build/web/index.html" ]]; then
      cmd_web_manifest --dir "${REPO_ROOT}/build/web"
    fi
    cmd_verify_web_pkg
    ./tool/build_web_wasm_it.sh
    ./tool/build_oob_wasm_it.sh
  fi
}

cmd_wasm_it() {
  if [[ $# -gt 0 ]]; then
    echo "Error: Unknown option for 'wasm-it': $1" >&2
    exit 2
  fi
  ./tool/build_web_wasm_it.sh
  ./tool/build_oob_wasm_it.sh
}

cmd_fmt() {
  local check_only=0
  local all_files=0
  local paths=()
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --check)
        check_only=1
        shift
        ;;
      --all)
        all_files=1
        shift
        ;;
      --)
        shift
        while [[ $# -gt 0 ]]; do
          paths+=("$1")
          shift
        done
        ;;
      -*)
        echo "Error: Unknown option for 'fmt': $1" >&2
        exit 2
        ;;
      *)
        paths+=("$1")
        shift
        ;;
    esac
  done

  if [[ "${all_files}" -eq 1 && ${#paths[@]} -gt 0 ]]; then
    echo "Error: Cannot combine '--all' with explicit file paths in 'fmt'." >&2
    exit 2
  fi

  run_py_helper "fmt" "${REPO_ROOT}" "${check_only}" "${all_files}" ${paths[@]+"${paths[@]}"}
}

cmd_ci() {
  local skip_wasm=0
  if [[ "${S3NOMI_SKIP_WASM:-0}" == "1" || "${S3NOMI_SKIP_WASM:-}" == "true" ]]; then
    skip_wasm=1
  fi
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --skip-wasm)
        skip_wasm=1
        shift
        ;;
      *)
        echo "Error: Unknown option for 'ci': $1" >&2
        exit 2
        ;;
    esac
  done

  echo "==> [CI 0/7] Running zero-trust anti-test-dilution scan (Rust #[ignore] + Dart skip:)..."
  run_py_helper "scan-anti-dilution" "${REPO_ROOT}"

  echo "==> [CI 1/7] Verifying FRB bindings, l10n, and web/pkg freshness..."
  cmd_codegen --check

  echo "==> [CI 2/7] Verifying hermetic standalone Rust workspace check (isolated target dir)..."
  local hermetic_target_dir
  hermetic_target_dir="$(run_py_helper "resolve-hermetic-target" "${REPO_ROOT}")"
  local frb_sha_before
  frb_sha_before="$(run_py_helper "sha256" "${REPO_ROOT}/rust/src/frb_generated.rs")"
  (
    cd "${REPO_ROOT}/rust"
    cargo check \
      --workspace \
      --all-targets \
      --locked \
      --target-dir "${hermetic_target_dir}"
    cargo check \
      --no-default-features \
      --lib \
      --locked \
      --target-dir "${hermetic_target_dir}"
    cargo check \
      -p s3nomi_cli \
      --all-targets \
      --locked \
      --target-dir "${hermetic_target_dir}"
  )
  (
    cd "${REPO_ROOT}/rust/s3nomi_oob_wasm"
    cargo check \
      --all-targets \
      --locked \
      --target-dir "${hermetic_target_dir}_oob"
  )
  local frb_sha_after
  frb_sha_after="$(run_py_helper "sha256" "${REPO_ROOT}/rust/src/frb_generated.rs")"
  if [[ "${frb_sha_before}" != "${frb_sha_after}" ]]; then
    echo "Error: Hermetic cargo check mutated tracked rust/src/frb_generated.rs!" >&2
    exit 1
  fi

  echo "==> [CI 3/7] Running Rust workspace unit tests & clippy..."
  cmd_rust

  echo "==> [CI 4/7] Auditing Cargo.lock against RustSec Advisory Database..."
  if [[ "${S3NOMI_OFFLINE:-0}" == "1" || "${S3NOMI_OFFLINE:-}" == "true" ]]; then
    (cd "${REPO_ROOT}/rust" && cargo audit --no-fetch --stale)
    (cd "${REPO_ROOT}/rust/s3nomi_oob_wasm" && cargo audit --no-fetch --stale)
  else
    (cd "${REPO_ROOT}/rust" && cargo audit)
    (cd "${REPO_ROOT}/rust/s3nomi_oob_wasm" && cargo audit)
  fi

  if [[ "${skip_wasm}" -eq 1 ]]; then
    echo "==> [CI 5/7] Skipping full WASM compilation (--skip-wasm / S3NOMI_SKIP_WASM=1); ABI parity already verified."
  else
    echo "==> [CI 5/7] Building & verifying 256 MiB threaded WASM + <1.4 MiB WebRTC OOB sidecar bundles..."
    cmd_wasm --check
    # Rebuild the test-only `--cfg s3nomi_it_hooks` artifacts fresh from source so the
    # real-artifact Node integration tests in step 7 exercise current code (`32.1`, `34.3`).
    ./tool/build_web_wasm_it.sh
    ./tool/build_oob_wasm_it.sh
  fi

  echo "==> [CI 6/7] Building locked dev-ffi native library & s3nomi-cli, then running flutter analyze..."
  (
    cd "${REPO_ROOT}/rust"
    cargo build --profile dev-ffi --lib --locked
    cargo build --locked -p s3nomi_cli
  )
  local dev_ffi_dylib
  dev_ffi_dylib="$(run_py_helper "resolve-dev-ffi-dylib" "${REPO_ROOT}")"
  flutter analyze --fatal-infos --fatal-warnings

  local test_jobs
  test_jobs="$(run_py_helper "resolve-test-concurrency")"
  local min_dart_tests="${S3NOMI_APP_MIN_DART_TESTS:-285}"
  echo "==> [CI 7/7] Running parallel Dart & widget test suite (concurrency=${test_jobs}, floor >= ${min_dart_tests}, pinned to ${dev_ffi_dylib})..."
  S3NOMI_SKIP_CARGO_BUILD=1 \
  S3NOMI_TEST_FFI_LIB_PATH="${dev_ffi_dylib}" \
    run_py_helper "run-flutter-tests" "${REPO_ROOT}" "${min_dart_tests}" "0" \
      --concurrency="${test_jobs}" --exclude-tags=live-daemon,build-smoke test/

  echo "==> All pre-PR CI gates passed!"
}

if [[ $# -eq 0 ]]; then
  print_usage >&2
  exit 2
fi

SUBCMD="$1"
shift

case "${SUBCMD}" in
  help|-h|--help)
    print_usage
    exit 0
    ;;
  --self-test)
    run_py_helper "--self-test" "${REPO_ROOT}"
    ;;
  _internal-signal-probe)
    probe_marker="$1"
    probe_tmp="$(mktemp -d "${TMPDIR:-/tmp}/s3nomi_sig_probe.XXXXXX")"
    register_cleanup_dir "${probe_tmp}"
    python3 -c 'import sys, time; print("ready:" + sys.argv[1], flush=True); time.sleep(30)' "${probe_tmp}"
    printf 'SHOULD_NEVER_RUN\n' > "${probe_marker}"
    exit 0
    ;;
  quick)
    cmd_quick "$@"
    ;;
  rust)
    cmd_rust "$@"
    ;;
  linux-smoke)
    cmd_linux_smoke "$@"
    ;;
  web-e2e)
    cmd_web_e2e "$@"
    ;;
  live-daemon)
    cmd_live_daemon "$@"
    ;;
  codegen)
    cmd_codegen "$@"
    ;;
  wasm)
    cmd_wasm "$@"
    ;;
  wasm-it)
    cmd_wasm_it "$@"
    ;;
  verify-web-pkg)
    cmd_verify_web_pkg "$@"
    ;;
  web-manifest)
    cmd_web_manifest "$@"
    ;;
  fmt)
    cmd_fmt "$@"
    ;;
  ci)
    cmd_ci "$@"
    ;;
  *)
    echo "Error: Unknown subcommand '${SUBCMD}'." >&2
    print_usage >&2
    exit 2
    ;;
esac
