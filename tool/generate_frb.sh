#!/usr/bin/env bash
# Generates Flutter <-> Rust bridge bindings via `flutter_rust_bridge_codegen`
# and applies deterministic post-codegen adjustments to `rust/src/frb_generated.rs`
# (keeping `rust/build.rs` 100% read-only with respect to tracked source files).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

flutter_rust_bridge_codegen generate "$@"

python3 - <<'PY'
from pathlib import Path
import sys

frb_path = Path("rust/src/frb_generated.rs")
src = frb_path.read_text(encoding="utf-8")

# 1. Preserve custom bounded WASM WorkerPool handler (Item 29.26).
default_handler = "flutter_rust_bridge::frb_generated_default_handler!();"
custom_handler = "pub use crate::api::FLUTTER_RUST_BRIDGE_HANDLER;"
if default_handler in src:
    src = src.replace(default_handler, custom_handler)
if custom_handler not in src:
    sys.exit("Error: FLUTTER_RUST_BRIDGE_HANDLER export missing in rust/src/frb_generated.rs")

# 2. Patch `.clone()` into IntoDart / SseEncode impls for ZeroizeOnDrop structs so
#    Rust does not fail with E0509 (moving fields out of a Drop-implementing struct).
zeroize_types = [
    (
        ["crate::api::client::ConnectionConfig", "crate::api::client::config::ConnectionConfig"],
        ["endpoint", "tenant", "bucket", "access_key", "secret_key", "passphrase"],
        [
            ("String", "endpoint", True),
            ("String", "tenant", True),
            ("String", "bucket", True),
            ("String", "access_key", True),
            ("String", "secret_key", True),
            ("String", "passphrase", True),
        ],
    ),
    (
        ["crate::api::client::GatewayListSource", "crate::api::client::transfers::GatewayListSource"],
        ["endpoint", "access_key", "secret_key", "bucket"],
        [
            ("String", "endpoint", True),
            ("String", "access_key", True),
            ("String", "secret_key", True),
            ("String", "bucket", True),
        ],
    ),
    (
        ["crate::api::client::LocalServerInfo", "crate::api::client::local_server::LocalServerInfo"],
        ["pid", "port", "endpoint", "tenant", "bucket", "access_key", "secret_key", "is_running", "message"],
        [
            ("u32", "pid", False),
            ("u16", "port", False),
            ("String", "endpoint", True),
            ("String", "tenant", True),
            ("String", "bucket", True),
            ("String", "access_key", True),
            ("String", "secret_key", True),
            ("bool", "is_running", False),
            ("String", "message", True),
        ],
    ),
]

for type_names, dco_fields, sse_fields in zeroize_types:
    matched_type = None
    for ty in type_names:
        dco_orig_lines = [
            f"impl flutter_rust_bridge::IntoDart for {ty} {{",
            "    fn into_dart(self) -> flutter_rust_bridge::for_generated::DartAbi {",
            "        [",
        ]
        dco_patched_lines = list(dco_orig_lines)
        sse_by_name = {name: needs_clone for _, name, needs_clone in sse_fields}
        for field in dco_fields:
            clone_part = ".clone()" if sse_by_name[field] else ""
            dco_orig_lines.append(f"            self.{field}.into_into_dart().into_dart(),")
            dco_patched_lines.append(f"            self.{field}{clone_part}.into_into_dart().into_dart(),")
        for tail in ["        ]", "        .into_dart()", "    }", "}"]:
            dco_orig_lines.append(tail)
            dco_patched_lines.append(tail)
        dco_orig = "\n".join(dco_orig_lines)
        dco_patched = "\n".join(dco_patched_lines)
        if dco_orig in src:
            src = src.replace(dco_orig, dco_patched)
        if dco_patched in src:
            matched_type = ty

        sse_orig_lines = [
            f"impl SseEncode for {ty} {{",
            "    // Codec=Sse (Serialization based), see doc to use other codecs",
            "    fn sse_encode(self, serializer: &mut flutter_rust_bridge::for_generated::SseSerializer) {",
        ]
        sse_patched_lines = list(sse_orig_lines)
        for f_ty, field, needs_clone in sse_fields:
            clone_part = ".clone()" if needs_clone else ""
            sse_orig_lines.append(f"        <{f_ty}>::sse_encode(self.{field}, serializer);")
            sse_patched_lines.append(f"        <{f_ty}>::sse_encode(self.{field}{clone_part}, serializer);")
        sse_orig_lines.append("    }\n}")
        sse_patched_lines.append("    }\n}")
        sse_orig = "\n".join(sse_orig_lines)
        sse_patched = "\n".join(sse_patched_lines)
        if sse_orig in src:
            src = src.replace(sse_orig, sse_patched)
        if matched_type == ty and sse_patched not in src:
            sys.exit(f"Error: Expected patched SseEncode impl for {ty} not found in frb_generated.rs")

    if matched_type is None:
        sys.exit(f"Error: Neither {type_names} IntoDart impl matched in frb_generated.rs")

frb_path.write_text(src, encoding="utf-8")

client_barrel = Path("lib/src/rust/api/client.dart")
expected_barrel = """// Barrel export keeping `package:s3nomi_app/src/rust/api/client.dart` aligned with
// FRB 2.13's modular `api/client/*.dart` output.

export '../lib.dart' show U8Array12, U8Array32;
export 'client/config.dart';
export 'client/diagnostics.dart';
export 'client/keychain.dart';
export 'client/local_server.dart';
export 'client/metrics.dart';
export 'client/session.dart';
export 'client/transfers.dart';
"""
if not client_barrel.exists() or "export 'client/diagnostics.dart';" not in client_barrel.read_text(encoding="utf-8"):
    client_barrel.write_text(expected_barrel, encoding="utf-8")

print("Verified post-codegen patches in rust/src/frb_generated.rs.")
PY
