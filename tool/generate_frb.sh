#!/usr/bin/env bash
# Generates Flutter <-> Rust bridge bindings via `flutter_rust_bridge_codegen`
# and applies schema-free deterministic post-codegen adjustments to
# `rust/src/frb_generated.rs` and `lib/src/rust/api/client.dart`
# (keeping `rust/build.rs` 100% read-only with respect to tracked source files).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

run_python_postprocess() {
  python3 - "$1" <<'PY'
from dataclasses import dataclass
from pathlib import Path
import re
import sys

MODE = sys.argv[1]

RAW_STR_RE = re.compile(r"b?r(#*)\"")
CHAR_RE = re.compile(r"'(?:\\.|[^'\\\n])'")
CFG_TEST_RE = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")
ATTR_OPEN_RE = re.compile(r"#\s*\[")
PUB_USE_GLOB_RE = re.compile(r"\bpub\s+use\s+(?:self\s*::\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*::\s*\*\s*;")
PUB_MOD_INLINE_RE = re.compile(r"\bpub\s+mod\s+((?:r#)?[A-Za-z_][A-Za-z0-9_]*)\s*\{")
PUB_STRUCT_RE = re.compile(r"\bpub\s+struct\s+((?:r#)?[A-Za-z_][A-Za-z0-9_]*)")
LARGE_INT_ARRAY_RE = re.compile(
    r"\[\s*(?:u8|u16|u32|u64|u128|usize|i8|i16|i32|i64|i128|isize)\s*;\s*(\d+)\s*\]\Z"
)

RUST_KEYWORDS = {
    "as", "break", "const", "continue", "crate", "else", "enum", "extern", "false",
    "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut",
    "pub", "ref", "return", "self", "Self", "static", "struct", "super", "trait",
    "true", "type", "unsafe", "use", "where", "while", "async", "await", "dyn",
    "abstract", "become", "box", "do", "final", "macro", "override", "priv",
    "typeof", "unsized", "virtual", "yield", "try",
}


def normalize_rust_ident(ident: str) -> tuple[str, str]:
    """Returns `(canonical_rust_ident, stripped_name)`: keeps `r#` iff `stripped` is a Rust keyword."""
    if ident.startswith("r#"):
        bare = ident[2:]
        return (ident if bare in RUST_KEYWORDS else bare), bare
    return ident, ident


def blank_comments_and_literals(code: str) -> str:
    """Replaces Rust comments and string/char literals with spaces in O(N) time."""
    out = list(code)
    n = len(code)
    i = 0
    while i < n:
        ch = code[i]
        # Line comment: // ...
        if ch == "/" and i + 1 < n and code[i + 1] == "/":
            j = i
            while j < n and code[j] != "\n":
                out[j] = " "
                j += 1
            i = j
            continue
        # Nested block comment: /* ... */
        if ch == "/" and i + 1 < n and code[i + 1] == "*":
            depth = 1
            out[i] = out[i + 1] = " "
            j = i + 2
            while j < n and depth > 0:
                if j + 1 < n and code[j] == "/" and code[j + 1] == "*":
                    depth += 1
                    out[j] = out[j + 1] = " "
                    j += 2
                elif j + 1 < n and code[j] == "*" and code[j + 1] == "/":
                    depth -= 1
                    out[j] = out[j + 1] = " "
                    j += 2
                else:
                    if code[j] != "\n":
                        out[j] = " "
                    j += 1
            i = j
            continue
        # Raw (byte) string literal: r#"..."# or br#"..."#
        if ch in ("r", "b"):
            raw_match = RAW_STR_RE.match(code, i)
            if raw_match:
                hashes = raw_match.group(1)
                closing = '"' + hashes
                start = i
                end_idx = code.find(closing, raw_match.end())
                end = n if end_idx == -1 else end_idx + len(closing)
                for k in range(start, end):
                    if code[k] != "\n":
                        out[k] = " "
                i = end
                continue
        # Byte or standard string literal: b"..." or "..."
        if ch == '"' or (ch == "b" and i + 1 < n and code[i + 1] == '"'):
            start = i
            j = i + (2 if ch == "b" else 1)
            while j < n:
                if code[j] == "\\":
                    j += 2
                    continue
                if code[j] == '"':
                    j += 1
                    break
                j += 1
            for k in range(start, min(j, n)):
                if code[k] != "\n":
                    out[k] = " "
            i = j
            continue
        # Char / byte-char literal (avoiding lifetimes like `'static` or `'a`):
        if ch == "'" or (ch == "b" and i + 1 < n and code[i + 1] == "'"):
            q = i + (1 if ch == "b" else 0)
            char_match = CHAR_RE.match(code, q)
            if char_match:
                end = char_match.end()
                for k in range(i, end):
                    out[k] = " "
                i = end
                continue
        i += 1
    return "".join(out)


def find_matching_delim(text: str, open_pos: int, open_ch: str, close_ch: str) -> int:
    depth = 0
    for idx in range(open_pos, len(text)):
        if text[idx] == open_ch:
            depth += 1
        elif text[idx] == close_ch:
            depth -= 1
            if depth == 0:
                return idx
    raise ValueError(f"Unclosed delimiter {open_ch!r} at offset {open_pos}")


def find_matching_angle(text: str, open_pos: int) -> int:
    """Finds matching `>` for generic parameter list `<...>` starting at `open_pos`,
    ignoring `<`/`>` inside `(...)`/`[...]`/`{...}` and `->`/`=>`/`<=`/`>=`."""
    angle_depth = 0
    nest_depth = 0
    n = len(text)
    i = open_pos
    while i < n:
        ch = text[i]
        if ch in "([{":
            nest_depth += 1
            i += 1
            continue
        if ch in ")]}" and nest_depth > 0:
            nest_depth -= 1
            i += 1
            continue
        if nest_depth == 0:
            if i + 1 < n and text[i : i + 2] in ("->", "=>", "<=", ">="):
                i += 2
                continue
            if ch == "<":
                angle_depth += 1
                i += 1
                continue
            if ch == ">":
                angle_depth -= 1
                if angle_depth == 0:
                    return i
                i += 1
                continue
        i += 1
    raise ValueError(f"Unclosed `<` at offset {open_pos}")


def find_struct_body_opener(clean: str, after_name_pos: int) -> int:
    """Advances past optional `<...>` generics and `where ...` bounds to `{`, `(`, or `;`."""
    n = len(clean)
    pos = after_name_pos
    while pos < n and clean[pos].isspace():
        pos += 1
    if pos < n and clean[pos] == "<":
        pos = find_matching_angle(clean, pos) + 1
    while pos < n:
        while pos < n and clean[pos].isspace():
            pos += 1
        if pos >= n:
            break
        ch = clean[pos]
        if ch in "{;":
            return pos
        if ch == "(":
            # Tuple struct body `(...)` (followed after `)` by optional `where ...` and `;`).
            return pos
        # Must be a `where` clause before `{` or `;`: scan balanced delimiters until `{` or `;`.
        if clean.startswith("where", pos) and (pos + 5 == n or not (clean[pos + 5].isalnum() or clean[pos + 5] == "_")):
            pos += 5
            paren_depth = 0
            angle_depth = 0
            while pos < n:
                c = clean[pos]
                if paren_depth == 0 and angle_depth == 0 and c in "{;":
                    return pos
                if c in "([" or (angle_depth > 0 and c == "{"):
                    paren_depth += 1
                elif (c in ")]" or (angle_depth > 0 and c == "}")) and paren_depth > 0:
                    paren_depth -= 1
                elif paren_depth == 0:
                    if pos + 1 < n and clean[pos : pos + 2] in ("->", "=>", "<=", ">="):
                        pos += 2
                        continue
                    if c == "<":
                        angle_depth += 1
                    elif c == ">" and angle_depth > 0:
                        angle_depth -= 1
                pos += 1
            break
        pos += 1
    raise ValueError(f"Unable to locate struct body opener starting at {after_name_pos}")


def split_top_level_commas(segment: str) -> list[str]:
    """Splits struct fields on top-level commas, tracking `()`, `[]`, `{}` and balanced `<>`
    outside brackets while ignoring `<=`, `>=`, `->`, `=>`."""
    parts: list[str] = []
    bracket_depth = 0
    angle_depth = 0
    start = 0
    n = len(segment)
    idx = 0
    while idx < n:
        ch = segment[idx]
        if ch in "([{":
            bracket_depth += 1
        elif ch in ")]}" and bracket_depth > 0:
            bracket_depth -= 1
        elif bracket_depth == 0:
            if idx + 1 < n and segment[idx : idx + 2] in ("->", "=>", "<=", ">="):
                idx += 2
                continue
            if ch == "<":
                angle_depth += 1
            elif ch == ">" and angle_depth > 0:
                angle_depth -= 1
            elif ch == "," and angle_depth == 0:
                parts.append(segment[start:idx])
                start = idx + 1
        idx += 1
    parts.append(segment[start:])
    return parts


def find_outer_attrs_start(clean_code: str, item_start: int) -> int:
    """Returns the start offset of contiguous `#[...]` outer attributes preceding `item_start`."""
    pos = item_start
    earliest = item_start
    while True:
        scan = pos
        while scan > 0 and clean_code[scan - 1].isspace():
            scan -= 1
        if scan == 0 or clean_code[scan - 1] != "]":
            break
        depth = 0
        idx = scan - 1
        while idx >= 0:
            if clean_code[idx] == "]":
                depth += 1
            elif clean_code[idx] == "[":
                depth -= 1
                if depth == 0:
                    break
            idx -= 1
        if idx <= 0:
            break
        hash_pos = idx - 1
        while hash_pos >= 0 and clean_code[hash_pos].isspace():
            hash_pos -= 1
        if hash_pos < 0 or clean_code[hash_pos] != "#":
            break
        earliest = hash_pos
        pos = hash_pos
    return earliest


def parse_preceding_outer_attrs(clean_code: str, item_start: int) -> str:
    start = find_outer_attrs_start(clean_code, item_start)
    return clean_code[start:item_start]


def strip_cfg_test_items(clean_code: str) -> str:
    """Blanks out `#[cfg(test)]` items INCLUDING any preceding outer attributes and balanced bodies."""
    buf = list(clean_code)
    n = len(clean_code)
    for m in CFG_TEST_RE.finditer(clean_code):
        if buf[m.start()] == " ":
            continue
        attr_start = find_outer_attrs_start(clean_code, m.start())
        j = m.end()
        while True:
            while j < n and clean_code[j].isspace():
                j += 1
            if j < n and clean_code[j] == "#":
                br = j + 1
                while br < n and clean_code[br].isspace():
                    br += 1
                if br < n and clean_code[br] == "[":
                    j = find_matching_delim(clean_code, br, "[", "]") + 1
                    continue
            break
        # Advance to top-level `;` or `{ ... }` skipping balanced `(...)` and `[...]`.
        k = j
        paren_depth = 0
        while k < n:
            c = clean_code[k]
            if c in "([":
                paren_depth += 1
            elif c in ")]" and paren_depth > 0:
                paren_depth -= 1
            elif paren_depth == 0 and c in ";{":
                break
            k += 1
        if k < n:
            end = k + 1 if clean_code[k] == ";" else find_matching_delim(clean_code, k, "{", "}") + 1
            for idx in range(attr_start, end):
                if buf[idx] != "\n":
                    buf[idx] = " "
    return "".join(buf)


def has_derive_zeroize_on_drop(attrs: str) -> bool:
    for m in ATTR_OPEN_RE.finditer(attrs):
        end = find_matching_delim(attrs, m.end() - 1, "[", "]")
        inner = attrs[m.end() : end]
        dm = re.match(r"\s*derive\s*\((.*)\)\s*\Z", inner, flags=re.S)
        if dm and re.search(r"(?:^|::|\b)ZeroizeOnDrop\b", dm.group(1)):
            return True
    return False


def parse_frb_flags(attrs: str) -> tuple[bool, bool]:
    is_ignored = False
    is_opaque = False
    for m in ATTR_OPEN_RE.finditer(attrs):
        end = find_matching_delim(attrs, m.end() - 1, "[", "]")
        inner = attrs[m.end() : end]
        fm = re.match(r"\s*(?:flutter_rust_bridge\s*::\s*)?frb\s*\((.*)\)\s*\Z", inner, flags=re.S)
        if fm:
            args = fm.group(1)
            if re.search(r"\bignore\b", args):
                is_ignored = True
            if re.search(r"\bopaque\b", args):
                is_opaque = True
    return is_ignored, is_opaque


def has_zeroize_skip(field_decl: str) -> bool:
    for m in ATTR_OPEN_RE.finditer(field_decl):
        end = find_matching_delim(field_decl, m.end() - 1, "[", "]")
        inner = field_decl[m.end() : end]
        if re.match(r"\s*zeroize\s*\(\s*skip\b", inner, flags=re.S):
            return True
    return False


def strip_leading_attrs(decl: str) -> str:
    pos = 0
    n = len(decl)
    while True:
        while pos < n and decl[pos].isspace():
            pos += 1
        if pos < n and decl[pos] == "#":
            br = pos + 1
            while br < n and decl[br].isspace():
                br += 1
            if br < n and decl[br] == "[":
                pos = find_matching_delim(decl, br, "[", "]") + 1
                continue
        break
    return decl[pos:].strip()


@dataclass
class FieldSpec:
    access_candidates: list[str]  # e.g. ["r#type"] or ["foo", "r#foo"]
    skip_zeroize: bool
    large_int_array_len: int | None = None


@dataclass
class ZeroizeStructSpec:
    struct_ident: str
    bare_name: str
    candidate_paths: list[str]
    fields: list[FieldSpec]
    is_ignored: bool
    is_opaque: bool


def module_paths_for_file(rs_file: Path, api_root: Path, reexported_parents: set[tuple[str, str]]) -> list[str]:
    rel = rs_file.relative_to(api_root.parent)
    parts = list(rel.with_suffix("").parts)
    if parts[-1] == "mod":
        parts = parts[:-1]
    canonical = "crate::" + "::".join(parts)
    paths = [canonical]
    if len(parts) >= 2:
        parent_mod = "crate::" + "::".join(parts[:-1])
        leaf_mod = parts[-1]
        if (parent_mod, leaf_mod) in reexported_parents:
            paths.append(parent_mod)
    return paths


def discover_reexports(api_root: Path) -> set[tuple[str, str]]:
    reexports: set[tuple[str, str]] = set()
    for rs_file in sorted(api_root.rglob("*.rs")):
        clean = blank_comments_and_literals(rs_file.read_text(encoding="utf-8"))
        rel = rs_file.relative_to(api_root.parent)
        parts = list(rel.with_suffix("").parts)
        if parts[-1] == "mod":
            parts = parts[:-1]
        mod_path = "crate::" + "::".join(parts)
        for m in PUB_USE_GLOB_RE.finditer(clean):
            reexports.add((mod_path, m.group(1)))
    return reexports


def parse_field_type_array_len(type_str: str) -> int | None:
    m = LARGE_INT_ARRAY_RE.match(type_str.strip())
    if m:
        arr_len = int(m.group(1))
        if arr_len > 32:
            return arr_len
    return None


def scan_module_scope_for_structs(
    clean: str,
    scope_start: int,
    scope_end: int,
    mod_prefixes: list[str],
    source_label: str,
    out_specs: list[ZeroizeStructSpec],
) -> None:
    """Scans a single module brace scope (recursing into inline `pub mod name { ... }` blocks)."""
    # First collect inline `pub mod <name> { ... }` spans at top-level of this scope so we don't
    # double-process structs inside inline submodules under the outer module prefix.
    inline_mod_spans: list[tuple[int, int, str]] = []
    pos = scope_start
    while pos < scope_end:
        ch = clean[pos]
        if ch == "{":
            pos = find_matching_delim(clean, pos, "{", "}") + 1
            continue
        m_mod = PUB_MOD_INLINE_RE.match(clean, pos, scope_end)
        if m_mod and (pos == 0 or not (clean[pos - 1].isalnum() or clean[pos - 1] == "_")):
            sub_ident, _ = normalize_rust_ident(m_mod.group(1))
            brace_open = m_mod.end() - 1
            brace_close = find_matching_delim(clean, brace_open, "{", "}")
            inline_mod_spans.append((m_mod.start(), brace_close + 1, sub_ident))
            pos = brace_close + 1
            continue
        pos += 1

    def inside_inline_mod(offset: int) -> bool:
        return any(ms <= offset < me for ms, me, _ in inline_mod_spans)

    for m in PUB_STRUCT_RE.finditer(clean, scope_start, scope_end):
        if inside_inline_mod(m.start()):
            continue
        struct_ident, bare_name = normalize_rust_ident(m.group(1))
        attrs = parse_preceding_outer_attrs(clean, m.start())
        if not has_derive_zeroize_on_drop(attrs):
            continue
        is_ignored, is_opaque = parse_frb_flags(attrs)

        opener = find_struct_body_opener(clean, m.end())
        fields: list[FieldSpec] = []
        if clean[opener] == "{":
            body_end = find_matching_delim(clean, opener, "{", "}")
            body = clean[opener + 1 : body_end]
            for entry in split_top_level_commas(body):
                if not entry.strip():
                    continue
                skip_z = has_zeroize_skip(entry)
                rem = strip_leading_attrs(entry)
                fm = re.match(
                    r"(?:pub(?:\s*\([^)]*\))?\s+)?((?:r#)?[A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.*)\Z",
                    rem,
                    flags=re.S,
                )
                if not fm:
                    raise RuntimeError(
                        f"Error: Unable to parse field in ZeroizeOnDrop struct {struct_ident} ({source_label})"
                    )
                raw_field = fm.group(1)
                field_ty = fm.group(2).strip()
                norm_field, bare_field = normalize_rust_ident(raw_field)
                access_candidates = [norm_field]
                if raw_field not in access_candidates:
                    access_candidates.append(raw_field)
                if bare_field not in RUST_KEYWORDS and bare_field not in access_candidates:
                    access_candidates.append(bare_field)
                fields.append(
                    FieldSpec(
                        access_candidates=access_candidates,
                        skip_zeroize=skip_z,
                        large_int_array_len=parse_field_type_array_len(field_ty),
                    )
                )
        elif clean[opener] == "(":
            body_end = find_matching_delim(clean, opener, "(", ")")
            body = clean[opener + 1 : body_end]
            idx = 0
            for entry in split_top_level_commas(body):
                if not entry.strip():
                    continue
                skip_z = has_zeroize_skip(entry)
                rem = strip_leading_attrs(entry)
                ty_part = re.sub(r"^(?:pub(?:\s*\([^)]*\))?\s+)?", "", rem, count=1).strip()
                fields.append(
                    FieldSpec(
                        access_candidates=[str(idx)],
                        skip_zeroize=skip_z,
                        large_int_array_len=parse_field_type_array_len(ty_part),
                    )
                )
                idx += 1

        candidates = [f"{prefix}::{struct_ident}" for prefix in mod_prefixes]
        candidates.append(struct_ident)
        out_specs.append(
            ZeroizeStructSpec(
                struct_ident=struct_ident,
                bare_name=bare_name,
                candidate_paths=candidates,
                fields=fields,
                is_ignored=is_ignored,
                is_opaque=is_opaque,
            )
        )

    for mod_start, mod_end, sub_ident in inline_mod_spans:
        sub_prefixes = [f"{p}::{sub_ident}" for p in mod_prefixes]
        scan_module_scope_for_structs(
            clean,
            clean.index("{", mod_start) + 1,
            mod_end - 1,
            sub_prefixes,
            source_label,
            out_specs,
        )


def discover_zeroize_structs(api_root: Path) -> list[ZeroizeStructSpec]:
    reexports = discover_reexports(api_root)
    specs: list[ZeroizeStructSpec] = []
    for rs_file in sorted(api_root.rglob("*.rs")):
        if "tests" in rs_file.parts or rs_file.stem == "tests" or rs_file.stem.endswith(("_test", "_tests")):
            continue
        raw = rs_file.read_text(encoding="utf-8")
        clean = strip_cfg_test_items(blank_comments_and_literals(raw))
        mod_prefixes = module_paths_for_file(rs_file, api_root, reexports)
        scan_module_scope_for_structs(clean, 0, len(clean), mod_prefixes, str(rs_file), specs)
    return specs


def field_replacement_expr(fname: str, fspec: FieldSpec) -> str:
    if fspec.skip_zeroize:
        return f"self.{fname}.clone()"
    if fspec.large_int_array_len is not None:
        return f"std::mem::replace(&mut self.{fname}, [0; {fspec.large_int_array_len}])"
    return f"std::mem::take(&mut self.{fname})"


def rewrite_impl_block(
    src: str,
    trait_pattern: str,
    candidate_paths: list[str],
    fn_name: str,
    fields: list[FieldSpec],
    struct_name: str,
) -> tuple[str, bool]:
    matched_match = None
    for ty in candidate_paths:
        pat = re.compile(rf"impl\s+{trait_pattern}\s+for\s+{re.escape(ty)}\s*\{{")
        m = pat.search(src)
        if m:
            matched_match = m
            break
    if matched_match is None:
        return src, False

    open_brace = matched_match.end() - 1
    clean_slice = blank_comments_and_literals(src[open_brace:])
    close_brace = open_brace + find_matching_delim(clean_slice, 0, "{", "}")
    block = src[matched_match.start() : close_brace + 1]

    if fields:
        fn_re = re.compile(rf"(\bfn\s+{re.escape(fn_name)}\s*\(\s*)(?:mut\s+)?self\b")
        block, fn_subs = fn_re.subn(r"\1mut self", block, count=1)
        if fn_subs != 1:
            raise RuntimeError(
                f"Error: Expected `fn {fn_name}(self...)` in `{trait_pattern}` impl for {struct_name}"
            )

    for fspec in fields:
        # Check idempotency across candidate field spellings first.
        if any(re.search(re.escape(field_replacement_expr(cand, fspec)), block) for cand in fspec.access_candidates):
            continue
        total_subs = 0
        for cand in fspec.access_candidates:
            replacement = field_replacement_expr(cand, fspec)
            field_re = re.compile(rf"(?<!&mut\s)(?<![A-Za-z0-9_#])self\.{re.escape(cand)}(?![A-Za-z0-9_])(?!\s*\()")
            block, subs = field_re.subn(replacement, block)
            if subs > 0:
                total_subs = subs
                break
        if total_subs != 1:
            raise RuntimeError(
                f"Error: Expected exactly 1 `self.{fspec.access_candidates[0]}` move in `{fn_name}` "
                f"for ZeroizeOnDrop struct {struct_name}, found {total_subs}"
            )

    updated = src[: matched_match.start()] + block + src[close_brace + 1 :]
    return updated, True


def apply_zeroize_rewrites(src: str, specs: list[ZeroizeStructSpec]) -> tuple[str, list[str]]:
    patched_names: list[str] = []
    for spec in specs:
        if spec.is_ignored:
            continue
        auto_opaque = bool(
            re.search(
                rf"\bRustAutoOpaqueInner<\s*(?:[A-Za-z0-9_:]+\s*::\s*)*{re.escape(spec.struct_ident)}\s*>",
                src,
            )
        )
        if spec.is_opaque or auto_opaque:
            for ty in spec.candidate_paths:
                if re.search(rf"impl\s+flutter_rust_bridge::IntoDart\s+for\s+{re.escape(ty)}\s*\{{", src):
                    raise RuntimeError(
                        f"Error: Opaque ZeroizeOnDrop struct {spec.struct_ident} unexpectedly has non-opaque IntoDart impl"
                    )
            continue

        src, matched_dco = rewrite_impl_block(
            src,
            r"flutter_rust_bridge::IntoDart",
            spec.candidate_paths,
            "into_dart",
            spec.fields,
            spec.struct_ident,
        )
        src, matched_sse = rewrite_impl_block(
            src,
            r"SseEncode",
            spec.candidate_paths,
            "sse_encode",
            spec.fields,
            spec.struct_ident,
        )
        if matched_dco != matched_sse:
            raise RuntimeError(
                f"Error: Mismatched IntoDart ({matched_dco}) vs SseEncode ({matched_sse}) impls "
                f"for ZeroizeOnDrop struct {spec.struct_ident}"
            )
        if not matched_dco:
            # Check only module-qualified or `impl ... for` references so raw keyword names like `r#type`
            # never collide with Rust's `type` keyword.
            ref_pats = [re.escape(p) for p in spec.candidate_paths if "::" in p]
            ref_pats.append(rf"impl\b[^{{]*\bfor\s+{re.escape(spec.struct_ident)}\b")
            if any(re.search(rp, src) for rp in ref_pats):
                raise RuntimeError(
                    f"Error: ZeroizeOnDrop struct {spec.struct_ident} is referenced in frb_generated.rs "
                    f"but matched neither {spec.candidate_paths}"
                )
            continue
        patched_names.append(spec.struct_ident)

    if not patched_names:
        raise RuntimeError("Error: Schema-free ZeroizeOnDrop pass matched 0 FFI structs in rust/src/frb_generated.rs")
    return src, patched_names


FRB_TRAIT_IGNORE_PREFIX = (
    "// These function are ignored because they are on traits that is not defined "
    "in current crate (put an empty `#[frb]` on it to unignore): "
)
BACKTICK_IDENT_RE = re.compile(r"^`[^`]+`$")


def normalize_frb_trait_ignore_comments(dart_src: str) -> str:
    """Deduplicates and sorts backticked trait-method names in FRB ignore comments."""
    out: list[str] = []
    for line in dart_src.splitlines(keepends=True):
        if line.startswith(FRB_TRAIT_IGNORE_PREFIX):
            if line.endswith("\r\n"):
                body, eol = line[:-2], "\r\n"
            elif line.endswith("\n"):
                body, eol = line[:-1], "\n"
            else:
                body, eol = line, ""
            raw_items = [item.strip() for item in body[len(FRB_TRAIT_IGNORE_PREFIX) :].split(",")]
            if raw_items and all(BACKTICK_IDENT_RE.match(item) for item in raw_items):
                deduped = sorted(set(raw_items))
                out.append(f"{FRB_TRAIT_IGNORE_PREFIX}{', '.join(deduped)}{eol}")
                continue
        out.append(line)
    return "".join(out)


def run_self_tests() -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        api_dir = Path(tmp) / "src" / "api"
        (api_dir / "sub").mkdir(parents=True)
        (api_dir / "mod.rs").write_text("pub mod sub;\npub use sub::*;\n", encoding="utf-8")
        (api_dir / "sub" / "mod.rs").write_text(
            '''
            // #[derive(ZeroizeOnDrop)] pub struct CommentGhost { pub secret: String }
            const RAW: &str = r#"#[derive(ZeroizeOnDrop)] pub struct RawStrGhost { pub a: String }"#;

            #[derive(Zeroize, ZeroizeOnDrop)]
            #[cfg(test)]
            pub struct TestTuple([u8; 32]);

            pub struct PlainDto {
                pub label: String,
            }

            #[derive(
                Clone,
                Zeroize,
                ZeroizeOnDrop,
            )]
            pub struct ComplexSecret<T = Option<Vec<u8>>, const N: usize = 32>
            where
                T: Into<Option<u8>>,
                [u8; N]: Sized,
            {
                #[zeroize(skip)]
                pub kind: CustomKind,
                pub pad: [u8; 1 << 4],
                pub big_key: [u8; 64],
                pub nested_generic: Option<Vec<u8>>,
                pub r#type: String,
                pub r#secret_token: String,
            }

            pub struct AutoOpaqueVault {
                secret: String,
            }
            #[derive(Zeroize, ZeroizeOnDrop)]
            pub struct AutoOpaqueSecret {
                secret: String,
            }

            pub mod nested {
                use zeroize::{Zeroize, ZeroizeOnDrop};
                #[derive(Zeroize, ZeroizeOnDrop)]
                pub struct TupleSecret(pub String, #[zeroize(skip)] pub u32);
            }
            ''',
            encoding="utf-8",
        )

        specs = discover_zeroize_structs(api_dir)
        names = [s.struct_ident for s in specs]
        assert names == ["ComplexSecret", "AutoOpaqueSecret", "TupleSecret"], f"Unexpected specs: {names}"

        fake_frb = '''
pub use crate::api::FLUTTER_RUST_BRIDGE_HANDLER;
type Alias = RustAutoOpaqueInner<crate::api::sub::AutoOpaqueSecret>;

impl flutter_rust_bridge::IntoDart
    for crate::api::ComplexSecret
{
    fn into_dart(self) -> flutter_rust_bridge::for_generated::DartAbi {
        [
            self.kind.into_into_dart().into_dart(),
            self.pad.into_into_dart().into_dart(),
            self.big_key.into_into_dart().into_dart(),
            self.nested_generic.into_into_dart().into_dart(),
            self.r#type.into_into_dart().into_dart(),
            self.secret_token
                .into_into_dart()
                .into_dart(),
        ]
        .into_dart()
    }
}

impl SseEncode for crate::api::ComplexSecret {
    fn sse_encode(self, serializer: &mut SseSerializer) {
        <CustomKind>::sse_encode(self.kind, serializer);
        <[u8; 16]>::sse_encode(self.pad, serializer);
        <[u8; 64]>::sse_encode(self.big_key, serializer);
        <Option<Vec<u8>>>::sse_encode(self.nested_generic, serializer);
        <String>::sse_encode(self.r#type, serializer);
        <String>::sse_encode(
            self.secret_token,
            serializer,
        );
    }
}

impl flutter_rust_bridge::IntoDart for crate::api::sub::nested::TupleSecret {
    fn into_dart(self) -> DartAbi {
        [
            self.0.into_into_dart().into_dart(),
            self.1.into_into_dart().into_dart(),
        ].into_dart()
    }
}

impl SseEncode for crate::api::sub::nested::TupleSecret {
    fn sse_encode(self, serializer: &mut SseSerializer) {
        <String>::sse_encode(self.0, serializer);
        <u32>::sse_encode(self.1, serializer);
    }
}
'''
        patched_once, patched = apply_zeroize_rewrites(fake_frb, specs)
        assert patched == ["ComplexSecret", "TupleSecret"], f"Unexpected patched list: {patched}"
        assert "self.kind.clone().into_into_dart()" in patched_once
        assert "std::mem::take(&mut self.pad).into_into_dart()" in patched_once
        assert "std::mem::replace(&mut self.big_key, [0; 64]).into_into_dart()" in patched_once
        assert "std::mem::take(&mut self.r#type).into_into_dart()" in patched_once
        assert "std::mem::take(&mut self.secret_token)\n                .into_into_dart()" in patched_once
        assert "<String>::sse_encode(std::mem::take(&mut self.0), serializer);" in patched_once
        assert "<u32>::sse_encode(self.1.clone(), serializer);" in patched_once

        # Verify strict idempotency on second pass.
        patched_twice, _ = apply_zeroize_rewrites(patched_once, specs)
        assert patched_twice == patched_once, "Second pass was not idempotent!"

        # Verify fail-closed rejection when SseEncode is missing for a referenced struct.
        broken_frb = fake_frb.replace("impl SseEncode for crate::api::ComplexSecret", "impl OtherTrait for crate::api::ComplexSecret")
        try:
            apply_zeroize_rewrites(broken_frb, specs)
            raise AssertionError("Expected RuntimeError on missing SseEncode impl")
        except RuntimeError:
            pass

    # Verify cross-rustc normalization of FRB ignored trait-method comments (dedup + sort + idempotency).
    raw_dart = (
        "// Header comment\n"
        f"{FRB_TRAIT_IGNORE_PREFIX}`zeroize`, `assert_fields_are_eq`, `clone`, `assert_fields_are_eq`, `fmt`, `clone`\n"
        "// Other line: `b`, `a`, `b`\n"
        f"{FRB_TRAIT_IGNORE_PREFIX}`from`, `from`, `drop`"
    )
    expected_dart = (
        "// Header comment\n"
        f"{FRB_TRAIT_IGNORE_PREFIX}`assert_fields_are_eq`, `clone`, `fmt`, `zeroize`\n"
        "// Other line: `b`, `a`, `b`\n"
        f"{FRB_TRAIT_IGNORE_PREFIX}`drop`, `from`"
    )
    norm_once = normalize_frb_trait_ignore_comments(raw_dart)
    assert norm_once == expected_dart, f"Unexpected normalized Dart comment:\n{norm_once}"
    assert normalize_frb_trait_ignore_comments(norm_once) == norm_once, (
        "normalize_frb_trait_ignore_comments was not idempotent!"
    )

    print("generate_frb.sh --self-test passed all parser and rewriter invariants.")


if MODE == "--self-test":
    run_self_tests()
    sys.exit(0)

try:
    frb_path = Path("rust/src/frb_generated.rs")
    src = frb_path.read_text(encoding="utf-8")

    # 1. Verify native FRB handler discovery (`pub static FLUTTER_RUST_BRIDGE_HANDLER` in `rust/src/api/mod.rs`)
    #    emitted `pub use crate::api::FLUTTER_RUST_BRIDGE_HANDLER;` directly without fallback macro output.
    default_handler = "flutter_rust_bridge::frb_generated_default_handler!();"
    custom_handler = "pub use crate::api::FLUTTER_RUST_BRIDGE_HANDLER;"
    if default_handler in src or custom_handler not in src:
        sys.exit(
            "Error: Native FLUTTER_RUST_BRIDGE_HANDLER discovery failed in rust/src/frb_generated.rs "
            "(expected `pub use crate::api::FLUTTER_RUST_BRIDGE_HANDLER;` without `frb_generated_default_handler!()`)."
        )

    # 2. Schema-free `ZeroizeOnDrop` pass.
    specs = discover_zeroize_structs(Path("rust/src/api"))
    src, patched_names = apply_zeroize_rewrites(src, specs)
    frb_path.write_text(src, encoding="utf-8")

    # 3. Auto-discover `lib/src/rust/api/client/*.dart` submodules generated by FRB and emit
    #    deterministic `lib/src/rust/api/client.dart` barrel exports.
    dart_client_dir = Path("lib/src/rust/api/client")
    if not dart_client_dir.is_dir():
        sys.exit("Error: Expected generated directory lib/src/rust/api/client/ not found")

    client_dart_files = sorted(p.name for p in dart_client_dir.glob("*.dart"))
    if not client_dart_files:
        sys.exit("Error: No Dart module files discovered in lib/src/rust/api/client/")

    lib_dart_path = Path("lib/src/rust/lib.dart")
    u8_arrays: list[str] = []
    if lib_dart_path.exists():
        u8_arrays = sorted(
            set(re.findall(r"^class\s+(U8Array\d+)\b", lib_dart_path.read_text(encoding="utf-8"), flags=re.M))
        )

    barrel_lines = [
        "// Barrel export keeping `package:s3nomi_app/src/rust/api/client.dart` aligned with",
        "// FRB 2.13's modular `api/client/*.dart` output.",
        "",
    ]
    if u8_arrays:
        barrel_lines.append(f"export '../lib.dart' show {', '.join(u8_arrays)};")
    if Path("lib/src/rust/errors.dart").exists():
        barrel_lines.append("export '../errors.dart';")
    for fname in client_dart_files:
        barrel_lines.append(f"export 'client/{fname}';")
    expected_barrel = "\n".join(barrel_lines) + "\n"

    client_barrel = Path("lib/src/rust/api/client.dart")
    if not client_barrel.exists() or client_barrel.read_text(encoding="utf-8") != expected_barrel:
        client_barrel.write_text(expected_barrel, encoding="utf-8")

    # 4. Normalize FRB's ignored trait-method comments across `lib/src/rust/**/*.dart` so
    #    rustc version differences in `#[derive(Eq)]` expansion (`assert_fields_are_eq` counts)
    #    never cause cross-compiler drift.
    normalized_dart_count = 0
    for dart_file in sorted(Path("lib/src/rust").rglob("*.dart")):
        dart_src = dart_file.read_text(encoding="utf-8")
        dart_norm = normalize_frb_trait_ignore_comments(dart_src)
        if dart_norm != dart_src:
            dart_file.write_text(dart_norm, encoding="utf-8")
            normalized_dart_count += 1

    print(
        f"Verified native FRB handler, ZeroizeOnDrop std::mem::take rewrites ({', '.join(patched_names)}), "
        f"{len(client_dart_files)} client barrel exports, and normalized {normalized_dart_count} Dart trait-ignore comment files."
    )
except RuntimeError as exc:
    sys.exit(str(exc))
PY
}

if [[ "${1:-}" == "--self-test" ]]; then
  run_python_postprocess "--self-test"
  exit 0
fi

# Clean existing `lib/src/rust/api/client/*.dart` before codegen so removed or privatized
# Rust submodules never linger on disk or in the generated `client.dart` barrel.
rm -f lib/src/rust/api/client/*.dart

flutter_rust_bridge_codegen generate "$@"

run_python_postprocess "--post-codegen"
