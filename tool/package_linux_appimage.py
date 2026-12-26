#!/usr/bin/env python3
"""Build a self-contained Linux Type-2 .AppImage for s3nomi.

Uses `mksquashfs` (zstd, -noI -noF -noX -no-fragments -root-owned) when
available on PATH, and falls back to a built-in spec-compliant SquashFS 4.0
zstd writer calling `/usr/bin/zstd` so packaging also works locally without
`squashfs-tools`.
"""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
from typing import Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
RUNTIME_SRC = REPO_ROOT / "linux/appimage/appimage_runtime.cc"
META_SENTINEL = b"S3AI2META_V1\x53\x33\x4e\x02"

SQUASHFS_MAGIC = 0x73717368
SQUASHFS_MAJOR = 4
SQUASHFS_MINOR = 0
SQUASHFS_BLOCK_SIZE = 131072
SQUASHFS_BLOCK_LOG = 17
SQUASHFS_COMP_ZSTD = 6
SQUASHFS_INVALID_FRAG = 0xFFFFFFFF
SQUASHFS_INVALID_XATTR = 0xFFFFFFFFFFFFFFFF
SQUASHFS_INVALID_BLK = 0xFFFFFFFFFFFFFFFF

# Superblock flags: NOI | NOD | NOF | NO_FRAG | NOX | NO_XATTR | NOID
SQUASHFS_FLAGS = 0x0001 | 0x0002 | 0x0008 | 0x0010 | 0x0100 | 0x0200 | 0x0800

SQUASHFS_DIR_TYPE = 1
SQUASHFS_FILE_TYPE = 2
SQUASHFS_SYMLINK_TYPE = 3
SQUASHFS_LDIR_TYPE = 8
SQUASHFS_LREG_TYPE = 9

META_BLOCK_MAX = 8192


def _align_up(value: int, align: int) -> int:
    return (value + align - 1) & ~(align - 1)


def _source_date_epoch() -> int:
    raw = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if raw.isdigit():
        return int(raw)
    return 0


def _zstd_compress_chunk(data: bytes) -> bytes:
    """Compress raw bytes with zstd CLI (deterministic single-frame output)."""
    proc = subprocess.run(
        ["zstd", "-q", "-3", "--no-check", "-c"],
        input=data,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )
    return proc.stdout


def _pack_metadata_blocks(raw: bytes) -> bytes:
    """Split raw metadata bytes into uncompressed 8 KiB SquashFS metadata blocks."""
    out = bytearray()
    if not raw:
        return bytes(out)
    for offset in range(0, len(raw), META_BLOCK_MAX):
        chunk = raw[offset : offset + META_BLOCK_MAX]
        header = 0x8000 | len(chunk)
        out += struct.pack("<H", header)
        out += chunk
    return bytes(out)


def _build_squashfs_fallback(appdir: Path, output_img: Path, mtime: int) -> None:
    """Write a spec-compliant SquashFS 4.0 (-comp zstd, no fragments, root-owned) image."""
    # Collect tree bottom-up so child inodes are assigned before parent directory tables.
    data_blob = bytearray()
    data_start = 96

    inode_table_raw = bytearray()
    dir_table_raw = bytearray()

    inode_num = 1
    inode_refs: Dict[Path, Tuple[int, int, int, int]] = {}
    # path -> (inode_type, inode_number, meta_block_offset, meta_byte_offset)

    def append_inode(payload: bytes) -> Tuple[int, int]:
        pos = len(inode_table_raw)
        blk_idx = pos // META_BLOCK_MAX
        blk_byte_off = pos % META_BLOCK_MAX
        inode_table_raw.extend(payload)
        return blk_idx * (META_BLOCK_MAX + 2), blk_byte_off

    def append_dir_data(payload: bytes) -> Tuple[int, int]:
        pos = len(dir_table_raw)
        blk_idx = pos // META_BLOCK_MAX
        blk_byte_off = pos % META_BLOCK_MAX
        dir_table_raw.extend(payload)
        return blk_idx * (META_BLOCK_MAX + 2), blk_byte_off

    # Build directory tree structure sorted strictly by UTF-8 name bytes.
    children_map: Dict[Path, List[Path]] = {}
    for root, dirs, files in os.walk(appdir, followlinks=False):
        root_p = Path(root)
        names = sorted(dirs + files, key=lambda n: n.encode("utf-8"))
        children_map[root_p] = [root_p / n for n in names]

    def process_node(path: Path, parent_ino: int) -> Tuple[int, int, int, int]:
        nonlocal inode_num
        st = os.lstat(path)
        my_ino = inode_num
        inode_num += 1

        if os.path.isdir(path) and not os.path.islink(path):
            child_entries = []
            dir_count_nlink = 2
            for child in children_map.get(path, []):
                c_type, c_ino, c_blk, c_off = process_node(child, my_ino)
                if c_type in (SQUASHFS_DIR_TYPE, SQUASHFS_LDIR_TYPE):
                    dir_count_nlink += 1
                child_entries.append((child.name.encode("utf-8"), c_type, c_ino, c_blk, c_off))

            # Group entries by inode metadata block (max 256 per header).
            dir_bytes = bytearray()
            idx = 0
            while idx < len(child_entries):
                blk_off = child_entries[idx][3]
                base_ino = child_entries[idx][2]
                group = []
                while idx < len(child_entries) and len(group) < 256:
                    name_b, c_type, c_ino, c_blk, c_off = child_entries[idx]
                    ino_delta = c_ino - base_ino
                    if c_blk != blk_off or ino_delta < -32768 or ino_delta > 32767:
                        break
                    group.append((name_b, c_type, ino_delta, c_off))
                    idx += 1
                dir_bytes += struct.pack("<III", len(group) - 1, blk_off, base_ino)
                for name_b, c_type, ino_delta, c_off in group:
                    dir_bytes += struct.pack("<HhHH", c_off, ino_delta, c_type, len(name_b) - 1)
                    dir_bytes += name_b

            d_blk, d_off = append_dir_data(bytes(dir_bytes))
            mode = 0o755
            dir_file_size = len(dir_bytes) + 3
            if dir_file_size <= 0xFFFF:
                raw_inode = struct.pack(
                    "<HHHHIIIIHHI",
                    SQUASHFS_DIR_TYPE,
                    mode,
                    0,
                    0,
                    mtime,
                    my_ino,
                    d_blk,
                    dir_count_nlink,
                    dir_file_size,
                    d_off,
                    parent_ino,
                )
            elif dir_file_size <= 0xFFFFFFFF:
                raw_inode = struct.pack(
                    "<HHHHIIIIIIHHI",
                    SQUASHFS_LDIR_TYPE,
                    mode,
                    0,
                    0,
                    mtime,
                    my_ino,
                    dir_count_nlink,
                    dir_file_size,
                    d_blk,
                    parent_ino,
                    0,
                    d_off,
                    0xFFFFFFFF,
                )
            else:
                raise ValueError(f"Directory metadata exceeds SquashFS 32-bit limit: {path}")
            i_blk, i_off = append_inode(raw_inode)
            ref = (SQUASHFS_DIR_TYPE, my_ino, i_blk, i_off)
            inode_refs[path] = ref
            return ref

        if os.path.islink(path):
            target = os.readlink(path).encode("utf-8")
            raw_inode = struct.pack(
                "<HHHHIIII",
                SQUASHFS_SYMLINK_TYPE,
                0o777,
                0,
                0,
                mtime,
                my_ino,
                1,
                len(target),
            ) + target
            i_blk, i_off = append_inode(raw_inode)
            ref = (SQUASHFS_SYMLINK_TYPE, my_ino, i_blk, i_off)
            inode_refs[path] = ref
            return ref

        # Regular file
        raw_bytes = path.read_bytes()
        file_size = len(raw_bytes)
        is_exec = (st.st_mode & 0o100) != 0
        mode = 0o755 if is_exec else 0o644
        blocks_start = data_start + len(data_blob)
        block_sizes: List[int] = []
        for off in range(0, file_size, SQUASHFS_BLOCK_SIZE):
            chunk = raw_bytes[off : off + SQUASHFS_BLOCK_SIZE]
            comp = _zstd_compress_chunk(chunk)
            if len(comp) < len(chunk):
                data_blob.extend(comp)
                block_sizes.append(len(comp))
            else:
                data_blob.extend(chunk)
                block_sizes.append(0x01000000 | len(chunk))

        sizes_bytes = struct.pack(f"<{len(block_sizes)}I", *block_sizes) if block_sizes else b""
        if blocks_start <= 0xFFFFFFFF and file_size <= 0xFFFFFFFF:
            raw_inode = (
                struct.pack(
                    "<HHHHIIIIII",
                    SQUASHFS_FILE_TYPE,
                    mode,
                    0,
                    0,
                    mtime,
                    my_ino,
                    blocks_start,
                    SQUASHFS_INVALID_FRAG,
                    0,
                    file_size,
                )
                + sizes_bytes
            )
        else:
            raw_inode = (
                struct.pack(
                    "<HHHHIIQQQIIII",
                    SQUASHFS_LREG_TYPE,
                    mode,
                    0,
                    0,
                    mtime,
                    my_ino,
                    blocks_start,
                    file_size,
                    0,
                    1,
                    SQUASHFS_INVALID_FRAG,
                    0,
                    0xFFFFFFFF,
                )
                + sizes_bytes
            )
        i_blk, i_off = append_inode(raw_inode)
        ref = (SQUASHFS_FILE_TYPE, my_ino, i_blk, i_off)
        inode_refs[path] = ref
        return ref

    _, _, root_blk, root_off = process_node(appdir, 1)
    total_inodes = inode_num - 1
    root_inode_ref = (root_blk << 16) | root_off

    inode_table_packed = _pack_metadata_blocks(bytes(inode_table_raw))
    dir_table_packed = _pack_metadata_blocks(bytes(dir_table_raw))
    id_block_packed = _pack_metadata_blocks(struct.pack("<I", 0))

    inode_table_start = data_start + len(data_blob)
    dir_table_start = inode_table_start + len(inode_table_packed)
    id_block_start = dir_table_start + len(dir_table_packed)
    id_table_start = id_block_start + len(id_block_packed)
    id_table_index = struct.pack("<Q", id_block_start)
    bytes_used = id_table_start + len(id_table_index)

    superblock = struct.pack(
        "<IIIIIHHHHHHQQQQQQQQ",
        SQUASHFS_MAGIC,
        total_inodes,
        mtime,
        SQUASHFS_BLOCK_SIZE,
        0,
        SQUASHFS_COMP_ZSTD,
        SQUASHFS_BLOCK_LOG,
        SQUASHFS_FLAGS,
        1,
        SQUASHFS_MAJOR,
        SQUASHFS_MINOR,
        root_inode_ref,
        bytes_used,
        id_table_start,
        SQUASHFS_INVALID_XATTR,
        inode_table_start,
        dir_table_start,
        SQUASHFS_INVALID_BLK,
        SQUASHFS_INVALID_BLK,
    )
    assert len(superblock) == 96

    image = bytearray()
    image += superblock
    image += data_blob
    image += inode_table_packed
    image += dir_table_packed
    image += id_block_packed
    image += id_table_index
    assert len(image) == bytes_used

    padded_len = _align_up(len(image), 4096)
    if padded_len > len(image):
        image += b"\x00" * (padded_len - len(image))
    output_img.write_bytes(image)


def _build_squashfs(appdir: Path, output_img: Path, mtime: int) -> None:
    mksquashfs = shutil.which("mksquashfs")
    if mksquashfs:
        env = os.environ.copy()
        env["SOURCE_DATE_EPOCH"] = str(mtime)
        cmd = [
            mksquashfs,
            str(appdir),
            str(output_img),
            "-comp",
            "zstd",
            "-noI",
            "-noF",
            "-noX",
            "-no-fragments",
            "-root-owned",
            "-noappend",
            "-quiet",
        ]
        subprocess.run(cmd, check=True, env=env)
        return
    if not shutil.which("zstd"):
        raise RuntimeError(
            "Neither mksquashfs nor zstd is installed on PATH; install squashfs-tools or zstd."
        )
    _build_squashfs_fallback(appdir, output_img, mtime)


def _compile_runtime(output_bin: Path) -> None:
    compiler = shutil.which("clang++") or shutil.which("g++")
    if not compiler:
        raise RuntimeError("Neither clang++ nor g++ found on PATH")
    static_zstd = Path("/usr/lib/x86_64-linux-gnu/libzstd.a")
    cmd = [
        compiler,
        "-O2",
        "-std=c++17",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-o",
        str(output_bin),
        str(RUNTIME_SRC),
    ]
    if static_zstd.is_file():
        cmd.append(str(static_zstd))
    else:
        cmd.append("-lzstd")
    subprocess.run(cmd, check=True)


def _normalize_bundle_modes(bundle_dst: Path) -> None:
    for root, dirs, files in os.walk(bundle_dst, followlinks=False):
        root_p = Path(root)
        os.chmod(root_p, 0o755)
        for d in dirs:
            dp = root_p / d
            if not dp.is_symlink():
                os.chmod(dp, 0o755)
        for f in files:
            fp = root_p / f
            if fp.is_symlink():
                continue
            st = os.lstat(fp)
            is_exec = (st.st_mode & 0o100) != 0 or f == "s3nomi_app"
            os.chmod(fp, 0o755 if is_exec else 0o644)


import stat

MAX_DETACHED_LIB_SIG_BYTES = 32 * 1024


def _env_truthy(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "on", "true")


def _verify_bundled_ffi_sig(bundle_root: Path, *, context: str) -> None:
    lib_dir = bundle_root / "lib"
    if lib_dir.is_symlink() or not lib_dir.is_dir():
        raise RuntimeError(
            f"Refusing to package {context}: missing or symlinked lib/ directory at {lib_dir}"
        )
    so_path = lib_dir / "librust_lib_s3nomi_app.so"
    sig_path = lib_dir / "librust_lib_s3nomi_app.so.sig"
    if so_path.is_symlink() or not so_path.exists():
        raise RuntimeError(
            f"Refusing to package {context}: missing or symlinked {so_path}"
        )
    so_stat = os.lstat(so_path)
    if not stat.S_ISREG(so_stat.st_mode) or so_stat.st_size == 0:
        raise RuntimeError(
            f"Refusing to package {context}: {so_path} must be a non-empty regular file"
        )
    if sig_path.is_symlink() or not sig_path.exists():
        raise RuntimeError(
            f"Refusing to package {context}: missing required detached FFI signature {sig_path}"
        )
    sig_stat = os.lstat(sig_path)
    if not stat.S_ISREG(sig_stat.st_mode) or sig_stat.st_size == 0:
        raise RuntimeError(
            f"Refusing to package {context}: {sig_path} must be a non-empty regular file"
        )
    if sig_stat.st_size > MAX_DETACHED_LIB_SIG_BYTES:
        raise RuntimeError(
            f"Refusing to package {context}: {sig_path} exceeds {MAX_DETACHED_LIB_SIG_BYTES} bytes"
        )


def _populate_appdir(bundle_dir: Path, appdir: Path, *, require_ffi_sig: bool = False) -> None:
    if not bundle_dir.is_dir():
        raise FileNotFoundError(f"Bundle directory does not exist: {bundle_dir}")
    app_exe = bundle_dir / "s3nomi_app"
    if not app_exe.is_file():
        raise FileNotFoundError(f"Expected s3nomi_app binary inside {bundle_dir}")
    if require_ffi_sig:
        _verify_bundled_ffi_sig(bundle_dir, context="bundle")

    appdir.mkdir(parents=True, exist_ok=True)
    bundle_dst = appdir / "usr/bundle"
    bundle_dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(bundle_dir, bundle_dst, symlinks=True)
    _normalize_bundle_modes(bundle_dst)
    if require_ffi_sig:
        _verify_bundled_ffi_sig(bundle_dst, context="AppDir/usr/bundle")

    apprun = appdir / "AppRun"
    apprun.write_text(
        """#!/bin/sh
set -eu
SELF_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
APPDIR="${APPDIR:-$SELF_DIR}"
export APPDIR
if [ -w "$APPDIR/usr/bundle" ]; then
  chmod -R go-w "$APPDIR/usr/bundle" 2>/dev/null || true
fi
exec "$APPDIR/usr/bundle/s3nomi_app" "$@"
""",
        encoding="utf-8",
        newline="\n",
    )
    os.chmod(apprun, 0o755)

    desktop_src = REPO_ROOT / "linux/runner/com.s3nomi.app.desktop"
    png_src = REPO_ROOT / "linux/runner/com.s3nomi.app.png"
    svg_src = REPO_ROOT / "linux/runner/com.s3nomi.app.svg"

    shutil.copyfile(desktop_src, appdir / "com.s3nomi.app.desktop")
    os.chmod(appdir / "com.s3nomi.app.desktop", 0o644)
    shutil.copyfile(png_src, appdir / "com.s3nomi.app.png")
    os.chmod(appdir / "com.s3nomi.app.png", 0o644)
    shutil.copyfile(svg_src, appdir / "com.s3nomi.app.svg")
    os.chmod(appdir / "com.s3nomi.app.svg", 0o644)
    shutil.copyfile(png_src, appdir / ".DirIcon")
    os.chmod(appdir / ".DirIcon", 0o644)

    apps_dir = appdir / "usr/share/applications"
    apps_dir.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(desktop_src, apps_dir / "com.s3nomi.app.desktop")
    os.chmod(apps_dir / "com.s3nomi.app.desktop", 0o644)

    icon_512_dir = appdir / "usr/share/icons/hicolor/512x512/apps"
    icon_512_dir.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(png_src, icon_512_dir / "com.s3nomi.app.png")
    os.chmod(icon_512_dir / "com.s3nomi.app.png", 0o644)

    icon_svg_dir = appdir / "usr/share/icons/hicolor/scalable/apps"
    icon_svg_dir.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(svg_src, icon_svg_dir / "com.s3nomi.app.svg")
    os.chmod(icon_svg_dir / "com.s3nomi.app.svg", 0o644)


def package_appimage(bundle_dir: Path, output_path: Path, *, require_ffi_sig: bool = False) -> None:
    mtime = _source_date_epoch()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="s3nomi_appimage_") as tmp_str:
        tmp = Path(tmp_str)
        appdir = tmp / "AppDir"
        sq_img = tmp / "payload.squashfs"
        runtime_bin = tmp / "appimage_runtime"

        _populate_appdir(bundle_dir, appdir, require_ffi_sig=require_ffi_sig)
        _build_squashfs(appdir, sq_img, mtime)
        _compile_runtime(runtime_bin)

        runtime_bytes = bytearray(runtime_bin.read_bytes())
        if runtime_bytes[:4] != b"\x7fELF":
            raise RuntimeError("Compiled runtime is not a valid ELF binary")
        # Stamp Type-2 AppImage ELF magic at e_ident[8..11].
        runtime_bytes[8:11] = b"AI\x02"

        padded_runtime_len = _align_up(len(runtime_bytes), 4096)
        if padded_runtime_len > len(runtime_bytes):
            runtime_bytes += b"\x00" * (padded_runtime_len - len(runtime_bytes))

        sq_bytes = sq_img.read_bytes()
        sq_offset = len(runtime_bytes)
        sq_size = len(sq_bytes)
        sq_sha256 = hashlib.sha256(sq_bytes).digest()

        match_count = runtime_bytes.count(META_SENTINEL)
        if match_count != 1:
            raise RuntimeError(
                f"Expected exactly 1 embedded metadata sentinel in runtime ELF, found {match_count}"
            )
        meta_idx = runtime_bytes.index(META_SENTINEL)
        patched_meta = struct.pack("<16sQQ32s", META_SENTINEL, sq_offset, sq_size, sq_sha256)
        runtime_bytes[meta_idx : meta_idx + len(patched_meta)] = patched_meta

        output_path.write_bytes(bytes(runtime_bytes) + sq_bytes)
        os.chmod(output_path, 0o755)
        print(
            f"Packaged Type-2 AppImage: {output_path} "
            f"(offset={sq_offset}, squashfs_size={sq_size}, sha256={sq_sha256.hex()})"
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="Package s3nomi Linux Type-2 AppImage")
    parser.add_argument(
        "--bundle-dir",
        type=Path,
        required=True,
        help="Path to Flutter release bundle directory (e.g. build/linux/x64/release/bundle)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        required=True,
        help="Output .AppImage file path",
    )
    parser.add_argument(
        "--require-ffi-sig",
        action="store_true",
        help=(
            "Fail closed unless lib/librust_lib_s3nomi_app.so.sig is a non-symlink, "
            "non-empty regular file alongside lib/librust_lib_s3nomi_app.so "
            "(auto-enabled when S3NOMI_OFFICIAL_SIGNED_RELEASE is 1/on/true)"
        ),
    )
    args = parser.parse_args()
    require_ffi_sig = args.require_ffi_sig or _env_truthy("S3NOMI_OFFICIAL_SIGNED_RELEASE")
    package_appimage(
        args.bundle_dir.resolve(),
        args.output.resolve(),
        require_ffi_sig=require_ffi_sig,
    )


if __name__ == "__main__":
    main()
