#!/usr/bin/env python3
"""Generate the cross-platform S3nomi snake icon suite for all 6 platforms.

Matches the canonical website header snake SVG (`s3nomi_site/public/favicon.svg`):
  - viewBox: 0 0 32 32
  - badge:   #065249 (rx=9 rounded square for standard icons; full-bleed opaque
                      square for iOS RGB icons and Web maskable icons)
  - tongue:  M20.8 10.5L22.8 12.3L24.8 12.0M22.8 12.3L23.1 14.3
             stroke="#ff9ec0" stroke-width="1.35" round cap/join
  - body:    M10 21c1.2 1.4 3 2 5.4 2 3 0 4.7-1.1 4.7-2.9
                 0-4.1-9.6-1.9-9.6-7 0-2.5 2.2-4.2 5.4-4.2
                 2 0 3.7.5 4.9 1.6
             stroke="#ffffff" stroke-width="2.4" round cap

Uses analytical rounded-box / capsule signed-distance-field rendering on a
2048x2048 master canvas (using NumPy when available, or deterministic Pillow
2048x2048 supersampled capsule rendering as a pure-Pillow fallback) and
Lanczos downsampling to produce razor-sharp icons from 16x16 to 1024x1024.
"""

from __future__ import annotations

import math
from pathlib import Path
from typing import Iterable, List, Sequence, Tuple

from PIL import Image, ImageDraw

try:
    import numpy as np  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover
    np = None  # type: ignore[assignment]

REPO_ROOT = Path(__file__).resolve().parent.parent

VIEWBOX_SIZE = 32.0
MASTER_SIZE = 2048

BADGE_HEX = "#065249"
BADGE_RGB = (0x06, 0x52, 0x49)
BADGE_RADIUS = 9.0

TONGUE_HEX = "#ff9ec0"
TONGUE_RGB = (0xFF, 0x9E, 0xC0)
TONGUE_STROKE_WIDTH = 1.35

BODY_HEX = "#ffffff"
BODY_RGB = (0xFF, 0xFF, 0xFF)
BODY_STROKE_WIDTH = 2.4

MASKABLE_SNAKE_SCALE = 0.82

Point = Tuple[float, float]
Segment = Tuple[Point, Point]

# Exact SVG path commands for the canonical snake icon.
TONGUE_SVG_D = "M20.8 10.5L22.8 12.3L24.8 12.0M22.8 12.3L23.1 14.3"
BODY_SVG_D = (
    "M10 21c1.2 1.4 3 2 5.4 2 3 0 4.7-1.1 4.7-2.9 "
    "0-4.1-9.6-1.9-9.6-7 0-2.5 2.2-4.2 5.4-4.2 2 0 3.7.5 4.9 1.6"
)

# Android VectorDrawable-safe copy (explicit leading zero on 0.5).
ANDROID_BODY_D = (
    "M10 21c1.2 1.4 3 2 5.4 2 3 0 4.7-1.1 4.7-2.9 "
    "0-4.1-9.6-1.9-9.6-7 0-2.5 2.2-4.2 5.4-4.2 2 0 3.7 0.5 4.9 1.6"
)

TONGUE_SEGMENTS: List[Segment] = [
    ((20.8, 10.5), (22.8, 12.3)),
    ((22.8, 12.3), (24.8, 12.0)),
    ((22.8, 12.3), (23.1, 14.3)),
]

# 5 relative cubic Beziers from M10 21 converted to exact absolute control points.
BODY_CUBICS: List[Tuple[Point, Point, Point, Point]] = [
    ((10.0, 21.0), (11.2, 22.4), (13.0, 23.0), (15.4, 23.0)),
    ((15.4, 23.0), (18.4, 23.0), (20.1, 21.9), (20.1, 20.1)),
    ((20.1, 20.1), (20.1, 16.0), (10.5, 18.2), (10.5, 13.1)),
    ((10.5, 13.1), (10.5, 10.6), (12.7, 8.9), (15.9, 8.9)),
    ((15.9, 8.9), (17.9, 8.9), (19.6, 9.4), (20.8, 10.5)),
]


def _cubic_point(
    p0: Point, p1: Point, p2: Point, p3: Point, t: float
) -> Point:
    mt = 1.0 - t
    mt2 = mt * mt
    t2 = t * t
    a = mt2 * mt
    b = 3.0 * mt2 * t
    c = 3.0 * mt * t2
    d = t2 * t
    return (
        a * p0[0] + b * p1[0] + c * p2[0] + d * p3[0],
        a * p0[1] + b * p1[1] + c * p2[1] + d * p3[1],
    )


def _flatten_cubics(
    cubics: Sequence[Tuple[Point, Point, Point, Point]],
    samples_per_curve: int = 128,
) -> List[Segment]:
    segments: List[Segment] = []
    for p0, p1, p2, p3 in cubics:
        prev = p0
        for i in range(1, samples_per_curve + 1):
            cur = _cubic_point(p0, p1, p2, p3, i / samples_per_curve)
            segments.append((prev, cur))
            prev = cur
    return segments


def _transform_segments(
    segments: Sequence[Segment], scale: float, center: float = 16.0
) -> List[Segment]:
    out: List[Segment] = []
    for (x0, y0), (x1, y1) in segments:
        out.append(
            (
                (center + (x0 - center) * scale, center + (y0 - center) * scale),
                (center + (x1 - center) * scale, center + (y1 - center) * scale),
            )
        )
    return out


def _render_master_sdf_numpy(
    size: int,
    rounded: bool,
    snake_scale: float,
) -> Image.Image:
    """Analytical SDF renderer via NumPy (exact rounded-box + capsule distance)."""
    coords = (np.arange(size, dtype=np.float32) + 0.5) * (VIEWBOX_SIZE / float(size))
    xx, yy = np.meshgrid(coords, coords)
    aa = VIEWBOX_SIZE / float(size)

    def coverage_from_sdf(dist: "np.ndarray") -> "np.ndarray":
        return np.clip(0.5 - dist / aa, 0.0, 1.0)

    def polyline_sdf(segments: Sequence[Segment]) -> "np.ndarray":
        dmin = np.full((size, size), np.float32(1e6), dtype=np.float32)
        for (x0, y0), (x1, y1) in segments:
            # Restrict SDF update to segment bounding box + generous margin.
            margin = 3.0
            min_x = max(0, int(math.floor((min(x0, x1) - margin) * size / VIEWBOX_SIZE)))
            max_x = min(size, int(math.ceil((max(x0, x1) + margin) * size / VIEWBOX_SIZE)))
            min_y = max(0, int(math.floor((min(y0, y1) - margin) * size / VIEWBOX_SIZE)))
            max_y = min(size, int(math.ceil((max(y0, y1) + margin) * size / VIEWBOX_SIZE)))
            if min_x >= max_x or min_y >= max_y:
                continue
            sx = xx[min_y:max_y, min_x:max_x]
            sy = yy[min_y:max_y, min_x:max_x]
            vx = np.float32(x1 - x0)
            vy = np.float32(y1 - y0)
            denom = vx * vx + vy * vy
            if denom <= np.float32(1e-12):
                dist = np.hypot(sx - np.float32(x0), sy - np.float32(y0))
            else:
                t = ((sx - np.float32(x0)) * vx + (sy - np.float32(y0)) * vy) / denom
                t = np.clip(t, np.float32(0.0), np.float32(1.0))
                px = np.float32(x0) + t * vx
                py = np.float32(y0) + t * vy
                dist = np.hypot(sx - px, sy - py)
            sub = dmin[min_y:max_y, min_x:max_x]
            np.minimum(sub, dist, out=sub)
        return dmin

    # Background badge SDF (exact rounded square rx=9 or full-bleed square).
    if rounded:
        half = np.float32(16.0 - BADGE_RADIUS)
        qx = np.abs(xx - np.float32(16.0)) - half
        qy = np.abs(yy - np.float32(16.0)) - half
        ox = np.maximum(qx, np.float32(0.0))
        oy = np.maximum(qy, np.float32(0.0))
        bg_sdf = np.hypot(ox, oy) + np.minimum(np.maximum(qx, qy), np.float32(0.0)) - np.float32(BADGE_RADIUS)
        bg_alpha = coverage_from_sdf(bg_sdf)
    else:
        bg_alpha = np.ones((size, size), dtype=np.float32)

    tongue_segs = _transform_segments(TONGUE_SEGMENTS, snake_scale)
    body_segs = _transform_segments(_flatten_cubics(BODY_CUBICS, 96), snake_scale)

    tongue_r = np.float32((TONGUE_STROKE_WIDTH * snake_scale) * 0.5)
    body_r = np.float32((BODY_STROKE_WIDTH * snake_scale) * 0.5)

    tongue_alpha = coverage_from_sdf(polyline_sdf(tongue_segs) - tongue_r)
    body_alpha = coverage_from_sdf(polyline_sdf(body_segs) - body_r)

    # Porter-Duff source-over compositing:
    # 1. badge (#065249) over transparent (or solid opaque badge)
    # 2. forked tongue (#ff9ec0) over badge
    # 3. snake body (#ffffff) over tongue + badge (matching SVG paint order)
    out = np.zeros((size, size, 4), dtype=np.float32)
    out[..., 0] = BADGE_RGB[0]
    out[..., 1] = BADGE_RGB[1]
    out[..., 2] = BADGE_RGB[2]
    out[..., 3] = bg_alpha

    for fg_rgb, fg_a in ((TONGUE_RGB, tongue_alpha), (BODY_RGB, body_alpha)):
        # Clamp stroke alpha inside the rounded badge boundary.
        a = fg_a * bg_alpha
        inv_a = np.float32(1.0) - a
        out[..., 0] = fg_rgb[0] * a + out[..., 0] * out[..., 3] * inv_a
        out[..., 1] = fg_rgb[1] * a + out[..., 1] * out[..., 3] * inv_a
        out[..., 2] = fg_rgb[2] * a + out[..., 2] * out[..., 3] * inv_a
        out_a = a + out[..., 3] * inv_a
        safe_a = np.where(out_a > np.float32(1e-6), out_a, np.float32(1.0))
        out[..., 0] /= safe_a
        out[..., 1] /= safe_a
        out[..., 2] /= safe_a
        out[..., 3] = out_a

    rgba_u8 = np.clip(np.rint(out * np.array([1.0, 1.0, 1.0, 255.0], dtype=np.float32)), 0, 255).astype(np.uint8)
    img = Image.fromarray(rgba_u8, mode="RGBA")
    return img if rounded else img.convert("RGB")


def _draw_capsule_polyline(
    draw: ImageDraw.ImageDraw,
    segments: Sequence[Segment],
    radius: float,
    scale_px: float,
    fill: int = 255,
) -> None:
    r = radius * scale_px
    for (x0, y0), (x1, y1) in segments:
        px0, py0 = x0 * scale_px, y0 * scale_px
        px1, py1 = x1 * scale_px, y1 * scale_px
        dx, dy = px1 - px0, py1 - py0
        length = math.hypot(dx, dy)
        if length > 1e-9:
            nx, ny = -dy / length * r, dx / length * r
            draw.polygon(
                [
                    (px0 + nx, py0 + ny),
                    (px1 + nx, py1 + ny),
                    (px1 - nx, py1 - ny),
                    (px0 - nx, py0 - ny),
                ],
                fill=fill,
            )
        draw.ellipse((px0 - r, py0 - r, px0 + r, py0 + r), fill=fill)
        draw.ellipse((px1 - r, py1 - r, px1 + r, py1 + r), fill=fill)


def _render_master_pillow(
    size: int,
    rounded: bool,
    snake_scale: float,
) -> Image.Image:
    """Pure-Pillow supersampled capsule renderer fallback."""
    scale_px = size / VIEWBOX_SIZE
    if rounded:
        bg_mask = Image.new("L", (size, size), 0)
        ImageDraw.Draw(bg_mask).rounded_rectangle(
            (0, 0, size - 1, size - 1),
            radius=BADGE_RADIUS * scale_px,
            fill=255,
        )
        canvas = Image.new("RGBA", (size, size), (*BADGE_RGB, 0))
        canvas.putalpha(bg_mask)
    else:
        bg_mask = Image.new("L", (size, size), 255)
        canvas = Image.new("RGBA", (size, size), (*BADGE_RGB, 255))

    tongue_layer = Image.new("L", (size, size), 0)
    _draw_capsule_polyline(
        ImageDraw.Draw(tongue_layer),
        _transform_segments(TONGUE_SEGMENTS, snake_scale),
        (TONGUE_STROKE_WIDTH * snake_scale) * 0.5,
        scale_px,
    )
    body_layer = Image.new("L", (size, size), 0)
    _draw_capsule_polyline(
        ImageDraw.Draw(body_layer),
        _transform_segments(_flatten_cubics(BODY_CUBICS, 128), snake_scale),
        (BODY_STROKE_WIDTH * snake_scale) * 0.5,
        scale_px,
    )

    tongue_rgba = Image.new("RGBA", (size, size), (*TONGUE_RGB, 0))
    tongue_rgba.putalpha(Image.composite(tongue_layer, Image.new("L", (size, size), 0), bg_mask))
    canvas = Image.alpha_composite(canvas, tongue_rgba)

    body_rgba = Image.new("RGBA", (size, size), (*BODY_RGB, 0))
    body_rgba.putalpha(Image.composite(body_layer, Image.new("L", (size, size), 0), bg_mask))
    canvas = Image.alpha_composite(canvas, body_rgba)

    return canvas if rounded else canvas.convert("RGB")


def render_master(rounded: bool = True, snake_scale: float = 1.0) -> Image.Image:
    if np is not None:
        return _render_master_sdf_numpy(MASTER_SIZE, rounded=rounded, snake_scale=snake_scale)
    return _render_master_pillow(MASTER_SIZE, rounded=rounded, snake_scale=snake_scale)


def _save_png(master: Image.Image, size: int, path: Path, rgb_only: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    resized = master.resize((size, size), Image.Resampling.LANCZOS)
    if rgb_only:
        resized = resized.convert("RGB")
    resized.save(path, format="PNG", optimize=True)


def _save_ico(master: Image.Image, sizes: Iterable[int], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    ordered = sorted(set(sizes))
    largest = ordered[-1]
    frames = [master.resize((s, s), Image.Resampling.LANCZOS) for s in ordered]
    base = master.resize((largest, largest), Image.Resampling.LANCZOS)
    base.save(
        path,
        format="ICO",
        sizes=[(s, s) for s in ordered],
        append_images=frames[:-1],
    )


def _write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", newline="\n")


def _generate_svgs() -> None:
    standard_svg = (
        '<svg id="s3nomi-snake-icon" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
        f'<rect class="bg" width="32" height="32" rx="9" fill="{BADGE_HEX}"/>'
        f'<path class="tongue" d="{TONGUE_SVG_D}" fill="none" stroke="{TONGUE_HEX}" '
        f'stroke-width="{TONGUE_STROKE_WIDTH}" stroke-linecap="round" stroke-linejoin="round"/>'
        f'<path class="body" d="{BODY_SVG_D}" fill="none" stroke="{BODY_HEX}" '
        f'stroke-width="{BODY_STROKE_WIDTH}" stroke-linecap="round"/>'
        "</svg>"
    )
    favicon_svg = (
        '<svg id="s3nomi-snake-icon" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
        "<style>@media (prefers-color-scheme:dark){.bg{fill:#5fd6c4}.tongue{stroke:#9e0b41}.body{stroke:#04201b}}</style>"
        f'<rect class="bg" width="32" height="32" rx="9" fill="{BADGE_HEX}"/>'
        f'<path class="tongue" d="{TONGUE_SVG_D}" fill="none" stroke="{TONGUE_HEX}" '
        f'stroke-width="{TONGUE_STROKE_WIDTH}" stroke-linecap="round" stroke-linejoin="round"/>'
        f'<path class="body" d="{BODY_SVG_D}" fill="none" stroke="{BODY_HEX}" '
        f'stroke-width="{BODY_STROKE_WIDTH}" stroke-linecap="round"/>'
        "</svg>"
    )
    _write_text(REPO_ROOT / "linux/runner/com.s3nomi.app.svg", standard_svg + "\n")
    _write_text(REPO_ROOT / "web/s3nomi_snake_icon.svg", standard_svg)
    _write_text(REPO_ROOT / "web/favicon.svg", favicon_svg)


def _generate_android_adaptive_xml() -> None:
    res = REPO_ROOT / "android/app/src/main/res"
    _write_text(
        res / "mipmap-anydpi-v26/ic_launcher.xml",
        """<?xml version="1.0" encoding="utf-8"?>
<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">
    <background android:drawable="@drawable/ic_launcher_background" />
    <foreground android:drawable="@drawable/ic_launcher_foreground" />
</adaptive-icon>
""",
    )
    _write_text(
        res / "drawable/ic_launcher_background.xml",
        f"""<?xml version="1.0" encoding="utf-8"?>
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    android:width="108dp"
    android:height="108dp"
    android:viewportWidth="108"
    android:viewportHeight="108">
    <path
        android:fillColor="{BADGE_HEX}"
        android:pathData="M0,0h108v108h-108z" />
</vector>
""",
    )
    # Center the 32x32 snake mark inside the 66dp inner safe zone of the 108dp viewport.
    scale = 2.5
    tx = 54.0 - 16.5 * scale
    ty = 54.0 - 16.0 * scale
    _write_text(
        res / "drawable/ic_launcher_foreground.xml",
        f"""<?xml version="1.0" encoding="utf-8"?>
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    android:width="108dp"
    android:height="108dp"
    android:viewportWidth="108"
    android:viewportHeight="108">
    <group
        android:translateX="{tx:.2f}"
        android:translateY="{ty:.2f}"
        android:scaleX="{scale:.2f}"
        android:scaleY="{scale:.2f}">
        <path
            android:fillColor="#00000000"
            android:pathData="{TONGUE_SVG_D}"
            android:strokeWidth="{TONGUE_STROKE_WIDTH}"
            android:strokeColor="{TONGUE_HEX}"
            android:strokeLineCap="round"
            android:strokeLineJoin="round" />
        <path
            android:fillColor="#00000000"
            android:pathData="{ANDROID_BODY_D}"
            android:strokeWidth="{BODY_STROKE_WIDTH}"
            android:strokeColor="{BODY_HEX}"
            android:strokeLineCap="round"
            android:strokeLineJoin="round" />
    </group>
</vector>
""",
    )


def main() -> None:
    renderer = "numpy-sdf" if np is not None else "pillow-supersampled"
    print(f"Rendering S3nomi snake icon masters ({MASTER_SIZE}x{MASTER_SIZE}, {renderer})...")

    standard_master = render_master(rounded=True, snake_scale=1.0)
    ios_master = render_master(rounded=False, snake_scale=1.0)
    maskable_master = render_master(rounded=False, snake_scale=MASKABLE_SNAKE_SCALE)

    # 1. Linux
    _save_png(standard_master, 512, REPO_ROOT / "linux/runner/com.s3nomi.app.png")

    # 2. Windows multi-resolution ICO
    _save_ico(
        standard_master,
        [16, 24, 32, 48, 64, 128, 256],
        REPO_ROOT / "windows/runner/resources/app_icon.ico",
    )

    # 3. macOS AppIcon.appiconset
    macos_dir = REPO_ROOT / "macos/Runner/Assets.xcassets/AppIcon.appiconset"
    for size in (16, 32, 64, 128, 256, 512, 1024):
        _save_png(standard_master, size, macos_dir / f"app_icon_{size}.png")

    # 4. iOS AppIcon.appiconset (strictly opaque 24-bit RGB, zero alpha channel)
    ios_dir = REPO_ROOT / "ios/Runner/Assets.xcassets/AppIcon.appiconset"
    ios_specs = [
        ("Icon-App-20x20@1x.png", 20),
        ("Icon-App-20x20@2x.png", 40),
        ("Icon-App-20x20@3x.png", 60),
        ("Icon-App-29x29@1x.png", 29),
        ("Icon-App-29x29@2x.png", 58),
        ("Icon-App-29x29@3x.png", 87),
        ("Icon-App-40x40@1x.png", 40),
        ("Icon-App-40x40@2x.png", 80),
        ("Icon-App-40x40@3x.png", 120),
        ("Icon-App-60x60@2x.png", 120),
        ("Icon-App-60x60@3x.png", 180),
        ("Icon-App-76x76@1x.png", 76),
        ("Icon-App-76x76@2x.png", 152),
        ("Icon-App-83.5x83.5@2x.png", 167),
        ("Icon-App-1024x1024@1x.png", 1024),
    ]
    for filename, size in ios_specs:
        _save_png(ios_master, size, ios_dir / filename, rgb_only=True)

    # 5. Android legacy mipmaps + adaptive vector XML
    android_res = REPO_ROOT / "android/app/src/main/res"
    for density, size in (
        ("mdpi", 48),
        ("hdpi", 72),
        ("xhdpi", 96),
        ("xxhdpi", 144),
        ("xxxhdpi", 192),
    ):
        _save_png(standard_master, size, android_res / f"mipmap-{density}/ic_launcher.png")
    _generate_android_adaptive_xml()

    # 6. Web icons + SVGs
    _generate_svgs()
    _save_png(standard_master, 64, REPO_ROOT / "web/favicon.png")
    _save_png(standard_master, 192, REPO_ROOT / "web/icons/Icon-192.png")
    _save_png(standard_master, 512, REPO_ROOT / "web/icons/Icon-512.png")
    _save_png(maskable_master, 192, REPO_ROOT / "web/icons/Icon-maskable-192.png", rgb_only=True)
    _save_png(maskable_master, 512, REPO_ROOT / "web/icons/Icon-maskable-512.png", rgb_only=True)

    print("Generated cross-platform S3nomi snake icon suite successfully.")


if __name__ == "__main__":
    main()
