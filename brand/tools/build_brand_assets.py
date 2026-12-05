#!/usr/bin/env python3
"""Build every Armorial brand asset from the single geometric source.

Requires: cairosvg, Pillow, Ghostscript (gs) for CMYK print files.
All output stays inside the brand/ directory. The script is deterministic.

Geometry conventions follow LOGO-SPEC-20261202:
1000x1000 U master, 20 U grid, 800x800 live area, 72 U nominal stroke.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path

import cairosvg
from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parents[1]

PRIMARY = "#1E2A5A"
INK = "#111318"
PAPER = "#F7F4EC"

DATE = "2026-12-02"
PRODUCT = "armorial"
TITLE = "Armorial"
SYMBOL_BBOX = (160, 180, 840, 820)      # x0, y0, x1, y1 in the 1000 U master
SYMBOL_W = SYMBOL_BBOX[2] - SYMBOL_BBOX[0]  # 680
SYMBOL_H = SYMBOL_BBOX[3] - SYMBOL_BBOX[1]  # 640
CAP = 320
WORD_STROKE = 48
WORD_GLYPH_GAP = 32
H_OVER_C = SYMBOL_H / CAP
GAP = CAP / 2              # G = 0.5C
STACK_GAP = CAP * 0.4      # Gs = 0.4C

# ---------------------------------------------------------------------------
# Geometry helpers
# ---------------------------------------------------------------------------


def signed_area(points):
    total = 0.0
    for i, (x0, y0) in enumerate(points):
        x1, y1 = points[(i + 1) % len(points)]
        total += x0 * y1 - x1 * y0
    return total / 2


def clockwise(points):
    return list(points) if signed_area(points) > 0 else list(reversed(points))


def fmt(value):
    if abs(value - round(value)) < 1e-9:
        return str(int(round(value)))
    return f"{value:.2f}".rstrip("0").rstrip(".")


def polygon_path(points):
    return "M" + " L".join(f"{fmt(x)} {fmt(y)}" for x, y in points) + " Z"


def combine_paths(polygons):
    return "\n".join(polygon_path(clockwise(p)) for p in polygons if len(p) >= 3)


def add(a, b):
    return (a[0] + b[0], a[1] + b[1])


def sub(a, b):
    return (a[0] - b[0], a[1] - b[1])


def mul(a, s):
    return (a[0] * s, a[1] * s)


def unit(a):
    length = (a[0] ** 2 + a[1] ** 2) ** 0.5
    return (a[0] / length, a[1] / length)


def perp(a):
    return (-a[1], a[0])


def line_intersection(p1, d1, p2, d2):
    denom = d1[0] * d2[1] - d1[1] * d2[0]
    if abs(denom) < 1e-9:
        return None
    diff = sub(p2, p1)
    t = (diff[0] * d2[1] - diff[1] * d2[0]) / denom
    return add(p1, mul(d1, t))


def stroke_polygons(points, width, closed=False):
    """Expand a monoline polyline into filled polygons (segments + miters)."""
    h = width / 2
    pts = list(points)
    if closed:
        if pts[0] == pts[-1]:
            pts = pts[:-1]
        pts.append(pts[0])
    segs = []
    for i in range(len(pts) - 1):
        p0, p1 = pts[i], pts[i + 1]
        d = unit(sub(p1, p0))
        n = perp(d)
        a = add(p0, mul(n, h))
        b = add(p1, mul(n, h))
        c = sub(p1, mul(n, h))
        e = sub(p0, mul(n, h))
        segs.append([a, b, c, e])

    joins = []
    vertex_indices = range(len(pts) - 1) if closed else range(1, len(pts) - 1)
    for i in vertex_indices:
        p = pts[i]
        p_prev = pts[i - 1] if i > 0 else pts[-2]
        p_next = pts[(i + 1) % len(pts)]
        d_prev = unit(sub(p, p_prev))
        d_next = unit(sub(p_next, p))
        n_prev = perp(d_prev)
        n_next = perp(d_next)
        for side in (-1, 1):
            a = add(p, mul(n_prev, h * side))
            b = add(p, mul(n_next, h * side))
            m = line_intersection(a, d_prev, b, d_next)
            if m is None:
                continue
            if (m[0] - p[0]) ** 2 + (m[1] - p[1]) ** 2 > (4 * h) ** 2:
                joins.append([p, a, b])
            else:
                joins.append([p, a, m, b])
    return segs + joins


# ---------------------------------------------------------------------------
# Symbol geometry (three filled polygons, all clockwise)
# ---------------------------------------------------------------------------

SYMBOL_POLYGONS = [
    # left leg + apex wedge; the counter is the trapezoid below the flat top
    [(160, 820), (500, 180), (540, 400), (460, 400), (240, 820)],
    # right leg (clockwise order)
    [(840, 820), (760, 820), (540, 400), (500, 180)],
    # fess / crossbar; 4 U optical correction keeps the 72 U stroke
    [(300, 604), (700, 604), (700, 676), (300, 676)],
]
SYMBOL_PATH = combine_paths(SYMBOL_POLYGONS)

# ---------------------------------------------------------------------------
# Wordmark: custom geometric small caps, no font, no live text
# Coordinates: cap top 0, baseline 280, ink inset 24 for a 48 U stroke.
# ---------------------------------------------------------------------------

GLYPHS = [
    # A, flat top; deliberately different from the sharp-tipped symbol A
    ("A", 260, [
        [(24, 24), (236, 24)],
        [(48, 24), (24, 256)],
        [(212, 24), (236, 256)],
        [(31, 180), (229, 180)],
    ]),
    # R
    ("R", 220, [
        [(24, 24), (24, 256)],
        [(24, 24), (136, 24), (196, 80), (196, 120), (136, 176), (24, 176)],
        [(136, 176), (196, 256)],
    ]),
    # M
    ("M", 280, [
        [(24, 256), (24, 24), (140, 150), (256, 24), (256, 256)],
    ]),
    # O, octagonal counter
    ("O", 240, [
        [(52, 24), (188, 24), (216, 52), (216, 228), (188, 256),
         (52, 256), (24, 228), (24, 52), (52, 24)],
    ]),
    # R (second)
    ("R", 220, [
        [(24, 24), (24, 256)],
        [(24, 24), (136, 24), (196, 80), (196, 120), (136, 176), (24, 176)],
        [(136, 176), (196, 256)],
    ]),
    # I
    ("I", 56, [
        [(28, 24), (28, 256)],
    ]),
    # A (second)
    ("A", 260, [
        [(24, 24), (236, 24)],
        [(48, 24), (24, 256)],
        [(212, 24), (236, 256)],
        [(31, 180), (229, 180)],
    ]),
    # L
    ("L", 180, [
        [(24, 24), (24, 256), (156, 256)],
    ]),
]


def build_wordmark():
    # Glyph coordinates are drawn on a 280 U cap; scale them to the selected C.
    s = CAP / 280
    stroke = WORD_STROKE * s
    polygons = []
    cursor = 0
    for _, width, polylines in GLYPHS:
        for polyline in polylines:
            closed = len(polyline) > 2 and polyline[0] == polyline[-1]
            scaled = [(x * s, y * s) for x, y in polyline]
            for poly in stroke_polygons(scaled, stroke, closed=closed):
                polygons.append([(x + cursor, y) for x, y in poly])
        cursor += (width + WORD_GLYPH_GAP) * s
    return polygons, cursor - WORD_GLYPH_GAP * s


WORDMARK_POLYGONS, WORD_W = build_wordmark()
WORD_PATH = combine_paths(WORDMARK_POLYGONS)

# ---------------------------------------------------------------------------
# Layout
# ---------------------------------------------------------------------------

H_W = SYMBOL_W + GAP + WORD_W
H_W_ROUND = ((int(H_W) + 19) // 20) * 20
H_H_ROUND = ((SYMBOL_H + 19) // 20) * 20
H_EXTRA_X = H_W_ROUND - H_W

S_W = max(SYMBOL_W, WORD_W)
S_W_ROUND = ((int(S_W) + 19) // 20) * 20
S_H = SYMBOL_H + STACK_GAP + CAP
S_H_ROUND = ((int(S_H) + 19) // 20) * 20

H_SYMBOL_X = H_EXTRA_X / 2
H_SYMBOL_Y = (H_H_ROUND - SYMBOL_H) / 2
H_WORD_X = H_SYMBOL_X + SYMBOL_W + GAP
H_WORD_Y = H_SYMBOL_Y + (SYMBOL_H - CAP) / 2  # optical centres coincide (0 U offset)

S_SYMBOL_X = (S_W_ROUND - SYMBOL_W) / 2
S_SYMBOL_Y = (S_H_ROUND - S_H) / 2
S_WORD_X = (S_W_ROUND - WORD_W) / 2
S_WORD_Y = S_SYMBOL_Y + SYMBOL_H + STACK_GAP

# ---------------------------------------------------------------------------
# SVG emission
# ---------------------------------------------------------------------------


def svg_document(view_box, body, width=None, height=None):
    w = f' width="{width}"' if width else ""
    h = f' height="{height}"' if height else ""
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{view_box}"'
        f'{w}{h} role="img" aria-label="{TITLE}">\n'
        f"  <title>{TITLE}</title>\n"
        f"{body}\n"
        "</svg>\n"
    )


def translated_path(polygons, tx=0, ty=0):
    return combine_paths([[(x + tx, y + ty) for x, y in p] for p in polygons])


def symbol_group(fill, tx=0, ty=0):
    return f'  <path fill="{fill}" fill-rule="nonzero" d="{translated_path(SYMBOL_POLYGONS, tx, ty)}"/>'


def wordmark_group(fill, tx, ty):
    return f'  <path fill="{fill}" fill-rule="nonzero" d="{translated_path(WORDMARK_POLYGONS, tx, ty)}"/>'


def variant_fills(variant):
    if variant == "primary-color":
        return PRIMARY, INK
    if variant == "mono-black":
        return INK, INK
    if variant == "reverse-white":
        return PAPER, PAPER
    raise ValueError(variant)


def symbol_svg(variant):
    symbol_fill, _ = variant_fills(variant)
    return svg_document("0 0 1000 1000", symbol_group(symbol_fill))


def horizontal_svg(variant):
    symbol_fill, word_fill = variant_fills(variant)
    body = "\n".join([
        symbol_group(symbol_fill, H_SYMBOL_X - SYMBOL_BBOX[0], H_SYMBOL_Y - SYMBOL_BBOX[1]),
        wordmark_group(word_fill, H_WORD_X, H_WORD_Y),
    ])
    return svg_document(f"0 0 {fmt(H_W_ROUND)} {fmt(H_H_ROUND)}", body)


def stacked_svg(variant):
    symbol_fill, word_fill = variant_fills(variant)
    body = "\n".join([
        symbol_group(symbol_fill, S_SYMBOL_X - SYMBOL_BBOX[0], S_SYMBOL_Y - SYMBOL_BBOX[1]),
        wordmark_group(word_fill, S_WORD_X, S_WORD_Y),
    ])
    return svg_document(f"0 0 {fmt(S_W_ROUND)} {fmt(S_H_ROUND)}", body)


# ---------------------------------------------------------------------------
# Pixel-adapted symbols (separate redraw, integer grid)
# ---------------------------------------------------------------------------

PIXEL_POLYGONS = {
    16: [
        [(2, 15), (8, 1), (10, 7), (6, 7), (4, 15)],
        [(14, 15), (12, 15), (10, 7), (8, 1)],
        [(5, 11), (11, 11), (11, 13), (5, 13)],
    ],
    24: [
        [(4, 22), (12, 2), (14, 10), (10, 10), (6, 22)],
        [(20, 22), (18, 22), (14, 10), (12, 2)],
        [(8, 16), (16, 16), (16, 18), (8, 18)],
    ],
    32: [
        [(4, 29), (16, 3), (19, 13), (13, 13), (7, 29)],
        [(28, 29), (25, 29), (19, 13), (16, 3)],
        [(10, 21), (22, 21), (22, 24), (10, 24)],
    ],
}


def pixel_svg(size, fill=PRIMARY, plate=False):
    path = combine_paths(PIXEL_POLYGONS[size])
    body = []
    if plate:
        body.append(f'  <rect width="{size}" height="{size}" fill="{PRIMARY}"/>')
        fill = PAPER
    body.append(f'  <path fill="{fill}" fill-rule="nonzero" d="{path}"/>')
    return svg_document(f"0 0 {size} {size}", "\n".join(body))


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def png_from_svg(svg, path, width=None, height=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    cairosvg.svg2png(bytestring=svg.encode(), write_to=str(path),
                     output_width=width, output_height=height)


def pixel_png(size, path, fill=PRIMARY, plate=False):
    """Hard-edged 16px raster from the integer pixel polygons (no AA halos)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    image = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)
    if plate:
        draw.rectangle([0, 0, size - 1, size - 1], fill=PRIMARY)
        fill = PAPER
    for polygon in PIXEL_POLYGONS[size]:
        draw.polygon(polygon, fill=fill)
    image.save(path)


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 16), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build():
    for sub in ("master", "svg", "png", "favicon", "print"):
        (ROOT / sub).mkdir(parents=True, exist_ok=True)

    # Masters
    write(ROOT / "master" / f"{PRODUCT}-symbol-master.svg", symbol_svg("primary-color"))
    write(ROOT / "master" / f"{PRODUCT}-horizontal-master.svg", horizontal_svg("primary-color"))
    write(ROOT / "master" / f"{PRODUCT}-stacked-master.svg", stacked_svg("primary-color"))

    # SVG variants
    for lockup, builder in (("symbol", symbol_svg),
                            ("horizontal", horizontal_svg),
                            ("stacked", stacked_svg)):
        for variant in ("primary-color", "mono-black", "reverse-white"):
            write(ROOT / "svg" / f"{PRODUCT}-{lockup}-{variant}.svg", builder(variant))

    # PNG: symbol
    symbol_sizes = [16, 24, 32, 48, 64, 128, 256, 512, 1024]
    for size in symbol_sizes:
        target = ROOT / "png" / f"{PRODUCT}-symbol-primary-color-{size}.png"
        if size == 16:
            pixel_png(size, target)
        elif size <= 32:
            png_from_svg(pixel_svg(size), target, width=size, height=size)
        else:
            png_from_svg(symbol_svg("primary-color"), target, width=size, height=size)

    # 24px mono / reverse pixel-adapted exports for the V13/V14 visual checks.
    for variant, fill in (("mono-black", INK), ("reverse-white", PAPER)):
        png_from_svg(pixel_svg(24, fill=fill),
                     ROOT / "png" / f"{PRODUCT}-symbol-{variant}-24.png",
                     width=24, height=24)

    # PNG: horizontal
    for width in (96, 160, 320, 640, 1280):
        height = round(width * H_H_ROUND / H_W_ROUND)
        png_from_svg(horizontal_svg("primary-color"),
                     ROOT / "png" / f"{PRODUCT}-horizontal-primary-color-{width}.png",
                     width=width, height=height)

    # PNG: stacked
    for width in (64, 96, 192, 384, 768):
        height = round(width * S_H_ROUND / S_W_ROUND)
        png_from_svg(stacked_svg("primary-color"),
                     ROOT / "png" / f"{PRODUCT}-stacked-primary-color-{width}.png",
                     width=width, height=height)

    # Favicon: 16/32 pixel, 48 master-cropped; all on a primary plate so the
    # mark survives black, white and 50% grey tab strips.
    favicon_pngs = {}
    for size in (16, 32):
        path = ROOT / "favicon" / f"_favicon-{size}.png"
        if size == 16:
            pixel_png(size, path, plate=True)
        else:
            png_from_svg(pixel_svg(size, plate=True), path, width=size, height=size)
        favicon_pngs[size] = path
    path48 = ROOT / "favicon" / "_favicon-48.png"
    favicon48 = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="120 140 760 760" width="48" height="48" role="img" aria-label="Armorial">\n'
        f"  <title>{TITLE}</title>\n"
        f'  <rect x="120" y="140" width="760" height="760" fill="{PRIMARY}"/>\n'
        f'  <path fill="{PAPER}" fill-rule="nonzero" d="{SYMBOL_PATH}"/>\n'
        "</svg>\n"
    )
    png_from_svg(favicon48, path48, width=48, height=48)
    favicon_pngs[48] = path48
    # ImageMagick keeps the three independently drawn frames in one ICO.
    subprocess.run(["convert", str(favicon_pngs[16]), str(favicon_pngs[32]),
                    str(favicon_pngs[48]), str(ROOT / "favicon" / "favicon.ico")],
                   check=True, capture_output=True)
    for path in favicon_pngs.values():
        path.unlink()

    # Apple touch: opaque paper background, primary symbol
    app = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1000 1000" width="180" height="180" role="img" aria-label="Armorial">\n'
        f"  <title>{TITLE}</title>\n"
        f'  <rect width="1000" height="1000" fill="{PAPER}"/>\n'
        f"{symbol_group(PRIMARY)}\n"
        "</svg>\n"
    )
    png_from_svg(app, ROOT / "favicon" / f"{PRODUCT}-appicon-180.png", width=180, height=180)

    # Maskable: primary background, paper symbol inside the 80% safe circle
    for size in (192, 512):
        scale = 0.70 * size / 1000
        mask = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size} {size}" width="{size}" height="{size}" role="img" aria-label="Armorial">\n'
            f"  <title>{TITLE}</title>\n"
            f'  <rect width="{size}" height="{size}" fill="{PRIMARY}"/>\n'
            f'  <g transform="translate({fmt((size - 1000 * scale) / 2)} {fmt((size - 1000 * scale) / 2)}) scale({fmt(scale)})">\n'
            f'    <path fill="{PAPER}" fill-rule="nonzero" d="{SYMBOL_PATH}"/>\n'
            "  </g>\n"
            "</svg>\n"
        )
        png_from_svg(mask, ROOT / "favicon" / f"{PRODUCT}-maskable-{size}.png",
                     width=size, height=size)

    # Print: write DeviceCMYK EPS directly so the referenced ink values are the
    # ones in the file, then let Ghostscript wrap the same vector into PDF.
    PT_PER_MM = 72 / 25.4

    def eps_polygons(page_w_mm, page_h_mm, u_height, items):
        page_w = page_w_mm * PT_PER_MM
        page_h = page_h_mm * PT_PER_MM
        scale = page_h / u_height
        lines = [
            "%!PS-Adobe-3.0 EPSF-3.0",
            f"%%BoundingBox: 0 0 {int(page_w)} {int(page_h)}",
            f"%%HiResBoundingBox: 0 0 {page_w:.2f} {page_h:.2f}",
            "%%EndComments",
        ]
        for polygons, cmyk in items:
            lines.append(f"{cmyk[0]:.2f} {cmyk[1]:.2f} {cmyk[2]:.2f} {cmyk[3]:.2f} setcmykcolor")
            for polygon in polygons:
                pts = [(x * scale, (u_height - y) * scale) for x, y in polygon]
                lines.append("newpath")
                lines.append(f"{pts[0][0]:.2f} {pts[0][1]:.2f} moveto")
                for x, y in pts[1:]:
                    lines.append(f"{x:.2f} {y:.2f} lineto")
                lines.append("closepath fill")
        return "\n".join(lines) + "\n"

    primary_cmyk = (0.67, 0.53, 0.00, 0.65)
    print_black = (0.00, 0.00, 0.00, 1.00)

    horizontal_polys = []
    for poly in SYMBOL_POLYGONS:
        horizontal_polys.append([(x + H_SYMBOL_X - SYMBOL_BBOX[0],
                                  y + H_SYMBOL_Y - SYMBOL_BBOX[1]) for x, y in poly])
    word_polys = [[(x + H_WORD_X, y + H_WORD_Y) for x, y in poly]
                  for poly in WORDMARK_POLYGONS]

    print_jobs = [
        (f"{PRODUCT}-symbol-primary-color",
         eps_polygons(100, 100, 1000, [(SYMBOL_POLYGONS, primary_cmyk)])),
        (f"{PRODUCT}-horizontal-primary-color",
         eps_polygons(H_W_ROUND / 10, H_H_ROUND / 10, 640,
                      [(horizontal_polys, primary_cmyk), (word_polys, print_black)])),
        (f"{PRODUCT}-symbol-mono-black",
         eps_polygons(100, 100, 1000, [(SYMBOL_POLYGONS, print_black)])),
        (f"{PRODUCT}-horizontal-mono-black",
         eps_polygons(H_W_ROUND / 10, H_H_ROUND / 10, 640,
                      [(horizontal_polys + word_polys, print_black)])),
    ]
    for name, eps_text in print_jobs:
        eps_path = ROOT / "print" / f"{name}.eps"
        eps_path.write_text(eps_text, encoding="utf-8")
        pdf_path = eps_path.with_suffix(".pdf")
        subprocess.run([
            "gs", "-q", "-dNOPAUSE", "-dBATCH", "-dSAFER", "-dEPSCrop",
            "-sDEVICE=pdfwrite", "-sColorConversionStrategy=CMYK",
            "-dProcessColorModel=/DeviceCMYK",
            f"-sOutputFile={pdf_path}", str(eps_path),
        ], check=True, capture_output=True)

    # Manifest
    files = []
    for path in sorted(ROOT.glob("master/*.svg")):
        lockup = path.name[len(PRODUCT) + 1:-4].split("-")[0]
        files.append({"path": str(path.relative_to(ROOT)), "type": "svg", "role": "master",
                      "lockup": lockup, "variant": "master", "sha256": sha256(path)})
    for path in sorted(ROOT.glob("svg/*.svg")):
        stem = path.name[len(PRODUCT) + 1:-4]
        lockup, variant = stem.split("-", 1)
        files.append({"path": str(path.relative_to(ROOT)), "type": "svg", "lockup": lockup,
                      "variant": variant, "sha256": sha256(path)})
    for path in sorted(ROOT.glob("png/*.png")):
        stem = path.name[len(PRODUCT) + 1:-4]
        lockup, rest = stem.split("-", 1)
        variant, size = rest.rsplit("-", 1)
        files.append({"path": str(path.relative_to(ROOT)), "type": "png", "lockup": lockup,
                      "variant": variant, "size": int(size), "sha256": sha256(path)})
    for path in sorted(ROOT.glob("favicon/*")):
        files.append({"path": str(path.relative_to(ROOT)), "type": path.suffix.lstrip("."),
                      "role": "favicon", "sha256": sha256(path)})
    for path in sorted(ROOT.glob("print/*")):
        stem = path.name[len(PRODUCT) + 1:-4]
        lockup, variant = stem.split("-", 1)
        files.append({"path": str(path.relative_to(ROOT)), "type": path.suffix.lstrip("."),
                      "role": "print", "lockup": lockup, "variant": variant,
                      "sha256": sha256(path)})

    manifest = {
        "id": PRODUCT,
        "name": TITLE,
        "version": "1.0.0",
        "updated": DATE,
        "canonicalPath": "hrpauth/Armorial-Core/brand/",
        "canvas": 1000,
        "grid": 20,
        "liveArea": 800,
        "keyline": "square",
        "stroke": 72,
        "cornerRadius": 0,
        "symbol": {"height": SYMBOL_H, "width": SYMBOL_W},
        "wordmark": {"capHeight": CAP, "stroke": round(WORD_STROKE * CAP / 280, 2),
                     "tracking": 0.0, "outlined": True},
        "ratio": {"symbolToCap": round(H_OVER_C, 2), "gap": 0.5, "stackedGap": 0.4},
        "clearSpace": {"unit": "capHeight", "value": 1.0, "minPx": 4},
        "minSize": {"horizontal": 160, "horizontalSmall": 96, "stacked": 64,
                    "symbol": 24, "favicon": 16},
        "colors": {"primary": PRIMARY, "ink": INK, "paper": PAPER, "accent": None},
        "variants": ["primary-color", "mono-black", "reverse-white"],
        "files": files,
        "deprecated": False,
        "owners": {"product": "Armorial maintainers", "design": "Logo design session",
                   "brand": "brand owner", "legal": "pending"},
        "approvals": [
            {"date": DATE, "role": "design", "result": "proposed"},
            {"date": DATE, "role": "brand", "result": "approved"},
            {"date": DATE, "role": "product", "result": "pending"},
            {"date": DATE, "role": "legal", "result": "pending"},
        ],
    }
    write(ROOT / f"{PRODUCT}-manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")

    print(json.dumps({
        "symbol": {"w": SYMBOL_W, "h": SYMBOL_H, "ratio": round(H_OVER_C, 3)},
        "wordmark": {"w": WORD_W, "cap": CAP, "stroke": WORD_STROKE},
        "horizontal": {"w": H_W_ROUND, "h": H_H_ROUND, "rawW": H_W},
        "stacked": {"w": S_W_ROUND, "h": S_H_ROUND, "rawH": S_H},
        "files": len(files),
    }, indent=2))


if __name__ == "__main__":
    build()
