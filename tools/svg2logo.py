#!/usr/bin/env python3
"""SVG -> filled polygons for the firmware's own logo rasteriser.

    python tools/svg2logo.py res/monero-logo-svgrepo-com.svg src/ui/img_monero mw_logo \
        --fill F16822,4D4D4D --edge 11:B54E1A,3A3A3A

writes img_monero.c / img_monero.h: every <path> becomes one polygon (Bezier
curves flattened to short lines) with its fill colour. Coordinates are scaled
to a square of MW_LOGO_UNITS (4096) units: the viewBox is centred on it, so
the firmware can draw the logo at any size (src/ui/logo_raster.c). No Pillow,
no LVGL SVG/ThorVG: the result is a few hundred bytes of flash.

Options (the firmware's colours are those of the old res/monero.png logo:
orange #F16822 and grey #4D4D4D, each with a darker inner rim, "M" see-through):
  --fill C1,C2,...    fill colours (RRGGBB) of the paths in order, instead of
                      the SVG's own (#FF6600 / #4C4C4C here)
  --edge W:C1,C2,...  an inner rim W viewBox units wide in these colours: the
                      path is drawn in Ci, then the path shrunk by W (mitred
                      corners) in its fill colour. Needs shapely
                      (pip install shapely).
  --backdrop RRGGBB   a disc of that colour under everything (0.5 units inside
                      the rim), e.g. FFFFFF for a white "M"

Supports what simple logos use: M L H V C S Q T Z (absolute and relative),
fill="#RGB"/"#RRGGBB". Arcs (A) and transforms are not supported.
"""
import re
import sys
import xml.etree.ElementTree as ET

UNITS = 4096      # the square the polygons are scaled to
TOL = 0.15        # flattening tolerance, viewBox units (256 box: 0.06 %)


def flatten_cubic(p0, p1, p2, p3, out):
    # Enough segments to keep the chord error below TOL.
    d = max(abs(p0[0] - 2 * p1[0] + p2[0]) + abs(p0[1] - 2 * p1[1] + p2[1]),
            abs(p1[0] - 2 * p2[0] + p3[0]) + abs(p1[1] - 2 * p2[1] + p3[1]))
    n = max(1, int((0.75 * d / TOL) ** 0.5 + 0.999))
    for i in range(1, n + 1):
        t = i / n
        u = 1 - t
        out.append((u * u * u * p0[0] + 3 * u * u * t * p1[0] + 3 * u * t * t * p2[0] + t * t * t * p3[0],
                    u * u * u * p0[1] + 3 * u * u * t * p1[1] + 3 * u * t * t * p2[1] + t * t * t * p3[1]))


def parse_path(d):
    toks = re.findall(r"[MmLlHhVvCcSsQqTtZzAa]|[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?", d)
    polys, pts = [], []
    i, cmd = 0, None
    cur = start = (0.0, 0.0)
    last_c = None     # last cubic/quad control point, for S/T

    def num():
        nonlocal i
        v = float(toks[i]); i += 1
        return v

    while i < len(toks):
        if re.match(r"[A-Za-z]", toks[i]):
            cmd = toks[i]; i += 1
            if cmd in "Zz":
                if pts: polys.append(pts)
                pts, cur, last_c = [], start, None
                continue
        if cmd in "Aa":
            sys.exit("arcs (A) are not supported")
        rel = cmd.islower()
        c = cmd.upper()
        ox, oy = cur if rel else (0.0, 0.0)
        if c == "M":
            if pts: polys.append(pts)
            cur = start = (ox + num(), oy + num())
            pts = [cur]
            cmd = "l" if rel else "L"   # further pairs are line-tos
            last_c = None
        elif c == "L":
            cur = (ox + num(), oy + num()); pts.append(cur); last_c = None
        elif c == "H":
            cur = ((cur[0] if rel else 0) + num(), cur[1]); pts.append(cur); last_c = None
        elif c == "V":
            cur = (cur[0], (cur[1] if rel else 0) + num()); pts.append(cur); last_c = None
        elif c in "CS":
            if c == "C":
                p1 = (ox + num(), oy + num())
            else:
                p1 = (2 * cur[0] - last_c[0], 2 * cur[1] - last_c[1]) if last_c else cur
            p2 = (ox + num(), oy + num())
            p3 = (ox + num(), oy + num())
            flatten_cubic(cur, p1, p2, p3, pts)
            cur, last_c = p3, p2
        elif c in "QT":
            if c == "Q":
                q = (ox + num(), oy + num())
            else:
                q = (2 * cur[0] - last_c[0], 2 * cur[1] - last_c[1]) if last_c else cur
            p3 = (ox + num(), oy + num())
            p1 = (cur[0] + 2 / 3 * (q[0] - cur[0]), cur[1] + 2 / 3 * (q[1] - cur[1]))
            p2 = (p3[0] + 2 / 3 * (q[0] - p3[0]), p3[1] + 2 / 3 * (q[1] - p3[1]))
            flatten_cubic(cur, p1, p2, p3, pts)
            cur, last_c = p3, q
    if pts: polys.append(pts)
    return polys


def colour(s):
    s = (s or "#000").lstrip("#")
    if len(s) == 3: s = "".join(ch * 2 for ch in s)
    return int(s, 16)


def main():
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    args = sys.argv[1:]
    def opt(key):
        if key not in args:
            return None
        k = args.index(key)
        v = args[k + 1]
        del args[k:k + 2]
        return v
    how = " ".join(sys.argv[1:])
    backdrop = opt("--backdrop")
    backdrop = int(backdrop.lstrip("#"), 16) if backdrop else None
    fills = opt("--fill")
    fills = [int(x.lstrip("#"), 16) for x in fills.split(",")] if fills else None
    edge = opt("--edge")
    edge_w, edges = None, None
    if edge:
        w, cs = edge.split(":")
        edge_w, edges = float(w), [int(x.lstrip("#"), 16) for x in cs.split(",")]
    src, out, name = args[0], args[1], args[2]
    root = ET.parse(src).getroot()
    vb = [float(v) for v in re.split(r"[ ,]+", root.get("viewBox").strip())]
    scale = UNITS / max(vb[2], vb[3])
    dx = vb[0] - (max(vb[2], vb[3]) - vb[2]) / 2
    dy = vb[1] - (max(vb[2], vb[3]) - vb[3]) / 2
    shapes = []
    if backdrop is not None:
        import math
        cx, cy = vb[0] + vb[2] / 2, vb[1] + vb[3] / 2
        r = min(vb[2], vb[3]) / 2 - 0.5
        steps = max(16, int(math.pi / math.acos(1 - TOL / r)) + 1)
        circle = [(cx + r * math.cos(2 * math.pi * i / steps), cy + r * math.sin(2 * math.pi * i / steps))
                  for i in range(steps)]
        shapes.append((backdrop, [(int(round((x - dx) * scale)), int(round((y - dy) * scale))) for x, y in circle]))
    def fixed(poly):
        q = []                                   # scaled, repeated points dropped
        for x, y in poly:
            p = (int(round((x - dx) * scale)), int(round((y - dy) * scale)))
            if not q or q[-1] != p: q.append(p)
        if len(q) > 1 and q[0] == q[-1]: q.pop()
        return q

    k = 0
    for el in root.iter():
        if el.tag.split("}")[-1] != "path": continue
        for poly in parse_path(el.get("d")):
            fill = fills[k] if fills and k < len(fills) else colour(el.get("fill"))
            if edges:
                from shapely.geometry import Polygon
                inner = Polygon(poly).buffer(-edge_w, join_style=2, mitre_limit=4)
                q = fixed(poly)
                if len(q) >= 3: shapes.append((edges[min(k, len(edges) - 1)], q))
                # Shrinking can split a path (thin parts vanish): every piece.
                for g in (inner.geoms if inner.geom_type == "MultiPolygon" else [inner]):
                    q = fixed(list(g.exterior.coords)[:-1])
                    if len(q) >= 3: shapes.append((fill, q))
            else:
                q = fixed(poly)
                if len(q) >= 3: shapes.append((fill, q))
            k += 1

    srcname = src.replace("\\", "/")
    base = out.replace("\\", "/").split("/")[-1]
    up = name.upper()
    total = sum(len(q) for _, q in shapes)
    c = ["// Generated by tools/svg2logo.py %s - do not edit." % how,
         "// Drawn at any size by logo_raster.c; only in LOGO=svg builds (logo_select.h).",
         '#include "logo_select.h"', "#if MW_LOGO_KIND == MW_LOGO_SVG",
         '#include "%s.h"' % base, ""]
    c.append("const int16_t %s_points[%s_POINTS][2] = {" % (name, up))
    for _, q in shapes:
        for k in range(0, len(q), 8):
            c.append("    " + " ".join("{%d,%d}," % p for p in q[k:k + 8]))
    c += ["};", "", "const mw_logo_shape_t %s_shapes[%s_SHAPES] = {" % (name, up)]
    off = 0
    for col, q in shapes:
        c.append("    { 0x%06X, %d, %d }," % (col, off, len(q)))
        off += len(q)
    c += ["};", "", "#endif  // MW_LOGO_KIND == MW_LOGO_SVG", ""]
    h = ["// Generated by tools/svg2logo.py %s - do not edit." % how,
         "#pragma once", "#include <stdint.h>", "", "#ifdef __cplusplus", 'extern "C" {', "#endif", "",
         "// Polygons in a %d x %d square (y down), filled even-odd, drawn in order." % (UNITS, UNITS),
         "#define MW_LOGO_UNITS %d" % UNITS,
         "#define %s_SHAPES %d" % (up, len(shapes)),
         "#define %s_POINTS %d" % (up, total), "",
         "typedef struct {",
         "    uint32_t rgb;      // 0xRRGGBB fill",
         "    uint16_t first;    // index into %s_points" % name,
         "    uint16_t count;    // number of points",
         "} mw_logo_shape_t;", "",
         "extern const mw_logo_shape_t %s_shapes[%s_SHAPES];" % (name, up),
         "extern const int16_t %s_points[%s_POINTS][2];" % (name, up), "",
         "#ifdef __cplusplus", "}", "#endif", ""]
    open(out + ".c", "w", newline="\n").write("\n".join(c))
    open(out + ".h", "w", newline="\n").write("\n".join(h))
    print("wrote %s.c/.h: %d shapes, %d points (%d bytes of data)"
          % (out, len(shapes), total, total * 4 + len(shapes) * 8))


if __name__ == "__main__":
    main()
