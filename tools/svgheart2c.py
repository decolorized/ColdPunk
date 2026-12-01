#!/usr/bin/env python3
"""res/sticker.svg -> the vector heart of the progress page (src/ui/img_heart.c).

    python tools/svgheart2c.py res/sticker.svg res/sticker.webp src/ui/img_heart

What it does with the SVG (made for that one file, not a general converter):
  * shapes: <path> and <use href="#..."> of a path, M/L/H/V/C/S/Q/T/Z;
  * fills: flat colours, opacity, and linear gradients that run straight down
    (x1 == x2, userSpaceOnUse or objectBoundingBox) with stop opacity;
    radial gradients that are see-through over their whole shape are dropped
    (the two in sticker.svg are), any other one is refused;
  * clip-path on a group: the shapes are cut to the clip path here, so the
    firmware never clips;
  * the white background rectangle is dropped. In its place a white backdrop:
    the heart's silhouette (the band between the upper and lower half and the
    letter M filled in) grown by OUTLINE, i.e. the white M and the white rim
    of res/sticker.webp;
  * every colour (fills and gradient stops) is mapped into the app theme with
    the map tools/sticker2c.py levels on res/sticker.webp, so the vector heart
    has the colours of the sticker (orange median on the accent 0xFF7A1A,
    dark median on surface 0x2A2A32).
Writes img_heart.h / img_heart.c: polygons in a 4096 square (the heart
centred), rings filled even-odd per shape, a paint per shape (stops; one stop
= flat colour) and the shapes' vertical extent. src/ui/heart_raster.c draws
them at any size. Prints the size of the data.

Needs Pillow, shapely 2 and tools/sticker2c.py, tools/svg2logo.py next to it:
    pip install pillow shapely lz4
"""
import math
import os
import re
import sys
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from PIL import Image                                   # noqa: E402
from shapely.geometry import Polygon, MultiPolygon      # noqa: E402
from shapely.ops import unary_union                     # noqa: E402
from shapely import make_valid                          # noqa: E402

import sticker2c                                        # noqa: E402
from svg2logo import parse_path                         # noqa: E402

UNITS = 4096
OUTLINE = 3.0     # white rim around the heart, SVG units (heart is ~240 wide)
SIMPLIFY = 0.12   # SVG units
NS = "{http://www.w3.org/2000/svg}"


def tag(e):
    return e.tag.replace(NS, "")


def hexrgb(s):
    s = s.strip().lstrip("#")
    if len(s) == 3:
        s = "".join(c * 2 for c in s)
    return (int(s[0:2], 16), int(s[2:4], 16), int(s[4:6], 16))


def num(v, default=0.0):
    if v is None:
        return default
    v = v.strip()
    if v.endswith("%"):
        return float(v[:-1]) / 100
    return float(v)


def geom(d):
    """Path data -> shapely geometry, even-odd over its subpaths."""
    g = None
    for ring in parse_path(d):
        if len(ring) < 3:
            continue
        p = make_valid(Polygon(ring))
        g = p if g is None else g.symmetric_difference(p)
    return g


def polys(g):
    if g is None or g.is_empty:
        return []
    if isinstance(g, Polygon):
        return [g]
    out = []
    for x in getattr(g, "geoms", []):
        out += polys(x)
    return out


def parse_matrix(s):
    m = re.match(r"\s*matrix\(([^)]*)\)", s or "")
    if not m:
        return (1, 0, 0, 1, 0, 0)
    return tuple(float(v) for v in re.split(r"[ ,]+", m.group(1).strip()))


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    svg_path, webp_path, out = sys.argv[1:]
    root = ET.parse(svg_path).getroot()
    # The drawing is the inner <svg> when the file wraps one (sticker.svg).
    inner = [e for e in root.iter() if tag(e) == "svg" and e is not root]
    doc = inner[0] if inner else root

    defs, grads = {}, {}
    for e in doc.iter():
        t = tag(e)
        if e.get("id") and t in ("path", "clipPath"):
            defs[e.get("id")] = e
        if t in ("linearGradient", "radialGradient"):
            stops = []
            for s in e:
                if tag(s) != "stop":
                    continue
                stops.append((num(s.get("offset"), 0.0), hexrgb(s.get("stop-color", "#000")),
                              num(s.get("stop-opacity"), 1.0)))
            grads[e.get("id")] = (t, e, stops)

    def href(e):
        return (e.get("href") or e.get("{http://www.w3.org/1999/xlink}href") or "").lstrip("#")

    def clip_geom(cid):
        cp = defs[cid]
        g = None
        for c in cp:
            p = defs[href(c)] if tag(c) == "use" else c
            gg = geom(p.get("d"))
            g = gg if g is None else g.union(gg)
        return g

    # Collect (geometry, fill, opacity) in drawing order.
    shapes = []

    def walk(e, clip):
        t = tag(e)
        if t in ("defs", "clipPath", "linearGradient", "radialGradient"):
            return
        if e.get("id") == "background":
            return                                      # the white rectangle
        cp = e.get("clip-path")
        if cp:
            g = clip_geom(re.match(r"url\(#([^)]*)\)", cp).group(1))
            clip = g if clip is None else clip.intersection(g)
        if t in ("path", "use"):
            src = defs[href(e)] if t == "use" else e
            g = geom(src.get("d"))
            if clip is not None:
                g = g.intersection(clip)
            fill = e.get("fill") or src.get("fill") or "#000"
            shapes.append((g, fill, num(e.get("opacity"), 1.0)))
            return
        for c in e:
            walk(c, clip)

    for c in doc:
        walk(c, None)

    colour = sticker2c.theme_mapper(cropped_webp(webp_path))

    # Paints: list of stops (pos 0..1, rgb, alpha 0..1) + gradient y0, y1.
    out_shapes = []
    for g, fill, op in shapes:
        ps = polys(g)
        if not ps:
            continue
        minx, miny, maxx, maxy = unary_union(ps).bounds
        m = re.match(r"url\(#([^)]*)\)", fill)
        if not m:
            paint = ([(0.0, hexrgb(fill), op)], 0.0, 0.0)
        else:
            kind, ge, stops = grads[m.group(1)]
            if kind == "radialGradient":
                if radial_max_alpha(ge, stops, (minx, miny, maxx, maxy)) * op < 0.5 / 255:
                    continue                            # draws nothing
                sys.exit("radial gradient %s is visible: not supported" % m.group(1))
            if abs(num(ge.get("x1")) - num(ge.get("x2"))) > 1e-9:
                sys.exit("gradient %s is not vertical" % m.group(1))
            y1, y2 = num(ge.get("y1")), num(ge.get("y2"), 0.0)
            if ge.get("gradientUnits") != "userSpaceOnUse":
                y1, y2 = miny + y1 * (maxy - miny), miny + y2 * (maxy - miny)
            paint = ([(o, c, a * op) for o, c, a in stops], y1, y2)
        out_shapes.append((ps, paint))

    # The white backdrop: silhouette of everything drawn, the band between
    # the halves filled, holes (the M) closed, grown by OUTLINE.
    allg = unary_union([p for ps, _ in out_shapes for p in ps])
    minx, miny, maxx, maxy = allg.bounds
    band = band_between_halves(allg)
    sil = unary_union([allg, band]) if band is not None else allg
    sil = unary_union([Polygon(p.exterior) for p in polys(sil)])
    back = sil.buffer(OUTLINE, quad_segs=4).simplify(SIMPLIFY)
    out_shapes.insert(0, (polys(back), ([(0.0, (255, 255, 255), 1.0)], 0.0, 0.0)))

    # Square of UNITS with the heart centred.
    bx0, by0, bx1, by1 = back.bounds
    side = max(bx1 - bx0, by1 - by0)
    sc = (UNITS - 1) / side
    ox = bx0 - (side - (bx1 - bx0)) / 2
    oy = by0 - (side - (by1 - by0)) / 2

    def P(x, y):
        return (int(round((x - ox) * sc)), int(round((y - oy) * sc)))

    points, rings, cshapes, cstops = [], [], [], []
    max_edges = 0
    for ps, (stops, gy0, gy1) in out_shapes:
        r0 = len(rings)
        edges = 0
        ys = []
        for p in ps:
            p = p.simplify(SIMPLIFY) if p is not back else p
            for ring in [p.exterior] + list(p.interiors):
                pts = []
                for x, y in list(ring.coords)[:-1]:
                    q = P(x, y)
                    if not pts or pts[-1] != q:
                        pts.append(q)
                if len(pts) > 2 and pts[0] == pts[-1]:
                    pts.pop()
                if len(pts) < 3:
                    continue
                rings.append((len(points), len(pts)))
                points += pts
                edges += len(pts)
                ys += [q[1] for q in pts]
        if len(rings) == r0:
            continue
        max_edges = max(max_edges, edges)
        s0 = len(cstops)
        for o, c, a in stops:
            c = colour(c)
            cstops.append((int(round(min(1, max(0, o)) * 255)), int(round(min(1, max(0, a)) * 255)), c))
        cshapes.append(dict(rf=r0, rc=len(rings) - r0, sf=s0, sc=len(stops),
                            y0=P(0, gy0)[1], y1=P(0, gy1)[1], ymin=min(ys), ymax=max(ys)))

    write(out, svg_path, points, rings, cshapes, cstops, max_edges)
    data = len(points) * 4 + len(rings) * 4 + len(cshapes) * 12 + len(cstops) * 5
    print("%s.c: %d shapes, %d rings, %d points, %d stops, ~%d bytes of data, max %d edges/shape"
          % (out, len(cshapes), len(rings), len(points), len(cstops), data, max_edges))


def cropped_webp(path):
    im = Image.open(path).convert("RGBA")
    box = im.getchannel("A").getbbox()
    return im.crop(box) if box else im


def radial_max_alpha(ge, stops, bbox):
    """Largest alpha a radial gradient reaches over bbox (sampled)."""
    a, b, c, d, e, f = parse_matrix(ge.get("gradientTransform"))
    cx, cy, r = num(ge.get("cx"), 0.5), num(ge.get("cy"), 0.5), num(ge.get("r"), 0.5)
    det = a * d - b * c
    best = 0.0
    x0, y0, x1, y1 = bbox
    for i in range(21):
        for j in range(21):
            x, y = x0 + (x1 - x0) * i / 20, y0 + (y1 - y0) * j / 20
            u = (d * (x - e) - c * (y - f)) / det        # inverse transform
            v = (-b * (x - e) + a * (y - f)) / det
            t = min(1.0, math.hypot(u - cx, v - cy) / r)
            for (o0, _, a0), (o1, _, a1) in zip(stops, stops[1:]):
                if o0 <= t <= o1:
                    best = max(best, a0 + (a1 - a0) * ((t - o0) / (o1 - o0) if o1 > o0 else 0))
            if t <= stops[0][0]:
                best = max(best, stops[0][2])
            if t >= stops[-1][0]:
                best = max(best, stops[-1][2])
    return best


def band_between_halves(g):
    """The gap between the upper half (ends in a flat bottom) and the lower
    half of the heart: rows where the silhouette is much narrower than just
    above and just below (only the chevron crosses there). Returns the quad
    between the widest row above the gap and the first wide row below."""
    minx, miny, maxx, maxy = g.bounds
    rows = []
    y = miny + 0.25
    while y < maxy:
        line = g.intersection(Polygon([(minx - 1, y - 0.05), (maxx + 1, y - 0.05),
                                       (maxx + 1, y + 0.05), (minx - 1, y + 0.05)]))
        if not line.is_empty:
            b = line.bounds
            rows.append((y, b[0], b[2]))
        y += 0.5
    for i in range(1, len(rows)):
        y, l, r = rows[i]
        yp, lp, rp = rows[i - 1]
        if (r - l) < 0.75 * (rp - lp):                  # the width collapses
            for k in range(i + 1, len(rows)):
                yk, lk, rk = rows[k]
                if (rk - lk) >= 0.75 * (rp - lp) * 0.8:  # and comes back
                    return Polygon([(lp, yp), (rp, yp), (rk, yk), (lk, yk)])
            break
    return None


def write(out, src, points, rings, shapes, stops, max_edges):
    name = os.path.basename(out)
    srcname = src.replace("\\", "/")
    gen = "// Generated by tools/svgheart2c.py from %s - do not edit." % srcname
    h = [gen, "#pragma once", "#include <stdint.h>", "",
         "#ifdef __cplusplus", 'extern "C" {', "#endif", "",
         "// Polygons in a %d x %d square (y down), each shape's rings filled" % (UNITS, UNITS),
         "// even-odd and drawn in order (heart_raster.c).",
         "#define MW_HEART_UNITS %d" % UNITS,
         "#define MW_HEART_SHAPES %d" % len(shapes),
         "#define MW_HEART_RINGS %d" % len(rings),
         "#define MW_HEART_POINTS %d" % len(points),
         "#define MW_HEART_STOPS %d" % len(stops),
         "#define MW_HEART_MAX_EDGES %d   // of one shape" % max_edges, "",
         "typedef struct { uint16_t first, count; } mw_heart_ring_t;",
         "// A gradient stop: position 0..255 between y0 and y1, alpha, colour.",
         "typedef struct { uint8_t pos, a, r, g, b; } mw_heart_stop_t;",
         "typedef struct {",
         "    uint16_t ring_first; uint8_t ring_count;",
         "    uint8_t  stop_first; uint8_t stop_count;  // 1 stop: flat colour",
         "    int16_t  y0, y1;        // the gradient runs down from y0 to y1",
         "    int16_t  ymin, ymax;    // extent of the shape",
         "} mw_heart_shape_t;", "",
         "extern const mw_heart_shape_t mw_heart_shapes[MW_HEART_SHAPES];",
         "extern const mw_heart_ring_t  mw_heart_rings[MW_HEART_RINGS];",
         "extern const mw_heart_stop_t  mw_heart_stops[MW_HEART_STOPS];",
         "extern const int16_t          mw_heart_points[MW_HEART_POINTS][2];", "",
         "#ifdef __cplusplus", "}", "#endif", ""]
    with open(out + ".h", "w", newline="\n") as f:
        f.write("\n".join(h))
    c = [gen, "// Drawn at any size by heart_raster.c; in every build with a vector logo",
         "// (logo_select.h MW_LOGO_HAS_VECTOR).",
         '#include "logo_select.h"', "#if MW_LOGO_HAS_VECTOR", '#include "%s.h"' % name, "",
         "const mw_heart_shape_t mw_heart_shapes[MW_HEART_SHAPES] = {"]
    for s in shapes:
        c.append("    {%d, %d, %d, %d, %d, %d, %d, %d}," % (s["rf"], s["rc"], s["sf"], s["sc"],
                                                         s["y0"], s["y1"], s["ymin"], s["ymax"]))
    c += ["};", "", "const mw_heart_ring_t mw_heart_rings[MW_HEART_RINGS] = {"]
    for i in range(0, len(rings), 8):
        c.append("    " + " ".join("{%d,%d}," % r for r in rings[i:i + 8]))
    c += ["};", "", "const mw_heart_stop_t mw_heart_stops[MW_HEART_STOPS] = {"]
    for i in range(0, len(stops), 4):
        c.append("    " + " ".join("{%d,%d,0x%02X,0x%02X,0x%02X}," % (p, a, *rgb)
                                    for p, a, rgb in stops[i:i + 4]))
    c += ["};", "", "const int16_t mw_heart_points[MW_HEART_POINTS][2] = {"]
    for i in range(0, len(points), 8):
        c.append("    " + " ".join("{%d,%d}," % p for p in points[i:i + 8]))
    c += ["};", "", "#endif", ""]
    with open(out + ".c", "w", newline="\n") as f:
        f.write("\n".join(c))


if __name__ == "__main__":
    main()
