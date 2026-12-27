#!/usr/bin/env python3
"""
bitstort logo generator
-----------------------
Concept: the bistort (Persicaria bistorta), a wildflower known for its
characteristically twisted root. Here the twisted root becomes a corkscrew
of circuit trace ending in a via pad, the stem is a twisted pair of data
lines (pink + teal), and the flower head is rendered as a cluster of
pixel "bits". Tagline: fleet management for SWUpdate.

Generates:
  bitstort-mark.svg        (icon only, transparent bg)
  bitstort-badge-dark.svg  (icon in dark rounded badge)
  bitstort-logo-dark.svg   (badge + light wordmark)
  bitstort-logo-light.svg  (icon + dark wordmark)
"""

import math, random, os

# ---------------------------------------------------------------- palette
PINK_DEEP   = "#C22E77"   # flower base
PINK_MID    = "#EE6FAE"   # flower mid / strand 1
PINK_LIGHT  = "#F7A8CC"   # flower tip
PINK_WORD   = "#E85D9E"
TEAL        = "#2FBFA3"   # circuit / strand 2
BADGE_BG    = "#0E1626"
BADGE_EDGE  = "#26344E"
INK_LIGHT   = "#EDF2F9"   # wordmark on dark
INK_DARK    = "#152238"   # wordmark on light
GRAY_SUB    = "#8FA0B8"

FONT = "Noto Sans, DejaVu Sans, Verdana, sans-serif"

CX = 256  # mark centerline

# ---------------------------------------------------------------- helpers
def lerp_color(c1, c2, t):
    a = [int(c1[i:i+2], 16) for i in (1, 3, 5)]
    b = [int(c2[i:i+2], 16) for i in (1, 3, 5)]
    return "#%02X%02X%02X" % tuple(round(a[i] + (b[i] - a[i]) * t) for i in range(3))

def flower_color(t):
    """t: 0 at tip -> 1 at base."""
    if t < 0.5:
        return lerp_color(PINK_LIGHT, PINK_MID, t / 0.5)
    return lerp_color(PINK_MID, PINK_DEEP, (t - 0.5) / 0.5)

# ---------------------------------------------------------------- flower
def flower_tiles():
    """Pixel cluster: pointed-oval spike, rows of rounded tiles."""
    rnd = random.Random(42)
    y0, y1, wmax = 82, 252, 58
    step, tile, gap = 15.5, 12.5, 16
    out = []
    y = y0
    while y <= y1:
        t = (y - y0) / (y1 - y0)
        w = wmax * (t ** 0.62) * (0.82 + 0.18 * t)
        n = int(w // gap)
        for j in range(-n, n + 1):
            x = CX + j * gap
            dx = abs(x - CX)
            # organic ragged edge, deterministic
            if dx > w - 13 and rnd.random() < 0.45:
                continue
            # a few interior "dead bits" near the base for texture
            if t > 0.55 and rnd.random() < 0.07:
                continue
            out.append((x, y, flower_color(t), tile))
        y += step
    return out

def flower_svg():
    parts = []
    for x, y, col, tile in flower_tiles():
        parts.append(
            f'<rect x="{x - tile/2:.1f}" y="{y - tile/2:.1f}" '
            f'width="{tile}" height="{tile}" rx="3.5" fill="{col}"/>')
    # a couple of loose "bit" pixels drifting off the tip
    parts.append(f'<rect x="{CX+44}" y="{70}" width="9" height="9" rx="2.5" fill="{PINK_LIGHT}" opacity="0.85"/>')
    parts.append(f'<rect x="{CX-52}" y="{104}" width="9" height="9" rx="2.5" fill="{PINK_MID}" opacity="0.8"/>')
    parts.append(f'<rect x="{CX+62}" y="{128}" width="9" height="9" rx="2.5" fill="{PINK_MID}" opacity="0.65"/>')
    return "\n".join(parts)

# ---------------------------------------------------------------- stem (twisted pair)
def strand_points(phase, n=90):
    y0, y1, amp, cycles = 250, 376, 13.5, 1.3
    pts = []
    for i in range(n + 1):
        t = i / n
        y = y0 + (y1 - y0) * t
        x = CX + amp * math.sin(2 * math.pi * cycles * t + phase)
        pts.append((x, y))
    return pts

def polyline(pts):
    return "M " + " L ".join(f"{x:.1f},{y:.1f}" for x, y in pts)

def stem_svg():
    s1 = polyline(strand_points(0.0))
    s2 = polyline(strand_points(math.pi))
    return (
        f'<path d="{s1}" fill="none" stroke="{PINK_MID}" stroke-width="9" '
        f'stroke-linecap="round" stroke-linejoin="round"/>'
        f'<path d="{s2}" fill="none" stroke="{TEAL}" stroke-width="9" '
        f'stroke-linecap="round" stroke-linejoin="round"/>')

# ---------------------------------------------------------------- trace branches + pads
def branch_svg(bg=None):
    """Two 45-degree circuit branches off the stem, ending in square pads.
    If bg is given, pads are filled with bg (badge style); else stroked."""
    # strand-1 x at given y
    def x1(y):
        y0, y1, amp, cycles = 250, 376, 13.5, 1.3
        t = (y - y0) / (y1 - y0)
        return CX + amp * math.sin(2 * math.pi * cycles * t)
    def x2(y):
        return CX - (x1(y) - CX)

    parts = []
    # left branch: from strand 1, out to the left
    ys = 306
    xs = x1(ys)
    parts.append(f'<path d="M {xs:.1f},{ys} L {xs-22:.1f},{ys+22} L {xs-58:.1f},{ys+22}" '
                 f'fill="none" stroke="{TEAL}" stroke-width="6" stroke-linecap="round" stroke-linejoin="round"/>')
    px, py = xs - 66, ys + 22
    # right branch: from strand 2, out to the right
    yr = 336
    xr = x2(yr)
    parts.append(f'<path d="M {xr:.1f},{yr} L {xr+22:.1f},{yr+22} L {xr+54:.1f},{yr+22}" '
                 f'fill="none" stroke="{PINK_MID}" stroke-width="6" stroke-linecap="round" stroke-linejoin="round"/>')
    px2, py2 = xr + 62, yr + 22

    for (cxp, cyp, col) in [(px, py, TEAL), (px2, py2, PINK_MID)]:
        s = 8  # half size
        if bg:
            parts.append(f'<rect x="{cxp-s}" y="{cyp-s}" width="{2*s}" height="{2*s}" rx="3" fill="{col}"/>')
            parts.append(f'<rect x="{cxp-s+5}" y="{cyp-s+5}" width="{2*s-10}" height="{2*s-10}" rx="1.5" fill="{bg}"/>')
        else:
            parts.append(f'<rect x="{cxp-s}" y="{cyp-s}" width="{2*s}" height="{2*s}" rx="3" '
                         f'fill="none" stroke="{col}" stroke-width="4.5"/>')
    return "\n".join(parts)

# ---------------------------------------------------------------- twisted root
def root_svg(bg=None):
    """Corkscrew root: helix with decaying amplitude and tapering weight,
    ending in a circular via pad."""
    y0, y1 = 376, 448
    turns, phases = 1.6, 0.0
    N = 140
    pts = []
    for i in range(N + 1):
        t = i / N
        y = y0 + (y1 - y0) * t
        amp = 17 * (1 - 0.62 * t)
        x = CX + amp * math.sin(2 * math.pi * turns * t + phases - math.pi / 2)
        pts.append((x, y, t))

    # draw as segments with tapering stroke width (9 -> 4)
    parts = []
    seg = 14
    for i in range(0, N, seg):
        chunk = pts[i:i + seg + 1]
        t = chunk[0][2]
        wdt = 9 - 5 * t
        d = "M " + " L ".join(f"{x:.1f},{y:.1f}" for x, y, _ in chunk)
        parts.append(f'<path d="{d}" fill="none" stroke="{TEAL}" stroke-width="{wdt:.1f}" '
                     f'stroke-linecap="round" stroke-linejoin="round"/>')
    # root hairs: two tiny 45° twitches
    parts.append(f'<path d="M {CX-10},414 L {CX-26},428" fill="none" stroke="{TEAL}" stroke-width="4" stroke-linecap="round"/>')
    parts.append(f'<path d="M {CX+9},432 L {CX+24},444" fill="none" stroke="{TEAL}" stroke-width="4" stroke-linecap="round"/>')
    # via pad at the root tip
    ex, ey = pts[-1][0], pts[-1][1] + 12
    if bg:
        parts.append(f'<circle cx="{ex:.1f}" cy="{ey:.1f}" r="11" fill="{TEAL}"/>')
        parts.append(f'<circle cx="{ex:.1f}" cy="{ey:.1f}" r="4.5" fill="{bg}"/>')
    else:
        parts.append(f'<circle cx="{ex:.1f}" cy="{ey:.1f}" r="11" fill="none" stroke="{TEAL}" stroke-width="5"/>')
    return "\n".join(parts)

# ---------------------------------------------------------------- assemblies
def mark_inner(bg=None):
    return "\n".join([flower_svg(), stem_svg(), branch_svg(bg), root_svg(bg)])

def write(path, content):
    with open(path, "w") as f:
        f.write(content)
    print("wrote", path)

os.chdir(os.path.dirname(os.path.abspath(__file__)))

# 1) icon only, transparent
write("bitstort-mark.svg", f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">
{mark_inner(None)}
</svg>''')

# 2) badge (dark)
write("bitstort-badge-dark.svg", f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">
<rect x="8" y="8" width="496" height="496" rx="112" fill="{BADGE_BG}" stroke="{BADGE_EDGE}" stroke-width="3"/>
<g transform="translate(0,8)">
{mark_inner(BADGE_BG)}
</g>
</svg>''')

# 3) full logo on dark
def wordmark(ink_main, ink_sub, tagline_col):
    return f'''<text x="0" y="0" font-family="{FONT}" font-weight="800" font-size="118"
 text-anchor="start" letter-spacing="-2"><tspan fill="{ink_main}">bit</tspan><tspan fill="{ink_sub}">stort</tspan></text>
<text x="4" y="62" font-family="{FONT}" font-weight="500" font-size="34"
 letter-spacing="4.5" fill="{tagline_col}">SWUPDATE FLEET MANAGEMENT</text>'''

write("bitstort-logo-dark.svg", f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1660 512">
<g transform="translate(24,0)">
<rect x="8" y="8" width="496" height="496" rx="112" fill="{BADGE_BG}" stroke="{BADGE_EDGE}" stroke-width="3"/>
<g transform="translate(0,8)">
{mark_inner(BADGE_BG)}
</g>
</g>
<g transform="translate(600,262)">
{wordmark(PINK_WORD, INK_LIGHT, TEAL)}
</g>
</svg>''')

# 4) full logo on light
write("bitstort-logo-light.svg", f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1660 512">
<g transform="translate(24,0)">
{mark_inner(None)}
</g>
<g transform="translate(600,262)">
{wordmark(PINK_WORD, INK_DARK, "#5E6C84")}
</g>
</svg>''')

print("done")