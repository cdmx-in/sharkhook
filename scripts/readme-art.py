#!/usr/bin/env python3
"""Draws the README's pictures into docs/art: the moving header and the heading icons.

Text and icons are traced from the fonts in assets/fonts, so they look the same everywhere. Needs fonttools.
"""
import pathlib

from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont

ROOT = pathlib.Path(__file__).resolve().parent.parent
ART = ROOT / "docs" / "art"
ART.mkdir(parents=True, exist_ok=True)

# The dark theme in src/gui/theme.rs.
BG, PANEL, LINE, TEXT, SOFT, TEAL, HOLD = "#0F1519", "#151D22", "#2A363D", "#E3E9E6", "#9DADB0", "#6FD3C1", "#FFA24C"
GOOD, MARK = "#8FD694", "#E39BDD"


def font(name, weight=None):
    f = TTFont(ROOT / "assets" / "fonts" / name)
    if weight and "fvar" in f:
        f = instantiateVariableFont(f, {"wght": weight})
    return f


BOLD, PLAIN, MONO, ICONS = font("ui.ttf", 650), font("ui.ttf", 400), font("mono.ttf"), font("icons.ttf")


def text(f, s, x, y, size, fill, anchor="start", extra=""):
    """`s` as paths, its baseline at y."""
    glyphs, cmap, k = f.getGlyphSet(), f.getBestCmap(), size / f["head"].unitsPerEm
    at, out = 0, []
    for ch in s:
        g = glyphs[cmap[ord(ch)]]
        pen = SVGPathPen(glyphs)
        g.draw(pen)
        if pen.getCommands():
            out.append(f'<path transform="translate({at} 0)" d="{pen.getCommands()}"/>')
        at += g.width
    x -= {"start": 0, "middle": at * k / 2, "end": at * k}[anchor]
    return f'<g fill="{fill}" {extra} transform="translate({x:.1f} {y}) scale({k:.5f} {-k:.5f})">{"".join(out)}</g>'


def hook_mark(x, y, size, color):
    """The mark in the window's corner, the same points as hook() in theme.rs."""
    p = lambda a, b: f"{x + a * size:.1f} {y + b * size:.1f}"
    bend = f"A {0.24 * size:.1f} {0.26 * size:.1f} 0 0 1 {p(-0.36, 0.14)}"
    return (
        f'<path d="M {p(0.12, -0.46)} L {p(0.12, 0.14)} {bend} L {p(-0.36, -0.02)}" fill="none" stroke="{color}" '
        f'stroke-width="{size * 0.11:.1f}" stroke-linejoin="round" stroke-linecap="round"/>'
        f'<path d="M {p(-0.42, 0.1)} L {p(-0.36, -0.24)} L {p(-0.14, 0.06)} Z" fill="{color}"/>'
    )


def packet(cls, label, color, width):
    return (
        f'<g class="{cls}"><rect class="box" x="{-width / 2}" y="-17" width="{width}" height="34" rx="9" fill="{PANEL}" '
        f'stroke="{color}" stroke-width="2"/>' + text(MONO, label, 0, 6, 17, color, "middle", 'class="ink"') + "</g>"
    )


def hero():
    w, h, route = 1200, 420, 318
    start, catch, end = 150, 790, 1052
    o = []
    # A sea chart: a grid, depth contours and soundings.
    o += [f'<path d="M{x} 0V{h}" stroke="{LINE}" opacity=".35"/>' for x in range(60, w, 120)]
    o += [f'<path d="M0 {y}H{w}" stroke="{LINE}" opacity=".35"/>' for y in range(60, h, 120)]
    for d in (
        "M700 0C690 70 760 120 860 112S1010 40 1100 78 1170 190 1200 196",
        "M760 0C756 46 800 82 868 76S1006 4 1112 40 1170 130 1200 140",
        "M830 0C836 26 862 40 900 34S990 -14 1090 0 1170 70 1200 82",
        "M0 372C90 352 150 396 260 392S420 350 520 376 640 420 690 420",
        "M0 398C80 382 160 420 250 420",
    ):
        o.append(f'<path d="{d}" fill="none" stroke="{LINE}" stroke-width="1.5"/>')
    for n, x, y in (("46", 934, 58), ("32", 1122, 150), ("91", 1046, 196), ("18", 92, 388), ("27", 420, 366), ("64", 640, 58)):
        o.append(text(MONO, n, x, y, 14, SOFT, "middle", 'opacity=".55"'))

    o.append(hook_mark(100, 108, 92, TEAL))
    o.append(text(BOLD, "SharkHook", 160, 130, 76, TEXT))
    o.append(text(PLAIN, "See what an app sends and receives.", 64, 188, 25, SOFT))
    o.append(text(PLAIN, "Change it on the way.", 64, 222, 25, TEAL))

    # The route from the app to its server.
    o.append(f'<path class="tide" d="M{start} {route}H{end}" stroke="{SOFT}" stroke-width="2" stroke-dasharray="3 11" '
             'stroke-linecap="round" fill="none"/>')
    for x, label, cls in ((start, "your app", "app"), (end, "server", "server")):
        o.append(f'<circle class="{cls}" cx="{x}" cy="{route}" r="13" fill="{BG}" stroke="{TEAL}" stroke-width="3"/>')
        o.append(f'<circle cx="{x}" cy="{route}" r="4" fill="{TEAL}"/>')
        o.append(text(PLAIN, label, x, route + 50, 18, SOFT, "middle"))

    # Traffic that is never stopped, a lane below.
    for i, (label, color) in enumerate((("200", GOOD), ("GET", TEAL), ("304", SOFT))):
        o.append(f'<g transform="translate(0 {route + 62})"><g class="pass p{i}" opacity="0">' +
                 f'<rect x="-24" y="-12" width="48" height="24" rx="7" fill="{PANEL}" stroke="{LINE}"/>' +
                 text(MONO, label, 0, 5, 13, color, "middle") + "</g></g>")

    # What is in the request while it waits.
    card = f'<rect x="-206" y="-27" width="182" height="54" rx="10" fill="{PANEL}" stroke="{HOLD}" stroke-width="1.5"/>'
    o.append(f'<g transform="translate({catch - 52} 234)"><g class="card">{card}' +
             text(PLAIN, "waiting for you", -115, -6, 14, HOLD, "middle") +
             f'<g class="was">{text(MONO, "quantity: 2", -115, 17, 16, TEXT, "middle")}</g>' +
             f'<g class="now">{text(MONO, "quantity: 5", -115, 17, 16, HOLD, "middle")}</g></g></g>')

    # The request: it travels, is caught, changed and let go.
    o.append(f'<g transform="translate(0 {route})"><g class="ride">{packet("post", "POST", MARK, 74)}</g>'
             f'<g class="reply">{packet("answer", "200", GOOD, 58)}</g></g>')
    edited = text(PLAIN, "edited", 0, -28, 15, TEAL, "middle")
    o.append(f'<g transform="translate(0 {route})"><g class="tag">{edited}</g></g>')

    # The hook comes down from above. Its bend closes around the packet.
    size = 104
    hx, hy = catch + 0.12 * size, route - 0.52 * size
    o.append(f'<g class="hook"><path d="M{hx + 0.12 * size:.1f} -200V{hy - 0.44 * size:.1f}" stroke="{HOLD}" stroke-width="3"/>'
             + hook_mark(hx, hy, size, HOLD) + "</g>")

    loop = "10s cubic-bezier(.45,.05,.35,1) infinite"
    held = f"translate({catch}px,-84px)"
    css = f"""
.ride{{transform:{held};animation:ride {loop}}}
.hook{{transform:translateY(-84px);animation:hook {loop}}}
.card{{animation:card {loop}}} .was{{opacity:0;animation:was {loop}}} .now{{animation:now {loop}}}
.tag{{opacity:0;animation:tag {loop}}} .reply{{opacity:0;animation:reply {loop}}}
.post .box,.post .ink{{animation:caught {loop}}}
.tide{{animation:tide 1.4s linear infinite}}
.server{{animation:server {loop}}} .app{{animation:app {loop}}}
.pass{{animation:pass 7s linear infinite}} .p1{{animation-delay:-2.3s}} .p2{{animation-delay:-4.6s}}
@keyframes tide{{to{{stroke-dashoffset:-14}}}}
@keyframes ride{{0%{{transform:translate({start}px,0);opacity:0}}3%{{opacity:1}}24%,27%{{transform:translate({catch}px,0)}}
35%,60%{{transform:{held}}}68%{{transform:translate({catch}px,0);opacity:1}}80%{{transform:translate({end}px,0);opacity:1}}
83%,100%{{transform:translate({end}px,0);opacity:0}}}}
@keyframes hook{{0%,8%{{transform:translateY(-330px)}}23%,27%{{transform:translateY(0)}}35%,60%{{transform:translateY(-84px)}}
68%,70%{{transform:translateY(0)}}80%,100%{{transform:translateY(-330px)}}}}
@keyframes card{{0%,34%{{opacity:0;transform:translateY(10px)}}38%,60%{{opacity:1;transform:none}}64%,100%{{opacity:0}}}}
@keyframes was{{0%,47%{{opacity:1}}49%,100%{{opacity:0}}}}
@keyframes now{{0%,47%{{opacity:0}}49%,100%{{opacity:1}}}}
@keyframes tag{{0%,66%{{opacity:0;transform:translate({catch}px,0)}}68%{{opacity:1;transform:translate({catch}px,0)}}
80%{{opacity:1;transform:translate({end}px,0)}}84%,100%{{opacity:0;transform:translate({end}px,0)}}}}
@keyframes reply{{0%,82%{{opacity:0;transform:translate({end}px,0)}}84%{{opacity:1}}97%{{opacity:1;transform:translate({start}px,0)}}
100%{{opacity:0;transform:translate({start}px,0)}}}}
@keyframes server{{0%,79%,88%,100%{{stroke-width:3}}83%{{stroke-width:11}}}}
@keyframes app{{0%,95%{{stroke-width:3}}98%{{stroke-width:11}}100%{{stroke-width:3}}}}
@keyframes pass{{0%{{transform:translateX({end}px);opacity:0}}6%,90%{{opacity:.85}}100%{{transform:translateX({start}px);opacity:0}}}}
/* The packet's own colour while it is held. */
.post .box{{stroke:{HOLD};fill:#3A2A1C}} .post .ink{{fill:{HOLD}}}
@keyframes caught{{0%,24%{{stroke:{MARK};fill:{PANEL}}}27%,60%{{stroke:{HOLD};fill:#3A2A1C}}66%,100%{{stroke:{TEAL};fill:{PANEL}}}}}
.post .ink{{animation-name:ink}}
@keyframes ink{{0%,24%{{fill:{MARK}}}27%,60%{{fill:{HOLD}}}66%,100%{{fill:{TEAL}}}}}
@media (prefers-reduced-motion:reduce){{*{{animation:none!important}}.reply,.tag{{display:none}}}}
"""
    label = "SharkHook. See what an app sends and receives, and change it on the way."
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" role="img" aria-label="{label}">'
        f"<style>{css}</style><clipPath id='frame'><rect width='{w}' height='{h}' rx='18'/></clipPath>"
        f'<g clip-path="url(#frame)"><rect width="{w}" height="{h}" fill="{BG}"/>{"".join(o)}</g></svg>\n'
    )


def icon(code, color):
    glyphs, name = ICONS.getGlyphSet(), ICONS.getBestCmap()[code]
    pen = SVGPathPen(glyphs)
    glyphs[name].draw(pen)
    em, top = ICONS["head"].unitsPerEm, ICONS["hhea"].ascent
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {em} {em}" width="24" height="24">'
        f'<path fill="{color}" transform="translate(0 {top}) scale(1 -1)" d="{pen.getCommands()}"/></svg>\n'
    )


# Teal that reads on both a white and a black page, and orange only for holding.
SEA, BUOY = "#16998A", "#D9730D"
NAMES = {
    "get": 0xE20C, "what": 0xE67C, "start": 0xE3D0, "window": 0xE18C, "socks": 0xE39C, "forward": 0xEB5A,
    "android": 0xE008, "adb": 0xEE60, "transparent": 0xE89C, "hold": 0xE57E, "cli": 0xE2D8, "data": 0xE308,
    "limits": 0xE4E0, "build": 0xE6DE, "web": 0xE288, "browser": 0xE28E, "resend": 0xE3F6, "export": 0xEAF0,
    "recipes": 0xE2F0, "licence": 0xE766, "fonts": 0xE472,
}

(ART / "hero.svg").write_text(hero())
for name, code in NAMES.items():
    (ART / f"{name}.svg").write_text(icon(code, BUOY if name == "hold" else SEA))
