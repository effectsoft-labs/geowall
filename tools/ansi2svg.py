#!/usr/bin/env python3
"""Render ANSI terminal text (e.g. `tmux capture-pane -e`) as an SVG
terminal window. Used to build the README screenshots.

usage: ansi2svg.py [--title T] [--cols N] input.ansi output.svg
"""

import argparse
import html
import re

FG, BG = "#d4d4d4", "#1e1e1e"
COLORS = {
    0: "#3b3b3b", 1: "#f47174", 2: "#8fd18f", 3: "#e5c07b",
    4: "#6cb6ff", 5: "#d38aea", 6: "#56d4dd", 7: "#d4d4d4",
}
FONT = "ui-monospace, SFMono-Regular, Menlo, Consolas, 'DejaVu Sans Mono', monospace"
SIZE, CW, LH, PAD, BAR = 14, 8.4, 19, 16, 32

TOKEN = re.compile(r"\x1b\[([0-9;]*)([A-Za-z])|([^\x1b]+)|\x1b.")


def color(n):
    if n < 8:
        return COLORS[n]
    if n < 16:
        return COLORS[n - 8]
    if n >= 232:
        v = 8 + (n - 232) * 10
        return "#%02x%02x%02x" % (v, v, v)
    n -= 16
    return "#%02x%02x%02x" % tuple((0, 95, 135, 175, 215, 255)[x] for x in (n // 36, n // 6 % 6, n % 6))


def apply_sgr(state, params):
    codes = [int(p) if p else 0 for p in params.split(";")] if params else [0]
    i = 0
    while i < len(codes):
        c = codes[i]
        if c == 0:
            state.update(fg=None, bg=None, bold=False, dim=False, rev=False)
        elif c == 1:
            state["bold"] = True
        elif c == 2:
            state["dim"] = True
        elif c == 7:
            state["rev"] = True
        elif c == 22:
            state.update(bold=False, dim=False)
        elif c == 27:
            state["rev"] = False
        elif 30 <= c <= 37:
            state["fg"] = COLORS[c - 30]
        elif 90 <= c <= 97:
            state["fg"] = COLORS[c - 90]
        elif 40 <= c <= 47:
            state["bg"] = COLORS[c - 40]
        elif c in (38, 48) and i + 2 < len(codes) and codes[i + 1] == 5:
            state["fg" if c == 38 else "bg"] = color(codes[i + 2])
            i += 2
        elif c == 39:
            state["fg"] = None
        elif c == 49:
            state["bg"] = None
        i += 1


def parse(text):
    """-> list of lines, each a list of (string, style dict)."""
    state = dict(fg=None, bg=None, bold=False, dim=False, rev=False)
    lines = []
    for raw in text.rstrip("\n").split("\n"):
        runs = []
        for params, cmd, chunk in TOKEN.findall(raw):
            if chunk:
                runs.append((chunk.replace("\t", "    "), dict(state)))
            elif cmd == "m":
                apply_sgr(state, params)
        lines.append(runs)
    return lines


def render(lines, title, cols):
    width = PAD * 2 + cols * CW
    height = BAR + PAD + len(lines) * LH + PAD // 2
    out = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d">'
        % (width, height, width, height),
        '<rect width="100%%" height="100%%" rx="10" fill="%s"/>' % BG,
        '<rect width="100%%" height="%d" rx="10" fill="#2d2d2d"/>' % BAR,
        '<rect y="%d" width="100%%" height="10" fill="#2d2d2d"/>' % (BAR - 10),
    ]
    for i, c in enumerate(("#ff5f57", "#febc2e", "#28c840")):
        out.append('<circle cx="%d" cy="%d" r="6" fill="%s"/>' % (20 + i * 20, BAR // 2, c))
    out.append('<text x="%d" y="%d" fill="#9a9a9a" font-family="%s" font-size="13" '
               'text-anchor="middle">%s</text>' % (width / 2, BAR // 2 + 4, FONT, html.escape(title)))
    out.append('<g font-family="%s" font-size="%d" xml:space="preserve">' % (FONT, SIZE))
    for row, runs in enumerate(lines):
        top = BAR + PAD // 2 + row * LH
        col = 0
        for text, st in runs:
            text = text[: max(0, cols - col)]
            if not text:
                continue
            fg, bg = st["fg"] or FG, st["bg"]
            if st["rev"]:
                fg, bg = bg or BG, fg
            x = PAD + col * CW
            if bg:
                out.append('<rect x="%.1f" y="%d" width="%.1f" height="%d" fill="%s" '
                           'shape-rendering="crispEdges"/>'
                           % (x, top, len(text) * CW, LH, bg))
            if text.strip():
                attrs = ' font-weight="bold"' if st["bold"] else ""
                if st["dim"]:
                    attrs += ' opacity="0.6"'
                out.append('<text x="%.1f" y="%.1f" fill="%s" textLength="%.1f" '
                           'lengthAdjust="spacingAndGlyphs"%s>%s</text>'
                           % (x, top + LH * 0.74, fg, len(text) * CW, attrs,
                              html.escape(text).replace(" ", " ")))  # renderers collapse spaces
            col += len(text)
    out.append("</g></svg>")
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("input")
    ap.add_argument("output")
    ap.add_argument("--title", default="")
    ap.add_argument("--cols", type=int, default=0)
    args = ap.parse_args()
    with open(args.input, encoding="utf-8") as fh:
        lines = parse(fh.read())
    while lines and not any(t.strip() or s["bg"] or s["rev"] for t, s in lines[-1]):
        lines.pop()
    cols = args.cols or max((sum(len(t) for t, _ in ln) for ln in lines), default=80)
    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write(render(lines, args.title, cols))


if __name__ == "__main__":
    main()
