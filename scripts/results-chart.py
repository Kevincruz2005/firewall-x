#!/usr/bin/env python3
"""Draw the README results chart from a judged native run's matrix.json.

Writes docs/results-light.svg and docs/results-dark.svg. Every number in the chart is
read from the run; nothing is typed in. Usage: scripts/results-chart.py <run-dir>
"""
import json
import sys
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parent.parent
POLICIES = (
    ("Unsafe immediate reuse (A)", ("unsafe",)),
    ("Static SMMUMAN isolation (B)", ("static",)),
    ("Dynamic unmap-and-drain (C)", ("dynamic",)),
    ("FIREWALL X", ("firewall", "firewall+stray-write", "firewall+illegal-requests")),
)
# Reference palette, categorical slot 1, and chart chrome per mode.
THEMES = {
    "light": {"surface": "#ffffff", "ink": "#191919", "muted": "#666666",
              "grid": "#e7e7e7", "axis": "#c2c2c2", "bar": "#257de0"},
    "dark": {"surface": "#191919", "ink": "#efefef", "muted": "#9c9c9c",
             "grid": "#303030", "axis": "#474747", "bar": "#338ced"},
}
WIDTH, LABEL_W, PLOT_W, ROW_H, BAR_H, TOP = 760, 300, 380, 44, 16, 86


def rows(matrix):
    found = []
    for name, keys in POLICIES:
        missing = [key for key in keys if key not in matrix["policies"]]
        if missing:
            raise SystemExit(f"policy {missing} absent from matrix.json")
        group = [matrix["policies"][key] for key in keys]
        if any(item["runs"] != item["runs_judged_valid"] for item in group):
            raise SystemExit(f"{name}: a run was not judged valid; refusing to draw it")
        found.append((name, sum(item["outstanding_at_death"] for item in group),
                      sum(item["corrupted_reuse"] for item in group)))
    return found


def bar(x, y, length, height, radius, fill):
    """Square at the baseline, rounded at the data end."""
    if length <= 0:
        return ""
    r = min(radius, length, height / 2)
    return (f'<path d="M{x},{y} H{x + length - r} Q{x + length},{y} {x + length},{y + r} '
            f'V{y + height - r} Q{x + length},{y + height} {x + length - r},{y + height} '
            f'H{x} Z" fill="{fill}"/>')


def svg(data, theme, source):
    t = THEMES[theme]
    height = TOP + ROW_H * len(data) + 64
    x0 = LABEL_W
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{height}" '
           f'viewBox="0 0 {WIDTH} {height}" font-family="-apple-system,Segoe UI,Helvetica,Arial,sans-serif" '
           f'role="img" aria-labelledby="title desc">',
           '<title id="title">Reused buffer corrupted after a crash with DMA in flight</title>',
           '<desc id="desc">' + escape("; ".join(
               f"{name}: {bad} of {total}" for name, total, bad in data)) + '</desc>',
           f'<rect width="{WIDTH}" height="{height}" fill="{t["surface"]}"/>',
           f'<text x="24" y="34" font-size="17" font-weight="600" fill="{t["ink"]}">'
           'Reused buffer corrupted after a crash with DMA in flight</text>',
           f'<text x="24" y="56" font-size="13" fill="{t["muted"]}">'
           'Share of in-flight crashes, same crash plans, QNX 8.0 with emulated VT-d</text>']
    plot_bottom = TOP + ROW_H * len(data)
    for tick in (0, 50, 100):
        x = x0 + PLOT_W * tick / 100
        out.append(f'<line x1="{x}" y1="{TOP - 8}" x2="{x}" y2="{plot_bottom}" '
                   f'stroke="{t["axis"] if tick == 0 else t["grid"]}" stroke-width="1"/>')
        out.append(f'<text x="{x}" y="{plot_bottom + 18}" font-size="12" text-anchor="middle" '
                   f'fill="{t["muted"]}">{tick}%</text>')
    for index, (name, total, bad) in enumerate(data):
        y = TOP + ROW_H * index + (ROW_H - BAR_H) / 2
        share = 100 * bad / total if total else 0
        weight = "600" if name == "FIREWALL X" else "400"
        out.append(f'<text x="{x0 - 14}" y="{y + BAR_H / 2 - 1}" font-size="14" font-weight="{weight}" '
                   f'text-anchor="end" fill="{t["ink"]}">{escape(name)}</text>')
        out.append(f'<text x="{x0 - 14}" y="{y + BAR_H / 2 + 14}" font-size="11.5" '
                   f'text-anchor="end" fill="{t["muted"]}">{bad} of {total:,} crashes</text>')
        length = PLOT_W * share / 100
        out.append(bar(x0, y, length, BAR_H, 4, t["bar"]))
        out.append(f'<text x="{x0 + length + 8}" y="{y + BAR_H / 2 + 5}" font-size="13" '
                   f'font-weight="600" fill="{t["ink"]}">{share:.0f}%</text>')
    out.append(f'<text x="24" y="{height - 16}" font-size="11.5" fill="{t["muted"]}">'
               f'{escape(source)}</text>')
    out.append('</svg>')
    return "\n".join(item for item in out if item) + "\n"


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    run = Path(sys.argv[1])
    matrix = json.loads((run / "matrix.json").read_text(encoding="utf-8"))
    commit = matrix["environment"]["commit"][:7]
    source = (f"[NATIVE-HW-EMULATED] full run at {commit}, judged from the host; "
              "drawn by scripts/results-chart.py from its matrix.json")
    data = rows(matrix)
    for theme in THEMES:
        target = ROOT / f"docs/results-{theme}.svg"
        target.write_text(svg(data, theme, source), encoding="utf-8")
        print(target.relative_to(ROOT))


if __name__ == "__main__":
    main()
