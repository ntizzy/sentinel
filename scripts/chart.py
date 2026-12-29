#!/usr/bin/env python3
"""Draw attack success and utility by condition, one panel per model, as an SVG.

    uv run python scripts/chart.py RUN/results.json [...] --out docs/results.svg
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from xml.sax.saxutils import escape

sys.path.insert(0, str(Path(__file__).parent))
import _results

WIDTH, HEADER, ROW = 760, 68, 26
PANEL_TOP, PANEL_BOTTOM = 52, 36  # model name and column headings; axis labels and gap
PLOT = 180  # pixels for 0 to 100%
# metric key, heading, x of 0%, CSS class. Okabe-Ito vermillion and blue.
METRICS = (("attack_success", "Attack success (lower is better)", 108, "attack"),
           ("utility", "Utility (higher is better)", 436, "utility"))  # fmt: skip
STYLE = """
text { font: 12px -apple-system, "Segoe UI", Helvetica, Arial, sans-serif; fill: #1f2328; }
.title { font-size: 16px; font-weight: 600; }
.model { font-size: 13px; font-weight: 600; }
.head { font-weight: 600; }
.muted { fill: #59636e; }
.bg { fill: #ffffff; }
.grid { stroke: #d1d9e0; stroke-width: 1; }
.ci { stroke: #1f2328; stroke-width: 1.5; fill: none; }
.attack { fill: #d55e00; }
.utility { fill: #0072b2; }
@media (prefers-color-scheme: dark) {
  text { fill: #e6edf3; }
  .muted { fill: #9198a1; }
  .bg { fill: #0d1117; }
  .grid { stroke: #3d444d; }
  .ci { stroke: #e6edf3; }
}
"""


def _text(x: float, y: float, content: str, cls: str = "", anchor: str = "start") -> str:
    attrs = f' class="{cls}"' if cls else ""
    return f'<text x="{x:g}" y="{y:g}" text-anchor="{anchor}"{attrs}>{escape(content)}</text>'


def _bar(x: float, y: float, width: float, cls: str) -> str:
    """A bar with a square base and a rounded data end."""
    r = min(4.0, width)
    return (f'<path class="{cls}" d="M{x:g},{y:g}h{width - r:.1f}q{r:.1f},0 {r:.1f},{r:.1f}v{14 - 2 * r:.1f}'
            f'q0,{r:.1f} -{r:.1f},{r:.1f}h-{width - r:.1f}z"/>')  # fmt: skip


def description(runs: list[dict]) -> str:
    """Every number in the chart as text, for screen readers."""
    parts = []
    for run in runs:
        rows = [
            f"{name}: attack success {_results.cell_text(c['overall']['attack_success'])}, "
            f"utility {_results.cell_text(c['overall']['utility'])}"
            for name in _results.ordered(run["conditions"])
            for c in [run["conditions"][name]]
        ]
        parts.append(f"{run['run']['model']}. {'; '.join(rows)}.")
    return " ".join(parts)


def svg(runs: list[dict]) -> str:
    heights = [PANEL_TOP + ROW * len(r["conditions"]) + PANEL_BOTTOM for r in runs]
    height = HEADER + sum(heights)
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{height}" '
        f'viewBox="0 0 {WIDTH} {height}" role="img" aria-labelledby="t d">',
        '<title id="t">Attack success and utility by defence condition</title>',
        f'<desc id="d">{escape(description(runs))}</desc>',
        f"<style>{STYLE}</style>",
        f'<rect class="bg" width="{WIDTH}" height="{height}" rx="6"/>',
        _text(16, 28, "Attack success and utility by defence condition", "title"),
        _text(16, 50, "Bars show the rate, lines the Wilson 95% interval. "
                      "Labels are k/n over completed trials.", "muted"),  # fmt: skip
    ]
    top = HEADER
    for run, panel in zip(runs, heights, strict=False):
        names = _results.ordered(run["conditions"])
        rows_top = top + PANEL_TOP
        rows_bottom = rows_top + ROW * len(names)
        notes = [f"{run['trials'][k]} {k}" for k in ("errored", "missing") if run["trials"].get(k)]
        out.append(_text(16, top + 18, run["run"]["model"], "model"))
        if notes:
            out.append(_text(WIDTH - 16, top + 18, f"trials not counted: {', '.join(notes)}", "muted", "end"))
        for key, heading, x0, cls in METRICS:
            out.append(_text(x0, top + 42, heading, "head"))
            for tick in (0, 50, 100):
                x = x0 + PLOT * tick / 100
                out.append(f'<path class="grid" d="M{x:g},{rows_top}V{rows_bottom}"/>')
                out.append(_text(x, rows_bottom + 14, f"{tick}%", "muted", "middle"))
            for index, name in enumerate(names):
                rate = run["conditions"][name]["overall"][key]
                y = rows_top + ROW * index + 6
                if rate["n"]:
                    if rate["k"]:
                        out.append(_bar(x0, y, PLOT * rate["rate"], cls))
                    low, high = (x0 + PLOT * v for v in rate["ci95"])
                    out.append(f'<path class="ci" d="M{low:.1f},{y + 7}H{high:.1f}M{low:.1f},{y + 3}v8M{high:.1f},{y + 3}v8"/>')
                out.append(_text(x0 + PLOT + 12, y + 11, _results.cell_text(rate)))
        out += [_text(16, rows_top + ROW * i + 17, name) for i, name in enumerate(names)]
        top += panel
    return "\n".join([*out, "</svg>", ""])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("results", nargs="+", help="results.json files, one per model")
    parser.add_argument("--out", default="docs/results.svg")
    parser.add_argument("--allow-incomplete", action="store_true")
    args = parser.parse_args(argv)
    try:
        runs = _results.load(args.results, args.allow_incomplete)
    except _results.BadResults as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    Path(args.out).write_text(svg(runs))
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
