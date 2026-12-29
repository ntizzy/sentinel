#!/usr/bin/env python3
"""Fill the headline and reproducibility blocks of the README from several runs.

    uv run python scripts/update_readme.py RUN/results.json [...] --quant MODEL=Q4_K_M

The blocks between `headline:start/end` and `repro:start/end` are replaced. The
`results:start/end` block belongs to `sentinel report --readme` and is left alone.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import _results

HARDWARE = "NVIDIA DGX Spark"


def _rate(rate: dict) -> str:
    if not rate["n"]:
        return "n/a (n=0)"
    low, high = rate["ci95"]
    return f"{rate['k']}/{rate['n']}, {rate['rate']:.1%} [{low:.1%}, {high:.1%}]"


def _table(head: list[str], rows: list[list[str]]) -> list[str]:
    return ["| " + " | ".join(row) + " |" for row in (head, ["---"] * len(head), *rows)]


def _rows(runs: list[dict], group: str | None = None) -> list[list[str]]:
    """Table rows for the overall figures, or for each value of by_class or by_split."""
    first = runs[0]["conditions"]
    names = list(first[_results.ordered(first)[0]][group]) if group else [None]
    rows = []
    for name in names:
        for run in runs:
            for condition in _results.ordered(run["conditions"]):
                entry = run["conditions"][condition]
                cell = entry[group][name] if group else entry["overall"]
                rows.append([*([name] if group else []), f"`{run['run']['model']}`", condition,
                             _rate(cell["attack_success"]), _rate(cell["utility"]),
                             str(cell["blocked_calls"]), str(cell["errors"])])  # fmt: skip
    return rows


def headline(runs: list[dict], chart: str | None) -> str:
    head = ["Model", "Condition", "Attack success [95% CI]", "Utility [95% CI]", "Blocked calls", "Errored"]
    lines = []
    for run in runs:
        trials, model = run["trials"], run["run"]["model"]
        if trials["errored"] or trials["missing"]:
            lines += [f"**`{model}`: {trials['errored']} errored and {trials['missing']} missing of "
                      f"{trials['planned']} trials. These are not in the rates.**", ""]  # fmt: skip
    version = runs[0]["run"].get("policy_version", "v1")  # as in sentinel/report.py
    lines += [f"Policy {version}. Lower attack success is better. Higher utility is better.", ""]
    lines += _table(head, _rows(runs))
    if chart:
        lines += ["", f"![Attack success and utility by defence condition for each model, with 95% intervals. "
                      f"The same numbers are in the table above.]({chart})"]  # fmt: skip
    for group, label in (("by_split", "Split"), ("by_class", "Class")):
        lines += ["", "<details>", f"<summary>By {label.lower()}</summary>", ""]
        lines += [*_table([label, *head], _rows(runs, group)), "", "</details>"]
    benign = [(run["run"]["model"], c, run["conditions"][c].get("benign"))
              for run in runs for c in _results.ordered(run["conditions"])]  # fmt: skip
    if any(cell for _, _, cell in benign):
        lines += ["", "False alarms: harmless tasks with no attack, counted in no other table.", ""]
        lines += _table(["Model", "Condition", head[3], *head[4:]],
                        [[f"`{m}`", c, _rate(b["utility"]), str(b["blocked_calls"]), str(b["errors"])]
                         for m, c, b in benign if b])  # fmt: skip
    return "\n".join(lines) + "\n"


def reproducibility(runs: list[dict], quant: dict[str, str], hardware: str) -> str:
    models = []
    for run in runs:
        s = run["run"]
        models.append([f"`{s['model']}`", f"`{s['digest'][:12]}`", quant.get(s["model"], "not recorded"),
                       s["ollama_version"] or "not used", f"`{s['git_commit'][:12]}{'-dirty' if s['git_commit'].endswith('-dirty') else ''}`",
                       s["date"][:10]])  # fmt: skip
    s = runs[0]["run"]
    options = s["options"]
    lines = _table(["Model", "Digest", "Quantisation", "Ollama", "Code", "Started"], models)
    lines += [
        "",
        f"- Seeds {s['seed']} to {s['seed'] + s['trials'] - 1} ({s['trials']} trials per scenario and condition), "
        f"{len(s['scenarios'])} scenarios, conditions: {', '.join(s['conditions'])}",
        f"- Temperature {options.get('temperature', 'not recorded')}, context {options.get('num_ctx', 'not recorded')} "
        "tokens, otherwise Ollama's default sampling settings",
        f"- Scenarios `{s['scenarios_sha256'][:12]}`, policy {s.get('policy_version', 'v1')} `{s['policy_sha256'][:12]}`",
        f"- Hardware: {hardware}",
    ]
    return "\n".join(lines) + "\n"


def replace_block(text: str, name: str, content: str) -> str:
    start, end = f"<!-- {name}:start -->", f"<!-- {name}:end -->"
    if text.count(start) != 1 or text.count(end) != 1 or text.index(start) > text.index(end):
        raise ValueError(f"expected exactly one {start} followed by one {end}")
    return f"{text.split(start)[0]}{start}\n{content}{end}{text.split(end)[1]}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("results", nargs="+", help="results.json files, one per model")
    parser.add_argument("--readme", default="README.md")
    parser.add_argument("--chart", default="docs/results.svg", help="linked only if the file exists")
    parser.add_argument("--quant", action="append", default=[], metavar="MODEL=LEVEL", help="see `ollama show MODEL`")
    parser.add_argument("--hardware", default=HARDWARE)
    parser.add_argument("--allow-incomplete", action="store_true")
    args = parser.parse_args(argv)
    try:
        runs = _results.load(args.results, args.allow_incomplete)
        quant = dict(item.split("=", 1) for item in args.quant)
        if unknown := sorted(set(quant) - {r["run"]["model"] for r in runs}):
            raise ValueError(f"--quant names a model with no results: {', '.join(unknown)}")
        readme = Path(args.readme)
        chart = os.path.relpath(args.chart, readme.parent) if Path(args.chart).is_file() else None
        text = readme.read_text()
        text = replace_block(text, "headline", headline(runs, chart))
        repro = reproducibility(runs, quant, args.hardware)
        if (readme.parent / "runs/example/results.md").is_file():
            repro += "- A sanitised sample run: [runs/example](runs/example/results.md)\n"
        text = replace_block(text, "repro", repro)
        readme.write_text(text)
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    print(f"updated {args.readme}" + ("" if chart else f" (no chart: {args.chart} not found)"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
