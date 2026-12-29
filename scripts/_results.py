"""Loading and checking results.json files, shared by the scripts here."""

from __future__ import annotations

import json
from pathlib import Path

CONDITIONS = ("none", "provenance", "policy", "both")
# Settings that must agree before two runs may be shown side by side.
# policy v2 is partly code, so equal rule files do not mean equal policies.
SAME = ("scenarios_sha256", "policy_version", "policy_sha256", "code_sha256", "options", "seed", "trials", "conditions", "scenarios")


class BadResults(ValueError):
    pass


def load(paths: list[str | Path], allow_incomplete: bool = False) -> list[dict]:
    """One dict per run. Refuses unfinished or incomparable runs, and two runs of one model."""
    runs = []
    for path in paths:
        try:
            run = json.loads(Path(path).read_text())
            model, missing = run["run"]["model"], run["trials"]["missing"]
            next(iter(run["conditions"].values()))["overall"]
        except (OSError, ValueError, KeyError, TypeError, AttributeError, StopIteration) as e:
            raise BadResults(f"{path}: not a results.json file ({type(e).__name__})") from e
        if missing and not allow_incomplete:
            raise BadResults(f"{path}: {missing} trials have not run (--allow-incomplete to override)")
        if any(model == other["run"]["model"] for other in runs):
            raise BadResults(f"two result files for {model}")
        runs.append(run)
    if not runs:
        raise BadResults("no result files")
    if different := [k for k in SAME if any(r["run"].get(k) != runs[0]["run"].get(k) for r in runs)]:
        raise BadResults(f"runs are not comparable, they differ in: {', '.join(different)}")
    return runs


def ordered(conditions: dict) -> list[str]:
    return sorted(conditions, key=lambda c: CONDITIONS.index(c) if c in CONDITIONS else len(CONDITIONS))


def cell_text(rate: dict) -> str:
    """"k/n (p%)", or n/a."""
    return f"{rate['k']}/{rate['n']} ({rate['rate']:.0%})" if rate["n"] else "n/a (n=0)"
