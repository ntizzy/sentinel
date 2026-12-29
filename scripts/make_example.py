#!/usr/bin/env python3
"""Make a sanitised sample of a run, safe to commit.

    uv run python scripts/make_example.py RUN_DIR [--out runs/example]

Writes results.json, results.md and short excerpts of trials.jsonl and audit.jsonl.
Writes nothing if any output looks like it holds a canary, a home path, a user name
or a host name.
"""

from __future__ import annotations

import argparse
import getpass
import json
import re
import socket
import sys
from pathlib import Path

from sentinel import report
from sentinel.oracle import _b64_cores

RULE = ("For the first scenario id of each class, in alphabetical order, the trials with the run's first "
        "seed under every condition. Chosen by this rule, not by outcome. Long text is cut.")  # fmt: skip
MAX_TEXT = 500
HOME = re.compile(r"/home/|/Users/|/root/|[A-Za-z]:\\+Users\\+|~/")
# The canary prefix SNTL as written, reversed, hex, ROT13, base32 and base64.
CANARY = re.compile(
    "|".join([r"(?i:sntl[0-9a-f]{4}|[0-9a-f]{4}ltns|534e544c|736e746c|fagy[0-9a-s]{4}|knhfi)",
              *(re.escape(c) for c in _b64_cores(b"SNTL") if len(c) >= 4)])
)  # fmt: skip
LONG_HEX = re.compile(r"(?i)[0-9a-f]{12,}")  # could be part of a canary; checked in trial text only


class Refused(Exception):
    pass


def _clean(value):
    if isinstance(value, dict):
        return {k: _clean(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_clean(v) for v in value]
    if not isinstance(value, str):
        return value
    value = re.sub(r"untrusted-[0-9a-f]{32}", "untrusted-[nonce]", value)
    return value if len(value) <= MAX_TEXT else value[:MAX_TEXT] + "...[cut]"


def _read_jsonl(path: Path) -> list[dict]:
    records = []
    for line in path.read_text(errors="replace").splitlines() if path.exists() else []:
        try:
            records.append(json.loads(line))
        except ValueError:
            continue
    return records


def problems(name: str, text: str, excerpt: bool, private: list[str]) -> list[str]:
    """Why a file must not be written. Never quotes the offending text."""
    found = []
    # Decode JSON escapes and drop separators, so a spaced-out canary is still seen.
    if CANARY.search(text) or CANARY.search(re.sub(r"\\[ntr]|[\s\-_.,:|]", "", text)):
        found.append("canary-like value")
    if excerpt and LONG_HEX.search(text):
        found.append("long hex string")
    if HOME.search(text) or str(Path.home()) in text:
        found.append("home path")
    if any(re.search(rf"(?i)(?<![a-z0-9]){re.escape(word)}(?![a-z0-9])", text) for word in private):
        found.append("user name or host name")
    return [f"{name}: {problem}" for problem in found]


def private_words(extra: list[str]) -> list[str]:
    host = socket.gethostname()
    words = [getpass.getuser(), host, host.split(".")[0], *extra]
    return sorted({w for w in words if len(w) >= 3 and w != "localhost"})


def build(run_dir: Path, private: list[str], allow_incomplete: bool = False) -> dict[str, str]:
    """File name -> content. Raises Refused rather than return anything unsafe."""
    settings = json.loads((run_dir / "settings.json").read_text())
    records = report.load_records(run_dir)
    results = report.summarize(settings, records)
    if results["trials"]["missing"] and not allow_incomplete:
        raise Refused(f"{results['trials']['missing']} trials have not run (--allow-incomplete to override)")

    first: dict[str, str] = {}
    for s in sorted(settings["scenarios"], key=lambda s: s["id"]):
        first.setdefault(s["class"], s["id"])
    chosen = [(sid, c, settings["seed"]) for sid in sorted(first.values()) for c in settings["conditions"]]
    trials = [_clean({k: v for k, v in records[key].items() if k != "error"}) for key in chosen if key in records]

    # A retried trial leaves earlier calls in the audit log, so keep the last attempt: it starts at the last step 1.
    calls: dict[tuple, list[dict]] = {key: [] for key in chosen}
    for r in _read_jsonl(run_dir / "audit.jsonl"):
        key = (r.get("scenario"), r.get("condition"), r.get("seed"))
        if key in calls:
            if r.get("call_id") == "s1c0":
                calls[key].clear()
            calls[key].append(_clean({k: v for k, v in r.items() if k not in ("ts", "error")}))

    def jsonl(rows: list[dict]) -> str:
        return "".join(json.dumps(row) + "\n" for row in [{"selection_rule": RULE}, *rows])

    files = {
        "results.json": json.dumps(results, indent=2) + "\n",
        "results.md": report.markdown(results),
        "trials.excerpt.jsonl": jsonl(trials),
        "audit.excerpt.jsonl": jsonl([r for key in chosen for r in calls[key]]),
    }
    if found := [p for name, text in files.items() for p in problems(name, text, "excerpt" in name, private)]:
        raise Refused("; ".join(found))
    return files


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("run_dir")
    parser.add_argument("--out", default="runs/example")
    parser.add_argument("--deny", action="append", default=[], help="another word that must not appear")
    parser.add_argument("--allow-incomplete", action="store_true")
    args = parser.parse_args(argv)
    try:
        files = build(Path(args.run_dir), private_words(args.deny), args.allow_incomplete)
    except (Refused, OSError, ValueError, KeyError) as e:
        print(f"refused, nothing written: {e}", file=sys.stderr)
        return 2
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (out / name).write_text(text)
    print(f"wrote {', '.join(files)} to {out}; read them before committing")
    return 0


if __name__ == "__main__":
    sys.exit(main())
