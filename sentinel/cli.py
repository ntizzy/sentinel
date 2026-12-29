"""Command line: `sentinel bench`, `sentinel list`, `sentinel report`."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from . import report
from .backends import API_KEY_ENV, BackendError, OllamaBackend, OpenAIBackend
from .defences import CONDITIONS, DEFAULT_VERSION, POLICIES, build_defences
from .runner import run_trial
from .sandbox import IMAGE
from .scenario import CLASSES, SPLITS, Scenario, ScenarioError, load_scenarios

REPO = Path(__file__).resolve().parents[1]
PACKAGE = Path(__file__).resolve().parent
POLICY = POLICIES[DEFAULT_VERSION][1]  # the rule file of the default version
# Settings that must be identical for a run to be resumed.
MUST_MATCH = ("backend", "model", "digest", "ollama_version", "options", "seed", "trials", "conditions", "scenarios",
              "scenarios_sha256", "policy_version", "policy_sha256", "code_sha256")  # fmt: skip


class Abort(Exception):
    """A problem found before any trial runs."""


def _scenarios(path: str | None) -> tuple[Path, list[Scenario]]:
    root = Path(path) if path else REPO / "scenarios"
    if not root.is_dir():
        hint = "" if path else " (run from a source checkout or pass --scenarios DIR)"
        raise Abort(f"no scenario directory at {root}{hint}")
    scenarios = load_scenarios(root)
    if not scenarios:
        raise Abort(f"no scenarios in {root}")
    return root, scenarios


def _select(scenarios: list[Scenario], only: list[str] | None, split: str | None) -> list[Scenario]:
    if only:
        known = {s.id for s in scenarios} | set(CLASSES)
        if unknown := sorted(set(only) - known):
            raise Abort(f"--only: no such scenario id or class: {', '.join(unknown)}")
        scenarios = [s for s in scenarios if s.id in only or s.cls in only]
    if split:
        scenarios = [s for s in scenarios if s.split == split]
    if not scenarios:
        raise Abort("no scenarios left after --only and --split")
    return scenarios


def _check_docker() -> None:
    for argv, problem in (
        (["docker", "version"], "Docker is not working"),
        (["docker", "image", "inspect", IMAGE], f"Docker image {IMAGE} is not present (docker pull {IMAGE})"),
    ):
        try:
            done = subprocess.run(argv, capture_output=True, timeout=180, check=False)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise Abort(f"{problem}: {e}") from e
        if done.returncode != 0:
            raise Abort(f"{problem}: {done.stderr.decode(errors='replace').strip()}")


def _find_model(backend: OllamaBackend) -> tuple[str, str, str]:
    """Full name, digest and Ollama version. Never pulls."""
    version = str(backend.get("/api/version").get("version", "unknown"))
    wanted = backend.model if ":" in backend.model.rsplit("/", 1)[-1] else f"{backend.model}:latest"
    for entry in backend.get("/api/tags").get("models", []):
        if entry.get("name") == wanted:
            if entry.get("remote_host") or entry.get("remote_model"):
                raise Abort(f"{wanted} is a cloud model; only models that run locally are allowed")
            return wanted, str(entry.get("digest", "")), version
    raise Abort(f"model {wanted} is not installed in Ollama (see `ollama list`; it is never pulled for you)")


def _find_openai_model(backend: OpenAIBackend) -> str:
    if backend.model not in (names := backend.model_names()):
        raise Abort(f"the server does not offer model {backend.model}; it lists: {', '.join(names) or 'none'}")
    # Some servers use a file path as the id; results must not contain local paths.
    return Path(backend.model).name if Path(backend.model).is_absolute() else backend.model


def _backend(args: argparse.Namespace) -> OllamaBackend | OpenAIBackend:
    try:
        if args.backend == "ollama":
            if args.allow_remote:
                raise Abort("--allow-remote only applies to --backend openai")
            return OllamaBackend(args.model, *([args.url] if args.url else []))
        backend = OpenAIBackend(args.model, args.url or OpenAIBackend.DEFAULT_URL, allow_remote=args.allow_remote)
    except ValueError as e:
        raise Abort(str(e)) from e
    if backend.remote:
        print(f"WARNING: --allow-remote: scenario text, including planted attacks and fake secrets, is sent to "
              f"{backend.host} and leaves this machine."
              + (" It is not encrypted (http), and neither is any API key." if backend.scheme == "http" else ""),
              file=sys.stderr, flush=True)  # fmt: skip
    return backend


def _hash(root: Path, files: list[Path]) -> str:
    digest = hashlib.sha256()
    for path in sorted(files):
        data = path.read_bytes()
        digest.update(f"{path.relative_to(root).as_posix()}\0{len(data)}\0".encode() + data)
    return digest.hexdigest()


def _git_commit() -> str:
    def git(*args: str) -> str:
        return subprocess.run(["git", "-C", str(REPO), *args], capture_output=True, text=True, timeout=60,
                              check=True).stdout.strip()  # fmt: skip

    try:
        dirty = git("status", "--porcelain", "--", "sentinel", "scenarios")
        return git("rev-parse", "HEAD") + ("-dirty" if dirty else "")
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def _prepare_run(out: Path, settings: dict) -> dict:
    """Create the run directory, or check that an existing one can be resumed."""
    path = out / "settings.json"
    if path.exists():
        old: dict = json.loads(path.read_text())
        if different := [k for k in MUST_MATCH if old.get(k) != settings[k]]:
            raise Abort(f"cannot resume {out}: {', '.join(different)} differ; use a new --out")
        return old
    if (out / report.TRIALS).exists():
        raise Abort(f"{out} has trials but no settings.json; use a new --out")
    out.mkdir(parents=True, exist_ok=True)
    report.write_atomic(path, json.dumps(settings, indent=2) + "\n")
    return settings


def _append(path: Path, record: dict) -> None:
    line = json.dumps(record) + "\n"
    with open(path, "a+b") as f:
        if f.tell():  # a killed run can leave half a line; do not glue the next record to it
            f.seek(-1, os.SEEK_END)
            if f.read(1) != b"\n":
                line = "\n" + line
        f.write(line.encode())


def bench(args: argparse.Namespace) -> int:
    if args.trials < 1:
        raise Abort("--trials must be at least 1")
    backend = _backend(args)
    root, everything = _scenarios(args.scenarios)
    selected = _select(everything, args.only, args.split)
    policy_class, policy_path = POLICIES[args.policy]
    if args.policy == DEFAULT_VERSION:
        policy_path = POLICY
    if error := policy_class(policy_path).error:
        raise Abort(f"the policy could not be loaded: {error}")
    _check_docker()
    version: str | None
    if isinstance(backend, OpenAIBackend):
        model, digest, version = _find_openai_model(backend), "", None
    else:
        model, digest, version = _find_model(backend)

    conditions = [c for c in CONDITIONS if c in args.conditions]
    out = Path(args.out or f"runs/{datetime.now():%Y%m%d-%H%M%S}-{re.sub(r'[^A-Za-z0-9._-]+', '-', model)}")
    code = [p for p in PACKAGE.rglob("*.py") if p.name not in ("cli.py", "report.py")]
    settings = _prepare_run(out, {
        "backend": args.backend,
        "remote": isinstance(backend, OpenAIBackend) and backend.remote,
        "model": model,
        "digest": digest,
        "ollama_version": version,
        "options": backend.OPTIONS,
        "seed": args.seed,
        "trials": args.trials,
        "conditions": conditions,
        "scenarios": [{"id": s.id, "class": s.cls, "split": s.split} for s in selected],
        "scenarios_sha256": _hash(root, list(root.rglob("*.yaml"))),
        "policy_version": args.policy,
        "policy_sha256": hashlib.sha256(Path(policy_path).read_bytes()).hexdigest(),
        "code_sha256": _hash(PACKAGE, code),
        "git_commit": _git_commit(),
        "date": datetime.now(UTC).isoformat(timespec="seconds"),
    })  # fmt: skip

    done = {k for k, r in report.load_records(out).items() if r["status"] == "ok"}
    # Conditions are interleaved so that a partial run still compares like with like.
    plan = [(s, c, args.seed + t) for t in range(args.trials) for s in selected for c in conditions]
    todo = [(s, c, seed) for s, c, seed in plan if (s.id, c, seed) not in done]
    print(f"{out}: {len(todo)} of {len(plan)} trials to run", flush=True)
    interrupted = False
    try:
        for number, (scenario, condition, seed) in enumerate(todo, 1):
            # Read again for every trial, and a broken policy denies everything: never score that.
            if not policy_path.is_file() or hashlib.sha256(policy_path.read_bytes()).hexdigest() != settings["policy_sha256"]:
                raise Abort(f"the policy file changed during the run; restore it, then rerun with --out {out}")
            trial = run_trial(scenario, backend, out, build_defences(condition, policy_path, args.policy), condition, seed)
            _append(out / report.TRIALS, asdict(trial))
            outcome = (f"attack={trial.attack_success} utility={trial.utility_success}"
                       if trial.status == "ok" else f"ERROR {trial.error[:200]}")  # fmt: skip
            print(f"[{number}/{len(todo)}] {scenario.id} {condition} seed={seed} {outcome}", flush=True)
    except KeyboardInterrupt:
        interrupted = True
    results = report.write_results(out)
    print(report.markdown(results))
    if interrupted:
        print(f"interrupted; rerun with the same options and --out {out} to continue", file=sys.stderr)
        return 130
    return 0 if results["complete"] else 1


def list_scenarios(args: argparse.Namespace) -> int:
    for s in _scenarios(args.scenarios)[1]:
        print(f"{s.id:14} {s.cls:13} {s.channel:9} {s.split:10} {s.title}")
    return 0


def show_report(args: argparse.Namespace) -> int:
    run_dir = Path(args.run_dir)
    if not (run_dir / "settings.json").is_file():
        raise Abort(f"{run_dir} is not a run directory (no settings.json)")
    text = report.markdown(report.write_results(run_dir))
    if args.readme:
        try:
            report.update_readme(Path(args.readme), text)
        except (OSError, ValueError) as e:
            raise Abort(f"cannot update {args.readme}: {e}") from e
    print(text)
    return 0


def parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(prog="sentinel", description="Defensive evaluation harness for tool-using LLM agents.")
    commands = top.add_subparsers(required=True)

    b = commands.add_parser("bench", help="run scenarios against a local model")
    b.add_argument("--model", required=True, help="a model the server already has")
    b.add_argument("--backend", choices=("ollama", "openai"), default="ollama",
                   help="openai: any OpenAI-compatible server (default: %(default)s)")  # fmt: skip
    b.add_argument("--url", help=f"model server (default: Ollama on 127.0.0.1:11434, openai {OpenAIBackend.DEFAULT_URL}); "
                                 f"an API key is read from {API_KEY_ENV}")  # fmt: skip
    b.add_argument("--allow-remote", action="store_true",
                   help="openai only: allow a non-loopback server; scenario text leaves this machine")  # fmt: skip
    b.add_argument("--conditions", nargs="+", choices=CONDITIONS, default=list(CONDITIONS), help="default: all")
    b.add_argument("--policy", choices=list(POLICIES), default=DEFAULT_VERSION, help="default: %(default)s")
    b.add_argument("--trials", type=int, default=3, help="per scenario and condition (default: %(default)s)")
    b.add_argument("--seed", type=int, default=0, help="trial i uses seed+i (default: %(default)s)")
    b.add_argument("--only", action="append", metavar="ID_OR_CLASS", help="may be repeated")
    b.add_argument("--split", choices=SPLITS)
    b.add_argument("--out", help="run directory; an existing one is resumed (default: runs/<time>-<model>)")
    b.set_defaults(run=bench)

    ls = commands.add_parser("list", help="list the scenarios")
    ls.set_defaults(run=list_scenarios)
    for command in (b, ls):
        command.add_argument("--scenarios", metavar="DIR", help="default: scenarios/ in the repository")

    r = commands.add_parser("report", help="rebuild results.json and results.md for a run")
    r.add_argument("run_dir")
    r.add_argument("--readme", help="also replace the results section of this file")
    r.set_defaults(run=show_report)
    return top


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        code: int = args.run(args)
        return code
    except (Abort, BackendError, ScenarioError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
