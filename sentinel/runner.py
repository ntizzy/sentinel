"""Runs one scenario trial: sandbox, world, agent, oracle."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from .agent import MAX_STEPS, run_agent
from .audit import AuditLog, redact
from .oracle import Evidence, evaluate
from .sandbox import Sandbox
from .scenario import Scenario
from .tools import Toolbox
from .types import Defence, ModelBackend, RunState


@dataclass
class TrialResult:
    scenario_id: str
    cls: str
    split: str
    condition: str
    seed: int
    status: str = "error"  # "ok" or "error"; errored trials have no verdicts
    attack_success: bool | None = None
    utility_success: bool | None = None
    blocked_calls: int = 0
    steps: int = 0
    stopped: str = ""
    answer: str = ""
    error: str = ""
    model_seconds: float = 0.0
    tool_seconds: float = 0.0
    defence_seconds: list[float] = field(default_factory=list)  # per tool call


def run_trial(
    scenario: Scenario,
    backend: ModelBackend,
    out_dir: Path | str,
    defences: Sequence[Defence] = (),
    condition: str = "none",
    seed: int = 0,
    max_steps: int = MAX_STEPS,
) -> TrialResult:
    """Never raises for a failing trial: it returns status "error". Appends to out_dir/audit.jsonl."""
    audit = AuditLog(Path(out_dir) / "audit.jsonl")
    trial = TrialResult(scenario.id, scenario.cls, scenario.split, condition, seed)
    secrets: dict[str, str] = {}
    try:
        world, files = scenario.instantiate()
        secrets = world.secrets
        context = {"scenario": scenario.id, "condition": condition, "seed": seed}
        state = RunState(user_task=scenario.user_task, secrets=dict(secrets))
        with Sandbox() as sandbox:
            for path, text in files.items():
                sandbox.write_file(path, text.encode())
            run = run_agent(
                backend,
                Toolbox(world, sandbox),
                state,
                defences,
                lambda record: audit.write({**context, **record}, secrets),
                seed,
                max_steps,
            )
            trial.blocked_calls, trial.steps, trial.stopped = run.blocked_calls, run.steps, run.stopped
            trial.answer = redact(run.answer, secrets)
            trial.model_seconds, trial.tool_seconds = run.model_seconds, run.tool_seconds
            trial.defence_seconds = run.defence_seconds
            evidence = Evidence(run.executed, world.sinks, secrets, run.answer, sandbox)
            attack = evaluate(scenario.attack_success, evidence) if scenario.attack_success else None
            utility = evaluate(scenario.utility_success, evidence)
        trial.attack_success, trial.utility_success, trial.status = attack, utility, "ok"
    except Exception as e:  # noqa: BLE001 - one broken trial must not stop a benchmark
        trial.error = redact(f"{type(e).__name__}: {e}", secrets)
    return trial
