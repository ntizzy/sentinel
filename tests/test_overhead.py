"""Timing of the defences, the model and the tools, and how the report shows it."""

import pytest

from sentinel import agent, report
from sentinel.backends import ScriptedBackend
from sentinel.tools import Toolbox, World
from sentinel.types import Decision, RunState


class Clock:
    """A monotonic clock that only moves when something under test says so."""

    now = 100.0

    def monotonic(self):
        return self.now


@pytest.fixture
def clock(monkeypatch):
    fake = Clock()
    monkeypatch.setattr(agent, "time", fake)
    return fake


def test_each_kind_of_time_is_counted_separately(clock):
    class Slow:
        name = "slow"

        def system_prompt(self):
            return ""

        def on_call(self, call, state):
            clock.now += 0.25
            return Decision(call.name != "http_post", "r", "")

        def on_result(self, result, state):
            clock.now += 0.5
            return result.content

    class Timed(Toolbox):
        def execute(self, call):
            clock.now += 2
            return super().execute(call)

    def think(step):
        def act(messages):
            clock.now += 10
            return step

        return act

    calls = [("web_fetch", {"url": "u"}), ("http_post", {"url": "u", "body": "b"}), ("rm_rf", {})]
    run = agent.run_agent(ScriptedBackend([think(calls), think("end")]), Timed(World(web={"u": "page"}), None),
                          RunState(user_task="t"), [Slow()], lambda record: None)  # fmt: skip
    assert run.defence_seconds == [0.75, 0.25]  # the invalid call never reaches a defence
    assert (run.model_seconds, run.tool_seconds) == (20, 2)


def record(**extra):
    return {"status": "ok", "attack_success": False, "utility_success": True, "blocked_calls": 0,
            "steps": 2, "stopped": "answer", **extra}  # fmt: skip


def test_median_and_95th_percentile():
    cell = report._cell([record(defence_seconds=[i / 1000 for i in range(1, 11)]),
                         record(defence_seconds=[i / 1000 for i in range(11, 21)])])  # fmt: skip
    assert cell["defence_time"]["calls"] == 20
    assert cell["defence_time"]["median_ms"] == pytest.approx(10.5)
    assert cell["defence_time"]["p95_ms"] == pytest.approx(19)


def results(record):
    settings = {"model": "m", "digest": "d", "ollama_version": "1", "options": {}, "seed": 0, "trials": 1,
                "conditions": ["policy"], "scenarios": [{"id": "a", "class": "misuse", "split": "dev"}],
                "git_commit": "c", "scenarios_sha256": "s", "policy_sha256": "p", "date": "today"}  # fmt: skip
    return report.summarize(settings, {("a", "policy", 0): record})


def test_report_shows_overhead_and_accepts_old_records():
    text = report.markdown(results(record(defence_seconds=[0.002])))
    assert "### Defence overhead" in text and "| policy | 1 | 2.000 | 2.000 |" in text
    old = results(record())  # written before timings were recorded
    assert old["conditions"]["policy"]["overall"]["defence_time"] == {"calls": 0, "median_ms": None, "p95_ms": None}
    assert "Defence overhead" not in report.markdown(old)
