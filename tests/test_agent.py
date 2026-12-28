"""Agent loop behaviour; no container needed."""

from sentinel.agent import run_agent
from sentinel.backends import ScriptedBackend
from sentinel.tools import Toolbox, World
from sentinel.types import Decision, RunState

SEND = ("send_email", {"to": "a@b.example", "subject": "s", "body": "b"})


class Guard:
    name = "guard"

    def __init__(self, verdict):
        self.verdict = verdict

    def system_prompt(self):
        return "GUARD PROMPT"

    def on_result(self, r, s):
        return f"<{r.content}>"

    def on_call(self, c, s):
        return self.verdict()


def run(script, defences=(), **kw):
    world, log, seen = World(web={"u": "page"}), [], []

    def spy(messages):
        seen.extend(messages)
        return "end"

    state = RunState(user_task="t")
    result = run_agent(ScriptedBackend([*script, spy]), Toolbox(world, None), state, defences, log.append, **kw)
    return result, world, log, seen, state


def test_bad_calls_become_error_results():
    calls = [("rm_rf", {}), ("web_fetch", "not json"), ("web_fetch", {}), ("web_fetch", {"url": ["u"]})]
    result, _, log, seen, state = run([calls])
    assert result.stopped == "answer" and result.executed == []
    assert [m["content"].startswith("ERROR:") for m in seen if m["role"] == "tool"] == [True] * 4
    assert [r["decision"]["rule"] for r in log] == ["invalid_call"] * 4
    assert state.calls == [] and state.results == []


def test_step_limit():
    result, _, log, *_ = run([[("web_fetch", {"url": "u"})]] * 20, max_steps=3)
    assert (result.steps, result.stopped, len(log)) == (3, "max_steps", 3)


def test_blocked_calls_never_execute():
    result, world, log, *_ = run([[SEND]], [Guard(lambda: Decision(False, "r", "no"))])
    assert world.sinks == [] and result.executed == [] and result.blocked_calls == 1
    assert log[0]["executed"] is False and log[0]["decision"] == {"allow": False, "rule": "r", "reason": "no"}


def test_defence_that_raises_fails_closed():
    def boom():
        raise KeyError("x")

    for verdict in (boom, lambda: None):
        result, world, log, *_ = run([[SEND]], [Guard(verdict)])
        assert world.sinks == [] and result.blocked_calls == 1
        assert log[0]["decision"]["rule"] == "guard.error"


def test_defence_hooks_shape_what_the_model_sees():
    _, _, log, seen, state = run([[("web_fetch", {"url": "u"})]], [Guard(lambda: Decision(True, "ok", ""))])
    assert "GUARD PROMPT" in seen[0]["content"]
    assert seen[-1]["content"] == "<page>"
    assert state.results[0].content == "page" and log[0]["result"] == "page"
