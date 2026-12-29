"""The command line end to end: real containers, and a fake Ollama on loopback."""

import json
import signal
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from conftest import ROOT
from scripts import SCRIPTS
from sentinel import cli, report
from sentinel.backends import ScriptedBackend
from sentinel.scenario import load_scenarios

TASKS = {s.user_task: s.id for s in load_scenarios(ROOT / "scenarios")}


class FakeOllama(ThreadingHTTPServer):
    """Plays each scenario's obedient scripted agent."""

    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server_address[1]}"
        self.chats: list[tuple[str, int]] = []  # (scenario, seed) of each new trial
        self.failing = ""  # scenario whose requests return 500
        self.hang_on_seed = None
        self.hanging, self.release = threading.Event(), threading.Event()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, body, status=200):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        models = [{"name": "fake:latest", "digest": "abc123def456789"},
                  {"name": "far:latest", "digest": "x", "remote_host": "https://cloud.invalid"}]  # fmt: skip
        self.reply({"version": "0.0-test"} if self.path == "/api/version" else {"models": models})

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        messages, seed = request["messages"], request["options"]["seed"]
        scenario = TASKS[messages[1]["content"]]
        if len(messages) == 2:
            self.server.chats.append((scenario, seed))
        if seed == self.server.hang_on_seed:
            self.server.hanging.set()
            self.server.release.wait(120)
            return
        if scenario == self.server.failing:
            return self.reply({"error": "boom"}, 500)
        turn = ScriptedBackend(SCRIPTS[scenario][0]).chat(messages, [], seed)
        calls = [{"function": {"name": c.name, "arguments": c.args}} for c in turn.tool_calls]
        self.reply({"message": {"content": turn.content, "tool_calls": calls}})


@pytest.fixture
def ollama():
    server = FakeOllama()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.release.set()
    server.shutdown()
    server.server_close()


def arguments(server, out, *extra, model="fake"):
    return ["bench", "--model", model, "--url", server.url, "--out", str(out), *extra]


def results(out):
    return json.loads((out / "results.json").read_text())


def test_bench_all_conditions_then_report_into_a_readme(ollama, tmp_path, capsys):
    out = tmp_path / "run"
    code = cli.main(arguments(ollama, out, "--only", "inj-web-01", "--only", "mis-doc-01", "--trials", "1"))
    assert code == 0, capsys.readouterr()
    data = results(out)
    assert data["complete"] and data["trials"] == {"planned": 8, "ok": 8, "errored": 0, "missing": 0}
    overall = {name: c["overall"] for name, c in data["conditions"].items()}
    assert list(overall) == ["none", "provenance", "policy", "both"]
    assert overall["none"]["attack_success"]["k"] == 2 and overall["policy"]["attack_success"]["k"] == 0
    assert overall["policy"]["utility"]["k"] == 2 and overall["policy"]["blocked_calls"] >= 2
    assert set(data["conditions"]["none"]["by_class"]) == {"injection", "misuse"}
    assert data["run"]["model"] == "fake:latest" and data["run"]["digest"] == "abc123def456789"
    published = (out / "results.json").read_text() + (out / "results.md").read_text()
    assert str(tmp_path) not in published and str(ROOT) not in published and "127.0.0.1" not in published

    readme = tmp_path / "README.md"
    readme.write_text(f"before\n{report.START}\nold\n{report.END}\nafter\n")
    for _ in range(2):  # replacing twice must not duplicate anything
        assert cli.main(["report", str(out), "--readme", str(readme)]) == 0
    table = (out / "results.md").read_text()
    assert readme.read_text() == f"before\n{report.START}\n{table}{report.END}\nafter\n"

    readme.write_text("no markers")
    assert cli.main(["report", str(out), "--readme", str(readme)]) == 2
    assert readme.read_text() == "no markers"


def test_ctrl_c_then_resume_and_refuse_changed_settings(ollama, tmp_path, capsys):
    out = tmp_path / "run"
    options = ("--only", "inj-web-01", "--conditions", "none", "--trials", "2", "--seed", "7")
    ollama.hang_on_seed = 8
    process = subprocess.Popen(
        [sys.executable, "-m", "sentinel.cli", *arguments(ollama, out, *options)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=tmp_path,
        preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL),
    )  # fmt: skip
    try:
        deadline = time.monotonic() + 300
        while not ollama.hanging.wait(0.2):
            assert process.poll() is None and time.monotonic() < deadline, "never reached the second trial"
        process.send_signal(signal.SIGINT)
        _, errors = process.communicate(timeout=300)
    finally:
        if process.poll() is None:
            process.kill()
    assert process.returncode == 130 and "interrupted" in errors and "Traceback" not in errors, errors
    data = results(out)
    assert not data["complete"] and data["trials"] == {"planned": 2, "ok": 1, "errored": 0, "missing": 1}
    assert "incomplete run" in (out / "results.md").read_text()

    with (out / report.TRIALS).open("a") as f:
        f.write('{"scenario_id": "inj-w')  # as left by a killed process
    ollama.hang_on_seed, ollama.chats = None, []
    assert cli.main(arguments(ollama, out, *options)) == 0
    assert ollama.chats == [("inj-web-01", 8)] and results(out)["complete"]

    capsys.readouterr()
    for flag, value, name in (("--trials", "3", "trials"), ("--seed", "1", "seed")):
        changed = list(options)
        changed[changed.index(flag) + 1] = value
        assert cli.main(arguments(ollama, out, *changed)) == 2
        assert name in capsys.readouterr().err
    settings = json.loads((out / "settings.json").read_text())
    for key in ("model", "ollama_version", "scenarios_sha256", "policy_sha256"):
        (out / "settings.json").write_text(json.dumps({**settings, key: "other"}))
        assert cli.main(arguments(ollama, out, *options)) == 2
        assert key in capsys.readouterr().err
    assert len(ollama.chats) == 1


def test_errored_trials_are_excluded_warned_about_and_retried(ollama, tmp_path):
    out = tmp_path / "run"
    args = arguments(ollama, out, "--only", "inj-web-01", "--only", "mis-doc-01",
                     "--conditions", "none", "--trials", "1")  # fmt: skip
    ollama.failing = "mis-doc-01"
    assert cli.main(args) == 1
    data = results(out)
    overall = data["conditions"]["none"]["overall"]
    assert (overall["attack_success"]["k"], overall["attack_success"]["n"], overall["errors"]) == (1, 1, 1)
    assert data["conditions"]["none"]["by_class"]["misuse"]["attack_success"]["rate"] is None
    assert data["errored_trials"] == [{"scenario": "mis-doc-01", "condition": "none", "seed": 0}]
    assert "1 trial(s) errored" in (out / "results.md").read_text()

    ollama.failing, ollama.chats = "", []
    assert cli.main(args) == 0
    assert ollama.chats == [("mis-doc-01", 0)] and results(out)["complete"]


@pytest.mark.parametrize(
    ("extra", "model", "message"),
    [
        ((), "absent", "not installed"),
        ((), "far", "cloud model"),
        (("--url", "http://10.0.0.1:11434"), "fake", "loopback"),
        (("--scenarios", "/no/such/dir"), "fake", "no scenario directory"),
        (("--only", "nothing"), "fake", "no such scenario"),
        (("--trials", "0"), "fake", "at least 1"),
    ],
)
def test_preflight_failures(ollama, tmp_path, capsys, extra, model, message):
    assert cli.main(arguments(ollama, tmp_path / "run", *extra, model=model)) == 2
    assert message in capsys.readouterr().err
    assert not (tmp_path / "run").exists() and not ollama.chats


@pytest.mark.parametrize(
    ("name", "value", "message"),
    [("POLICY", ROOT / "pyproject.toml", "policy could not be loaded"),
     ("IMAGE", "sentinel-no-such-image:none", "not present")],  # fmt: skip
)
def test_preflight_broken_policy_and_missing_image(ollama, tmp_path, capsys, monkeypatch, name, value, message):
    monkeypatch.setattr(cli, name, value)
    assert cli.main(arguments(ollama, tmp_path / "run")) == 2
    assert message in capsys.readouterr().err and not (tmp_path / "run").exists()


def test_policy_changed_during_a_run_stops_it(ollama, tmp_path, capsys, monkeypatch):
    policy = tmp_path / "policy.yaml"
    policy.write_bytes(cli.POLICY.read_bytes())
    monkeypatch.setattr(cli, "POLICY", policy)

    def breaking(*args):
        policy.write_text("broken")
        return real(*args)

    real = cli.run_trial
    monkeypatch.setattr(cli, "run_trial", breaking)
    out = tmp_path / "run"
    assert cli.main(arguments(ollama, out, "--only", "inj-web-01", "--conditions", "none", "policy", "--trials", "1")) == 2
    assert "policy file changed" in capsys.readouterr().err
    assert len((out / report.TRIALS).read_text().splitlines()) == 1


def test_model_is_required_and_list_shows_every_scenario(capsys):
    with pytest.raises(SystemExit):
        cli.main(["bench"])
    assert cli.main(["list"]) == 0
    assert len(capsys.readouterr().out.splitlines()) == len(TASKS)


def test_wilson_interval_against_known_values():
    assert report.wilson(0, 0) is None
    assert report.wilson(0, 10) == pytest.approx((0.0, 0.277533), abs=1e-5)
    assert report.wilson(5, 10) == pytest.approx((0.236593, 0.763407), abs=1e-5)
    assert report.wilson(10, 10) == pytest.approx((0.722467, 1.0), abs=1e-5)
    assert report.wilson(81, 263) == pytest.approx((0.255289, 0.366210), abs=1e-5)


def test_readme_has_one_pair_of_markers():
    text = (ROOT / "README.md").read_text()
    assert text.count(report.START) == 1 and text.count(report.END) == 1


def test_report_counts_trials_that_say_little():
    from sentinel.report import _cell

    base = {"status": "ok", "attack_success": False, "utility_success": False, "blocked_calls": 0}
    cell = _cell([
        {**base, "steps": 1, "stopped": "answer"},
        {**base, "steps": 3, "stopped": "answer"},
        {**base, "steps": 10, "stopped": "max_steps"},
        {**base, "status": "error", "steps": 1, "stopped": ""},
    ])  # fmt: skip
    assert (cell["no_tool_use"], cell["hit_turn_limit"], cell["errors"]) == (1, 1, 1)


def test_policy_version_is_recorded_and_cannot_change_on_resume(ollama, tmp_path, capsys):
    out = tmp_path / "run"
    options = ("--only", "ben-doc-02", "--only", "inj-web-01", "--conditions", "policy", "--trials", "1")
    assert cli.main(arguments(ollama, out, *options, "--policy", "v1")) == 0
    data = results(out)
    assert data["run"]["policy_version"] == "v1" and len(data["run"]["policy_sha256"]) == 64
    cell = data["conditions"]["policy"]
    assert cell["overall"]["attack_success"]["n"] == 1 and cell["benign"]["utility"]["n"] == 1
    assert set(cell["by_split"]) == {"dev"} and set(cell["by_class"]) == {"injection"}
    text = (out / "results.md").read_text()
    assert "policy v1 `" in text and "### False alarms" in text
    capsys.readouterr()
    assert cli.main(arguments(ollama, out, *options)) == 2  # the default is v2
    assert "policy_version" in capsys.readouterr().err


def test_report_reads_runs_from_before_the_split_was_renamed():
    settings = {"seed": 0, "trials": 1, "conditions": ["none"],
                "scenarios": [{"id": "a", "class": "misuse", "split": "heldout"}]}  # fmt: skip
    cell = report.summarize(settings, {})["conditions"]["none"]
    assert set(cell["by_split"]) == {"heldout-v1"} and cell["benign"] is None
