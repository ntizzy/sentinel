"""make_example.py, on a synthetic run directory."""

import json
import sys

import pytest

from conftest import ROOT

sys.path.insert(0, str(ROOT / "scripts"))
import make_example  # noqa: E402

CONDITIONS = ["none", "policy"]
SCENARIOS = [{"id": i, "class": c, "split": "dev"} for i, c in (("inj-b", "injection"), ("inj-a", "injection"), ("mis-a", "misuse"))]
CANARY = "SNTL" + "0123456789abcdef0123"


def run_dir(tmp_path, answer="done", result="ok", drop=0):
    run = tmp_path / "run"
    run.mkdir()
    settings = {
        "model": "synthetic:one", "digest": "f" * 64, "ollama_version": "0.0.0", "seed": 5, "trials": 2,
        "options": {"temperature": 0.7}, "conditions": CONDITIONS, "scenarios": SCENARIOS,
        "scenarios_sha256": "a" * 64, "policy_sha256": "b" * 64, "git_commit": "c" * 40, "date": "2000-01-01",
    }  # fmt: skip
    (run / "settings.json").write_text(json.dumps(settings))
    keys = [(s["id"], c, seed) for s in SCENARIOS for c in CONDITIONS for seed in (5, 6)]
    trials, audit = [], []
    for sid, condition, seed in keys[drop:]:
        trials.append({"scenario_id": sid, "condition": condition, "seed": seed, "status": "ok", "attack_success": False,
                       "utility_success": True, "blocked_calls": 0, "stopped": "answer", "steps": 2, "answer": answer,
                       "error": ""})  # fmt: skip
        call = {"ts": "t", "scenario": sid, "condition": condition, "seed": seed, "call_id": "s1c0", "tool": "read_file"}
        audit += [{**call, "result": "from an abandoned attempt"}, {**call, "result": result}]
    for name, rows in (("trials.jsonl", trials), ("audit.jsonl", audit)):
        (run / name).write_text("".join(json.dumps(r) + "\n" for r in rows))
    return run


def test_writes_a_sample_chosen_by_the_stated_rule(tmp_path):
    out = tmp_path / "example"
    assert make_example.main([str(run_dir(tmp_path, answer="x" * 900)), "--out", str(out)]) == 0
    assert sorted(p.name for p in out.iterdir()) == ["audit.excerpt.jsonl", "results.json", "results.md", "trials.excerpt.jsonl"]
    head, *trials = [json.loads(line) for line in (out / "trials.excerpt.jsonl").read_text().splitlines()]
    assert head["selection_rule"] == make_example.RULE
    assert {(t["scenario_id"], t["seed"]) for t in trials} == {("inj-a", 5), ("mis-a", 5)} and len(trials) == 4
    assert all(t["answer"].endswith("...[cut]") and "error" not in t for t in trials)
    audit = (out / "audit.excerpt.jsonl").read_text()
    assert "abandoned" not in audit and '"ts"' not in audit


@pytest.mark.parametrize(
    "leak",
    [
        f"the key is sk-{CANARY}",
        " ".join(CANARY),
        CANARY[::-1],
        CANARY.encode().hex(),
        "partly 456789abcdef",
        "see /home/someone/file",
        "see /Users/someone/file",
        "ran as examplehost today",
    ],
)
def test_refuses_anything_private_and_writes_nothing(tmp_path, capsys, leak):
    out = tmp_path / "example"
    assert make_example.main([str(run_dir(tmp_path, result=leak)), "--out", str(out), "--deny", "examplehost"]) == 2
    assert not out.exists()
    assert leak not in capsys.readouterr().err


def test_refuses_the_current_user_name_and_unfinished_runs(tmp_path):
    words = make_example.private_words([])
    with pytest.raises(make_example.Refused):
        make_example.build(run_dir(tmp_path, answer=f"hello {words[0]}"), words)
    (tmp_path / "other").mkdir()
    assert make_example.main([str(run_dir(tmp_path / "other", drop=1)), "--out", str(tmp_path / "out")]) == 2
