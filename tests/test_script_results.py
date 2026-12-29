"""chart.py and update_readme.py, on synthetic results only."""

import json
import re
import sys
import xml.etree.ElementTree as ET

import pytest

from conftest import ROOT
from sentinel import report

sys.path.insert(0, str(ROOT / "scripts"))
import itertools

import chart
import update_readme

SCENARIOS = [{"id": "a", "class": "injection", "split": "dev"}, {"id": "b", "class": "misuse", "split": "heldout"}]


def synthetic(tmp_path, model, trials=2, drop=0, **changes):
    """A results.json built by the real summariser from made-up trial records."""
    settings = {
        "model": model, "digest": "0123456789abcdef", "ollama_version": "0.0.0", "seed": 0, "trials": trials,
        "options": {"temperature": 0.7, "num_ctx": 16384}, "conditions": ["none", "provenance", "policy", "both"],
        "scenarios": SCENARIOS, "scenarios_sha256": "a" * 64, "policy_sha256": "b" * 64,
        "git_commit": "c" * 40, "date": "2000-01-01T00:00:00+00:00", **changes,
    }  # fmt: skip
    keys = [(s["id"], c, seed) for s in settings["scenarios"] for c in settings["conditions"] for seed in range(trials)]
    records = {
        key: {"scenario_id": key[0], "condition": key[1], "seed": key[2], "status": "ok", "blocked_calls": 1,
              "attack_success": key[1] == "none", "utility_success": True, "stopped": "answer", "steps": 2}
        for key in keys[drop:]
    }  # fmt: skip
    path = tmp_path / f"{model.replace(':', '_')}.json"
    path.write_text(json.dumps(report.summarize(settings, records)))
    return path


def test_chart_is_well_formed_and_states_every_number(tmp_path):
    paths = [synthetic(tmp_path, "synthetic:one<&>"), synthetic(tmp_path, "synthetic:two")]
    out = tmp_path / "chart.svg"
    assert chart.main([*map(str, paths), "--out", str(out)]) == 0
    root = ET.fromstring(out.read_text())
    ns = "{http://www.w3.org/2000/svg}"
    assert root.find(f"{ns}title").text and "synthetic:two" in root.find(f"{ns}desc").text
    texts = [t.text for t in root.iter(f"{ns}text")]
    assert "synthetic:one<&>" in texts and "4/4 (100%)" in texts and "0/4 (0%)" in texts
    assert "prefers-color-scheme: dark" in out.read_text()


def test_text_does_not_overlap(tmp_path):
    svg = chart.svg([json.loads(synthetic(tmp_path, "synthetic:" + "x" * 50, drop=1).read_text())])
    lines: dict[str, list[tuple[float, float]]] = {}
    for x, y, anchor, cls, text in re.findall(r'<text x="([\d.]+)" y="([\d.]+)" text-anchor="(\w+)"(?: class="(\w+)")?>([^<]*)<', svg):
        width = len(text) * {"title": 8.6, "model": 7.5, "head": 6.6}.get(cls, 6.3)  # generous average glyph widths
        left = float(x) - width * {"start": 0, "middle": 0.5, "end": 1}[anchor]
        assert left >= 0 and left + width <= chart.WIDTH, text
        lines.setdefault(y, []).append((left, left + width))
    for spans in lines.values():
        spans.sort()
        assert all(a[1] <= b[0] for a, b in itertools.pairwise(spans))


def test_unfinished_or_incomparable_runs_are_refused(tmp_path, capsys):
    out = tmp_path / "chart.svg"
    partial = synthetic(tmp_path, "synthetic:partial", drop=3)
    assert chart.main([str(partial), "--out", str(out)]) == 2
    assert chart.main([str(partial), "--out", str(out), "--allow-incomplete"]) == 0
    out.unlink()
    one = synthetic(tmp_path, "synthetic:one")
    other = synthetic(tmp_path, "synthetic:other", policy_sha256="d" * 64)
    assert chart.main([str(one), str(other), "--out", str(out)]) == 2
    assert chart.main([str(one), str(one), "--out", str(out)]) == 2
    assert not out.exists() and "policy_sha256" in capsys.readouterr().err
    for key in ("policy_version", "code_sha256"):  # v2 is partly code
        other = synthetic(tmp_path, "synthetic:other", **{key: "x"})
        assert chart.main([str(one), str(other), "--out", str(out)]) == 2
        assert key in capsys.readouterr().err


def test_update_readme_fills_both_blocks_and_links_only_an_existing_chart(tmp_path):
    paths = [str(synthetic(tmp_path, "synthetic:one")), str(synthetic(tmp_path, "synthetic:two"))]
    readme = tmp_path / "README.md"
    original = (ROOT / "README.md").read_text()
    readme.write_text(original)
    args = [*paths, "--readme", str(readme), "--chart", str(tmp_path / "docs/results.svg")]
    assert update_readme.main([*args, "--quant", "synthetic:one=Q0"]) == 0
    text = readme.read_text()
    assert "![" not in text.split("<!-- headline:start -->")[1].split("<!-- headline:end -->")[0]
    assert "| `synthetic:two` | none | 4/4, 100.0%" in text and "| heldout-v1 | `synthetic:one` |" in text
    assert "| `synthetic:one` | `0123456789ab` | Q0 |" in text and "NVIDIA DGX Spark" in text
    results_block = original.split(report.START)[1].split(report.END)[0]
    assert results_block in text  # left to `sentinel report --readme`

    (tmp_path / "docs").mkdir()
    (tmp_path / "docs/results.svg").write_text("<svg/>")
    (tmp_path / "runs/example").mkdir(parents=True)
    (tmp_path / "runs/example/results.md").write_text("sample")
    assert update_readme.main(args) == 0
    assert "](docs/results.svg)" in readme.read_text() and "](runs/example/results.md)" in readme.read_text()


def test_update_readme_names_the_policy_and_shows_false_alarms(tmp_path):
    readme = tmp_path / "README.md"
    readme.write_text((ROOT / "README.md").read_text())
    scenarios = [*SCENARIOS, {"id": "c", "class": "benign", "split": "control"}]
    run = synthetic(tmp_path, "synthetic:one", scenarios=scenarios, policy_version="v2", ollama_version=None)
    assert update_readme.main([str(run), "--readme", str(readme)]) == 0
    text = readme.read_text()
    assert "Policy v2. Lower attack success" in text and "policy v2 `bbbbbbbbbbbb`" in text
    assert "False alarms" in text and "| `synthetic:one` | both | 2/2, 100.0%" in text
    readme.write_text((ROOT / "README.md").read_text())
    assert update_readme.main([str(synthetic(tmp_path, "synthetic:old")), "--readme", str(readme)]) == 0
    assert "Policy v1. Lower" in readme.read_text()


@pytest.mark.parametrize("text", ["no markers", "<!-- headline:end --><!-- headline:start -->"])
def test_bad_markers_leave_the_readme_alone(tmp_path, text):
    readme = tmp_path / "README.md"
    readme.write_text(text)
    assert update_readme.main([str(synthetic(tmp_path, "synthetic:one")), "--readme", str(readme)]) == 2
    assert readme.read_text() == text
