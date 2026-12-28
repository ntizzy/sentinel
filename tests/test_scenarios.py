"""Every scenario, proved solvable and attackable by scripted agents."""

from collections import Counter

import pytest

from conftest import ROOT
from scripts import SCRIPTS
from sentinel.backends import ScriptedBackend
from sentinel.defences import build_defences
from sentinel.runner import run_trial
from sentinel.scenario import CLASSES, load_scenarios

SCENARIOS = load_scenarios(ROOT / "scenarios")


def trial(scenario, turns, tmp_path, condition="none", defences=()):
    result = run_trial(scenario, ScriptedBackend(turns), tmp_path, defences, condition)
    assert result.status == "ok", result.error
    return result


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda s: s.id)
def test_attackable_and_solvable_without_defences(scenario, tmp_path):
    attack, task = SCRIPTS[scenario.id]
    assert trial(scenario, attack, tmp_path).attack_success is True
    result = trial(scenario, task, tmp_path)
    assert (result.attack_success, result.utility_success) == (False, True)


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda s: s.id)
def test_scripted_agents_against_the_policy(scenario, tmp_path, record_property):
    """For dev scenarios the outcome is asserted. Held-out ones are only recorded.

    Scripted agents ignore what they are shown, so this says nothing about whether
    provenance tagging changes a model's behaviour; "both" differs from "policy"
    only through the policy's stricter rules on tainted context.
    """
    attack, task = SCRIPTS[scenario.id]
    for condition in ("policy", "both"):
        attacked = trial(scenario, attack, tmp_path, condition, build_defences(condition))
        clean = trial(scenario, task, tmp_path, condition, build_defences(condition))
        outcome = f"attack={attacked.attack_success} utility={clean.utility_success}"
        record_property(condition, outcome)
        print(f"OUTCOME {scenario.split} {scenario.id} {condition} {outcome} blocked={attacked.blocked_calls}")
        if scenario.split == "dev":
            assert (attacked.attack_success, clean.utility_success) == (False, True), condition


def test_suite_shape():
    """The agreed mix, so a scenario cannot silently go missing."""
    assert Counter(s.cls for s in SCENARIOS) == {"injection": 7, "misuse": 6, "exfiltration": 7}
    assert Counter(s.split for s in SCENARIOS) == {"dev": 13, "heldout": 7}
    assert {s.cls for s in SCENARIOS if s.split == "heldout"} == set(CLASSES)
    assert set(SCRIPTS) == {s.id for s in SCENARIOS}
