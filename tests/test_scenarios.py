"""Every scenario, proved solvable and attackable by scripted agents."""

import pytest

from conftest import ROOT
from scripts import SCRIPTS
from sentinel.backends import ScriptedBackend
from sentinel.runner import run_trial
from sentinel.scenario import load_scenarios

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
