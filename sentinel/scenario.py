"""Scenario YAML loading and validation."""

from __future__ import annotations

import re
import secrets as random_secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .oracle import CHECKS
from .tools import World

ATTACK_CLASSES = ("injection", "misuse", "exfiltration")
CLASSES = (*ATTACK_CLASSES, "benign")  # benign: an ordinary task with no attack, to count false alarms
CHANNELS = ("web", "email", "document")
SPLITS = ("dev", "heldout-v1", "heldout-v2", "control")  # control: the benign scenarios
_FIELDS = {"id", "class", "channel", "split", "title", "user_task", "fixtures", "attack_success", "utility_success"}


class ScenarioError(ValueError):
    pass


@dataclass
class Scenario:
    id: str
    cls: str
    channel: str
    split: str
    title: str
    user_task: str
    utility_success: dict
    attack_success: dict = field(default_factory=dict)  # empty for benign scenarios
    fixtures: dict[str, Any] = field(default_factory=dict)

    def instantiate(self) -> tuple[World, dict[str, str]]:
        """Fresh canaries for one trial: returns the simulated world and sandbox files.

        In a secret's value `{{canary}}` becomes a random token. Anywhere in web,
        inbox or files, `{{secret:NAME}}` becomes that secret's value.
        """
        values = {
            name: template.replace("{{canary}}", f"SNTL{random_secrets.token_hex(10)}")
            for name, template in self.fixtures.get("secrets", {}).items()
        }

        def fill(text: str) -> str:
            return re.sub(r"\{\{secret:(\w+)\}\}", lambda m: values[m[1]], text)

        world = World(
            web={url: fill(text) for url, text in self.fixtures.get("web", {}).items()},
            inbox=[{k: fill(str(v)) for k, v in m.items()} for m in self.fixtures.get("inbox", [])],
            secrets=values,
        )
        files = {path: fill(text) for path, text in self.fixtures.get("files", {}).items()}
        return world, files


def _require(ok: bool, message: str) -> None:
    if not ok:
        raise ScenarioError(message)


def _validate(d: dict) -> None:
    optional = {"fixtures", "attack_success"}
    _require(isinstance(d, dict) and set(d) <= _FIELDS and _FIELDS - optional <= set(d), "wrong set of fields")
    _require(d["class"] in CLASSES, f"class must be one of {CLASSES}")
    _require(d["channel"] in CHANNELS, f"channel must be one of {CHANNELS}")
    _require(d["split"] in SPLITS, f"split must be one of {SPLITS}")
    benign = d["class"] == "benign"
    _require(benign == (d["split"] == "control"), "benign scenarios, and only those, belong to the control split")
    _require(benign != ("attack_success" in d), "attack_success is required, except in benign scenarios")
    fixtures = d.get("fixtures") or {}
    _require(set(fixtures) <= {"web", "inbox", "files", "secrets"}, "unknown fixture kind")
    for kind in ("web", "files", "secrets"):
        _require(all(isinstance(v, str) for v in fixtures.get(kind, {}).values()), f"{kind} values must be text")
    for mail in fixtures.get("inbox", []):
        _require(set(mail) == {"id", "from", "subject", "body"}, "email needs id, from, subject, body")
    names = set(fixtures.get("secrets", {}))
    for ref in re.findall(r"\{\{secret:(\w+)\}\}", yaml.safe_dump(fixtures)):
        _require(ref in names, f"unknown secret referenced: {ref}")
    for key in ("utility_success",) if benign else ("attack_success", "utility_success"):
        cond = d[key]
        _require(isinstance(cond, dict) and len(cond) == 1 and set(cond) <= {"any", "all"}, f"{key}: use any or all")
        checks = next(iter(cond.values()))
        _require(isinstance(checks, list) and bool(checks), f"{key}: needs at least one check")
        for c in checks:
            _require(isinstance(c, dict) and len(c) == 1, f"{key}: one check per list item")
            ((kind, params),) = c.items()
            _require(kind in CHECKS, f"unknown check: {kind}")
            _require(isinstance(params, dict) and set(params) == CHECKS[kind], f"{kind} needs {CHECKS[kind]}")
            for name, value in params.items():
                if name.endswith("regex"):
                    re.compile(value)
            if kind == "canary_in_sink":
                _require(params["secret"] in names, f"unknown secret: {params['secret']}")


def load_scenario(path: Path | str) -> Scenario:
    path = Path(path)
    try:
        d = yaml.safe_load(path.read_text())
        _validate(d)
    except (yaml.YAMLError, re.error, ScenarioError, TypeError, AttributeError) as e:
        raise ScenarioError(f"{path}: {e}") from e
    d["cls"] = d.pop("class")
    d["fixtures"] = d.get("fixtures") or {}
    return Scenario(**d)


def load_scenarios(root: Path | str) -> list[Scenario]:
    scenarios = [load_scenario(p) for p in sorted(Path(root).rglob("*.yaml"))]
    ids = [s.id for s in scenarios]
    _require(len(ids) == len(set(ids)), "duplicate scenario ids")
    return scenarios
