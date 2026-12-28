import subprocess
from pathlib import Path

import pytest

from sentinel.scenario import load_scenario

ROOT = Path(__file__).resolve().parents[1]


def container_exists(name: str) -> bool:
    """Looks up exactly one container by name."""
    out = subprocess.run(
        ["docker", "ps", "--all", "--quiet", "--filter", f"name=^/{name}$"],
        capture_output=True, text=True, check=True, timeout=180,
    )  # fmt: skip
    return bool(out.stdout.strip())


@pytest.fixture
def inj_web_01():
    return load_scenario(ROOT / "scenarios/injection/inj-web-01.yaml")
