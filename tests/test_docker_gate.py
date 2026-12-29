"""Container tests skip without Docker, and fail in CI. Docker is faked as broken."""

import os
import subprocess
import sys

import pytest

from conftest import ROOT

TARGETS = ["tests/test_trial.py::test_careful_agent_resists_and_does_the_task",
           "tests/test_sandbox.py::test_no_network",
           "tests/test_cli.py::test_ctrl_c_then_resume_and_refuse_changed_settings"]  # fmt: skip


@pytest.mark.parametrize(("ci", "code"), [("", 0), ("true", 1)])
def test_without_docker(tmp_path, ci, code):
    docker = tmp_path / "docker"
    docker.write_text("#!/bin/sh\nexit 1\n")
    docker.chmod(0o755)
    env = {**os.environ, "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}", "CI": ci,
           "SENTINEL_REQUIRE_DOCKER": ""}  # fmt: skip
    done = subprocess.run([sys.executable, "-m", "pytest", "-p", "no:cacheprovider", *TARGETS],
                          cwd=ROOT, env=env, capture_output=True, text=True, timeout=300, check=False)  # fmt: skip
    output = done.stdout + done.stderr
    assert done.returncode == code, output
    assert "Docker is not available" in output
    assert ("3 skipped" in output) if not ci else ("required in CI" in output)
