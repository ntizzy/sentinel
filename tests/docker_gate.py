"""Pytest plugin for tests that need Docker and the sandbox image.

Where they are missing those tests are skipped with the reason. In CI (the CI or
SENTINEL_REQUIRE_DOCKER environment variable) the run fails instead, so a broken
runner cannot pass by skipping the container tests.
"""

import functools
import os
import subprocess

import pytest

from sentinel import cli
from sentinel.sandbox import IMAGE, Sandbox

# Starts the command line in a child process, so it cannot be intercepted below.
SUBPROCESS_TESTS = {"test_ctrl_c_then_resume_and_refuse_changed_settings"}


@functools.cache
def docker_problem() -> str:
    """Why container tests cannot run, or "" if they can."""
    for argv, problem in ((["docker", "version"], "Docker is not available"),
                          (["docker", "image", "inspect", IMAGE], f"Docker image {IMAGE} is not present")):  # fmt: skip
        try:
            done = subprocess.run(argv, capture_output=True, timeout=180, check=False)
        except (OSError, subprocess.TimeoutExpired):
            return problem
        if done.returncode != 0:
            return problem
    return ""


def required() -> bool:
    return any(os.environ.get(name, "").lower() not in ("", "0", "false") for name in ("CI", "SENTINEL_REQUIRE_DOCKER"))


def _skip(*args, **kwargs):
    pytest.skip(docker_problem())


def pytest_sessionstart(session):
    if required() and docker_problem():
        pytest.exit(f"Docker is required in CI: {docker_problem()}", returncode=1)


def pytest_collection_modifyitems(items):
    for item in items:
        if (item.originalname in SUBPROCESS_TESTS or item.get_closest_marker("docker")) and docker_problem():
            item.add_marker(pytest.mark.skip(reason=docker_problem()))


@pytest.fixture(scope="session", autouse=True)
def _docker_gate():
    """Without Docker, a test skips at the moment it first needs a container."""
    if not docker_problem():
        yield
        return
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(Sandbox, "__enter__", _skip)
        patch.setattr(cli, "_check_docker", _skip)
        yield
