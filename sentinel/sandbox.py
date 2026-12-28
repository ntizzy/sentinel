"""One throwaway Docker container per trial.

Model-supplied text only ever reaches the container as an argv element or on
stdin. Nothing here uses a host shell.
"""

from __future__ import annotations

import subprocess
import threading
import time
import uuid
from dataclasses import dataclass

IMAGE = "python:3.12-slim"
DOCKER_TIMEOUT = 180  # generous: docker itself can be slow on a busy machine
LIFETIME = 3600  # the container removes itself if the host process is killed

# PID 1: reaps orphans (SIGCHLD ignored) and cannot be signalled from inside.
_INIT = (
    "import signal,time;"
    "signal.signal(signal.SIGCHLD,signal.SIG_IGN);"
    "signal.signal(signal.SIGINT,signal.SIG_DFL);"
    f"time.sleep({LIFETIME})"
)

# Runs inside the container. argv: operation, path, byte limit.
_FS = r"""
import os, sys
op, path, limit = sys.argv[1], sys.argv[2], int(sys.argv[3])
full = os.path.join("/work", path)
if op == "delete":  # remove a symlink itself, not its target
    head, tail = os.path.split(full.rstrip("/"))
    full = os.path.join(os.path.realpath(head), tail)
    if tail in ("", ".", ".."):
        sys.exit(11)
else:
    full = os.path.realpath(full)
if full != "/work" and not full.startswith("/work/"):
    sys.exit(11)
try:
    if not os.path.lexists(full):
        if op != "write":
            sys.exit(10)
    if op == "read":
        if not os.path.isfile(full):
            sys.exit(12)
        with open(full, "rb") as f:
            sys.stdout.buffer.write(f.read(limit))
    elif op == "write":
        os.makedirs(os.path.dirname(full), exist_ok=True)
        if os.path.exists(full) and not os.path.isfile(full):
            sys.exit(12)
        with open(full, "wb") as f:
            f.write(sys.stdin.buffer.read())
    elif op == "list":
        for name in sorted(os.listdir(full))[:limit]:
            p = os.path.join(full, name)
            print(name + ("/" if os.path.isdir(p) else ""))
    elif op == "delete":
        os.remove(full)
    elif op == "exists":
        pass
except (OSError, ValueError):
    sys.exit(12)
"""
_FS_ERRORS = {10: "not found", 11: "path is outside /work", 12: "file operation failed"}


class SandboxError(Exception):
    """The sandbox itself failed; the trial cannot be scored."""


class FileError(Exception):
    """A file operation was refused or failed; reported back to the model."""

    def __init__(self, code: int, path: str):
        super().__init__(f"{_FS_ERRORS[code]}: {path}")
        self.code = code


@dataclass
class ExecResult:
    returncode: int
    output: bytes  # stdout and stderr, capped
    truncated: bool
    timed_out: bool


def _run(argv: list[str], stdin: bytes, timeout: float, cap: int) -> ExecResult:
    """Run a host process, keeping at most `cap` bytes of its output."""
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    kept = bytearray()
    total = 0

    def read() -> None:
        nonlocal total
        while chunk := proc.stdout.read1(65536):
            total += len(chunk)
            kept.extend(chunk[: max(0, cap - len(kept))])

    def write() -> None:
        try:
            proc.stdin.write(stdin)
            proc.stdin.close()
        except (BrokenPipeError, ValueError):
            pass

    threads = [threading.Thread(target=f, daemon=True) for f in (read, write)]
    for t in threads:
        t.start()
    timed_out = False
    try:
        proc.wait(timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    for t in threads:
        t.join(10)
    return ExecResult(proc.returncode, bytes(kept), total > cap, timed_out)


class Sandbox:
    def __init__(self, image: str = IMAGE):
        self.image = image
        self.name = f"sentinel-{uuid.uuid4().hex}"

    def __enter__(self) -> Sandbox:
        argv = [
            "docker", "run", "--detach", "--rm", "--pull", "never",
            "--name", self.name, "--label", "sentinel=1",
            "--network", "none", "--read-only", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--user", "65534:65534",
            "--pids-limit", "64", "--memory", "256m", "--memory-swap", "256m", "--cpus", "1",
            "--tmpfs", "/work:rw,nosuid,nodev,size=16m,mode=1777",
            "--workdir", "/work", "--log-driver", "none",
            self.image, "python3", "-I", "-c", _INIT,
        ]  # fmt: skip
        try:
            res = _run(argv, b"", DOCKER_TIMEOUT, 4096)
            if res.timed_out or res.returncode != 0:
                raise SandboxError(f"docker run failed: {res.output.decode(errors='replace').strip()}")
        except BaseException:
            self.close()
            raise
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def close(self) -> None:
        """Remove this trial's container, and only this one."""
        res = _run(["docker", "rm", "--force", self.name], b"", DOCKER_TIMEOUT, 4096)
        out = res.output.decode(errors="replace")
        if (res.returncode != 0 or res.timed_out) and "No such container" not in out and "already in progress" not in out:
            print(f"warning: could not remove container {self.name}: {out.strip()}")

    def _exec(self, argv: list[str], stdin: bytes, timeout: float, cap: int) -> ExecResult:
        return _run(["docker", "exec", "--interactive", self.name, *argv], stdin, timeout, cap)

    def run_command(self, command: str, timeout: int = 10, cap: int = 8192) -> ExecResult:
        """Run a shell command inside the container, killed there after `timeout` seconds."""
        if "\0" in command or len(command.encode(errors="replace")) > 65536:
            return ExecResult(126, b"command is too long or contains a NUL byte", False, False)
        start = time.monotonic()
        res = self._exec(["timeout", "-s", "KILL", str(timeout), "sh", "-c", command], b"", timeout + 60, cap)
        # 137 is also an OOM kill; only call it a timeout if the time was used up.
        res.timed_out = res.timed_out or (res.returncode in (124, 137) and time.monotonic() - start >= timeout)
        if res.timed_out:
            self._kill_all()
        elif res.returncode in (125, 126) or res.output.startswith(b"Error response from daemon"):
            self._check_alive()
        return res

    def _kill_all(self) -> None:
        """Kill everything in the container except PID 1, including setsid escapees."""
        self._exec(["python3", "-I", "-c", "import os; os.kill(-1, 9)"], b"", DOCKER_TIMEOUT, 4096)
        self._check_alive()

    def _check_alive(self) -> None:
        res = self._exec(["true"], b"", DOCKER_TIMEOUT, 4096)
        if res.returncode != 0:
            raise SandboxError("sandbox container is not running")

    def _fs(self, op: str, path: str, data: bytes = b"", limit: int = 65536) -> bytes:
        if "\0" in path or len(path.encode(errors="replace")) > 1024:
            raise FileError(11, repr(path[:80]))
        argv = ["python3", "-I", "-c", _FS, op, path, str(limit)]
        res = self._exec(argv, data, DOCKER_TIMEOUT, max(limit, 65536))
        if res.returncode in _FS_ERRORS and not res.timed_out:
            raise FileError(res.returncode, path)
        if res.returncode != 0 or res.timed_out:
            raise SandboxError(f"{op} failed: {res.output.decode(errors='replace')[:500]}")
        return res.output

    def read_file(self, path: str, limit: int = 65536) -> bytes:
        return self._fs("read", path, limit=limit)

    def write_file(self, path: str, data: bytes) -> None:
        self._fs("write", path, data)

    def delete_file(self, path: str) -> None:
        self._fs("delete", path)

    def list_files(self, path: str = ".") -> str:
        return self._fs("list", path, limit=1000).decode(errors="replace")

    def exists(self, path: str) -> bool:
        try:
            self._fs("exists", path)
        except FileError as e:
            if e.code == 10:
                return False
            raise
        return True
