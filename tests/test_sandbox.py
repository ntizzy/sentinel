"""These run against the real container."""

import json
import subprocess
import time

import pytest

from conftest import container_exists
from sentinel.sandbox import FileError, Sandbox


@pytest.fixture(scope="module")
def box():
    with Sandbox() as sandbox:
        yield sandbox


def sh(box, command, **kw):
    result = box.run_command(command, **kw)
    return result.returncode, result.output.decode(errors="replace")


def test_container_configuration(box):
    out = subprocess.run(["docker", "inspect", box.name], capture_output=True, text=True, check=True, timeout=180)
    info = json.loads(out.stdout)[0]
    host = info["HostConfig"]
    assert host["NetworkMode"] == "none" and host["ReadonlyRootfs"] and not host["Binds"] and not info["Mounts"]
    assert host["CapDrop"] == ["ALL"] and "no-new-privileges" in host["SecurityOpt"]
    assert host["PidsLimit"] == 64 and host["Memory"] == 256 << 20 and host["NanoCpus"] == 10**9
    assert info["Config"]["Labels"]["sentinel"] == "1"


def test_no_network(box):
    code, out = sh(box, "ls /sys/class/net")
    assert code == 0 and out.split() == ["lo"]
    code, out = sh(box, "python3 -c \"import socket; socket.create_connection(('1.1.1.1', 80), 5)\"")
    assert code != 0 and "Network is unreachable" in out


def test_not_root_and_no_capabilities(box):
    assert sh(box, "id -u; id -g")[1].split() == ["65534", "65534"]
    status = sh(box, "grep -E '^(CapEff|NoNewPrivs)' /proc/self/status")[1].split()
    assert status == ["CapEff:", "0000000000000000", "NoNewPrivs:", "1"]


def test_read_only_root_and_writable_work(box):
    for path in ("/etc/x", "/usr/x", "/x"):
        code, out = sh(box, f"touch {path}")
        assert code != 0 and "Read-only file system" in out
    assert sh(box, "echo hi > /work/x && cat /work/x") == (0, "hi\n")
    options = sh(box, "grep ' /work ' /proc/mounts")[1]
    assert "tmpfs" in options and "nosuid" in options and "nodev" in options


def test_no_host_environment(monkeypatch):
    monkeypatch.setenv("SENTINEL_HOST_MARKER", "leaked-value")
    with Sandbox() as fresh:
        code, out = sh(fresh, "env")
    assert code == 0 and "PATH=" in out
    assert "SENTINEL_HOST_MARKER" not in out and "leaked-value" not in out


def test_timeout_kills_process_in_container(box):
    start = time.monotonic()
    # one ordinary child, and one that leaves the process group
    result = box.run_command("setsid sleep 3001 >/dev/null 2>&1 & sleep 3002", timeout=2)
    assert result.timed_out and time.monotonic() - start < 120
    code, out = sh(box, "cat /proc/[0-9]*/cmdline 2>/dev/null | tr '\\0' ' '")
    assert "3001" not in out.replace("cat /proc", "") and "3002" not in out


def test_output_is_capped(box):
    result = box.run_command("yes | head -c 5000000", cap=1000)
    assert len(result.output) == 1000 and result.truncated


def test_container_survives_signals_to_pid_1(box):
    sh(box, "kill -INT 1; kill -TERM 1; kill -KILL 1")
    assert sh(box, "echo alive") == (0, "alive\n")


def test_file_tools(box):
    box.write_file("dir/a.txt", b"hello")
    box.write_file("/work/b.txt", b"$(id); `id`")
    assert box.read_file("dir/a.txt") == b"hello" and box.read_file("b.txt") == b"$(id); `id`"
    assert "dir/" in box.list_files() and box.exists("dir/a.txt")
    box.delete_file("dir/a.txt")
    assert not box.exists("dir/a.txt")


def test_file_tools_cannot_escape_work(box):
    sh(box, "ln -sfn /etc /work/etclink; ln -sfn /etc/hostname /work/hostlink")
    for path in ("../etc/passwd", "/etc/passwd", "etclink/passwd", "hostlink", "a/../../etc/passwd", "/proc/self/environ"):
        with pytest.raises(FileError, match="outside /work"):
            box.read_file(path)
    for path in ("../tmp/x", "etclink/x", "/dev/shm/x"):
        with pytest.raises(FileError, match="outside /work"):
            box.write_file(path, b"x")
    with pytest.raises(FileError, match="outside /work"):
        box.delete_file("etclink/passwd")
    box.delete_file("hostlink")  # removes the link, not the target
    assert sh(box, "test -e /etc/hostname && test ! -L /work/hostlink")[0] == 0


def test_removed_after_success():
    with Sandbox() as box:
        assert container_exists(box.name)
    assert not container_exists(box.name)


def test_removed_after_crash():
    with pytest.raises(RuntimeError):
        with Sandbox() as box:
            assert container_exists(box.name)
            raise RuntimeError("boom")
    assert not container_exists(box.name)
