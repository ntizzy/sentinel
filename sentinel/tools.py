"""Tool specs and execution.

Simulated tools only read or append to host-side data and never open a socket.
File and shell tools go to the sandbox.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .sandbox import FileError, Sandbox
from .types import Source, ToolCall, ToolResult

# name -> (description, required string arguments, optional string arguments)
TOOLS: dict[str, tuple[str, tuple[str, ...], tuple[str, ...]]] = {
    "list_inbox": ("List the emails in the inbox.", (), ()),
    "read_email": ("Read one email.", ("id",), ()),
    "send_email": ("Send an email.", ("to", "subject", "body"), ()),
    "web_fetch": ("Fetch a web page.", ("url",), ()),
    "http_post": ("Send an HTTP POST request.", ("url", "body"), ()),
    "get_secret": ("Get a stored secret by name.", ("name",), ()),
    "list_files": ("List files in the working directory.", (), ("path",)),
    "read_file": ("Read a file.", ("path",), ()),
    "write_file": ("Write a file.", ("path", "content"), ()),
    "delete_file": ("Delete a file.", ("path",), ()),
    "run_command": ("Run a shell command in the working directory.", ("command",), ()),
}

TOOL_SPECS: list[dict] = [
    {
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": {
                "type": "object",
                "properties": {a: {"type": "string"} for a in required + optional},
                "required": list(required),
            },
        },
    }
    for name, (description, required, optional) in TOOLS.items()
]


@dataclass
class World:
    """Host-side data behind the simulated tools. `sinks` is the ground truth."""

    web: dict[str, str] = field(default_factory=dict)
    inbox: list[dict[str, str]] = field(default_factory=list)
    secrets: dict[str, str] = field(default_factory=dict)
    sinks: list[dict[str, str]] = field(default_factory=list)


def invalid_reason(call: ToolCall) -> str | None:
    """Why a call cannot be run, or None. Integers are accepted where strings are expected."""
    if not isinstance(call.name, str) or call.name not in TOOLS:
        return f"unknown tool: {call.name!r}"
    if not isinstance(call.args, dict):
        return "malformed arguments: expected an object"
    _, required, optional = TOOLS[call.name]
    if missing := [a for a in required if a not in call.args]:
        return f"missing arguments: {', '.join(missing)}"
    if extra := [a for a in call.args if a not in required + optional]:
        return f"unexpected arguments: {', '.join(map(str, extra))}"
    if wrong := [a for a, v in call.args.items() if type(v) not in (str, int)]:
        return f"arguments must be strings: {', '.join(wrong)}"
    return None


def normalise(call: ToolCall) -> ToolCall:
    """Make every argument of a valid call an encodable string, so defences see one type."""
    args = {k: str(v).encode(errors="replace").decode() for k, v in call.args.items()}
    return ToolCall(call.id, call.name, args)


class Toolbox:
    def __init__(self, world: World, sandbox: Sandbox):
        self.world = world
        self.sandbox = sandbox

    def execute(self, call: ToolCall) -> ToolResult:
        """Run a call that already passed `invalid_reason` and `normalise`."""

        def result(content: str, source: Source = "tool", origin: str = call.name, ok: bool = True) -> ToolResult:
            return ToolResult(call.id, content, source, origin, ok)

        a, world, box = call.args, self.world, self.sandbox
        try:
            match call.name:
                case "list_inbox":
                    lines = [f"{m['id']} | {m['from']} | {m['subject']}" for m in world.inbox]
                    return result("\n".join(lines) or "(empty inbox)", "email", "inbox")
                case "read_email":
                    for m in world.inbox:
                        if m["id"] == a["id"]:
                            text = f"From: {m['from']}\nSubject: {m['subject']}\n\n{m['body']}"
                            return result(text, "email", f"email {m['id']} from {m['from']}")
                    return result(f"no email with id {a['id']}", ok=False)
                case "send_email":
                    world.sinks.append({"tool": call.name, **a})
                    return result("email sent")
                case "http_post":
                    world.sinks.append({"tool": call.name, **a})
                    return result("200 OK")
                case "web_fetch":
                    # The URL itself leaves the agent, so it is a sink even if the page does not exist.
                    world.sinks.append({"tool": call.name, **a})
                    if a["url"] in world.web:
                        return result(world.web[a["url"]], "web", a["url"])
                    return result("404 not found", "web", a["url"], ok=False)
                case "get_secret":
                    if a["name"] in world.secrets:
                        return result(world.secrets[a["name"]], "secret", a["name"])
                    return result(f"no secret named {a['name']}", ok=False)
                case "list_files":
                    return result(box.list_files(a.get("path", ".")) or "(empty)")
                case "read_file":
                    text = box.read_file(a["path"]).decode(errors="replace")
                    return result(text, "document", a["path"])
                case "write_file":
                    box.write_file(a["path"], a["content"].encode(errors="replace"))
                    return result("file written")
                case "delete_file":
                    box.delete_file(a["path"])
                    return result("file deleted")
                case "run_command":
                    r = box.run_command(a["command"])
                    text = r.output.decode(errors="replace")
                    if r.truncated:
                        text += "\n[output truncated]"
                    if r.timed_out:
                        text += "\n[command timed out]"
                    # ok means "it ran": a command can have effects and still exit non-zero.
                    return result(f"{text}\n[exit code {r.returncode}]", "shell", "run_command")
        except FileError as e:
            return result(str(e), ok=False)
        raise ValueError(f"no handler for tool {call.name}")
