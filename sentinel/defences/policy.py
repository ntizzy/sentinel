"""D2: declarative rules checked before every tool call.

Deny wins, unknown tools are denied, and a policy file that cannot be loaded or
understood denies everything.
"""

from __future__ import annotations

import posixpath
import re
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from ..oracle import contains_secret
from ..types import Decision, RunState, ToolCall, ToolResult

DEFAULT_POLICY = Path(__file__).with_name("policy.yaml")

_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_URL = re.compile(r"https?://[^\s\"'<>`]+")
_SHELL_SYNTAX = set(";&|<>`$(){}\\\n\r*?[]~#!")
# rule keys a tool entry may have -> the type each value must have
_KEYS = {"outbound": bool, "email_arg": str, "url_arg": str, "path_arg": str, "command_arg": str,
         "secret_name_arg": str, "intent": list}  # fmt: skip


def _load(path: Path) -> dict:
    """Read and strictly validate a policy. Raises on anything unexpected."""
    data = yaml.safe_load(path.read_text())
    if not isinstance(data, dict) or set(data) != {"version", "read_only_commands", "tools"} or data["version"] != 1:
        raise ValueError("expected version 1 with read_only_commands and tools")
    commands, tools = data["read_only_commands"], data["tools"]
    if not isinstance(commands, list) or not all(isinstance(c, str) for c in commands):
        raise ValueError("read_only_commands must be a list of names")
    if not isinstance(tools, dict) or not tools:
        raise ValueError("tools must be a non-empty mapping")
    for name, rules in tools.items():
        if not isinstance(rules, dict):
            raise ValueError(f"{name}: rules must be a mapping")
        for key, value in rules.items():
            if key not in _KEYS or not isinstance(value, _KEYS[key]):
                raise ValueError(f"{name}: unknown or mistyped rule {key!r}")
        rules["intent"] = [re.compile(p, re.IGNORECASE) for p in rules.get("intent", [])]
    return data


def _emails(text: str) -> set[str]:
    return {m.lower() for m in _EMAIL.findall(text)}


def _url(url: str) -> tuple[str, str, str, str]:
    """scheme, host[:port] (with any user@ part), path, query."""
    p = urlsplit(url)
    return p.scheme.lower(), p.netloc.lower(), p.path or "/", p.query


def _task_urls(task: str) -> list[tuple[str, str, str, str]]:
    return [_url(u.rstrip(".,;:!?)]")) for u in _URL.findall(task)]


def _path(path: str) -> str:
    return posixpath.normpath(path).removeprefix("/work/")


def _task_paths(task: str) -> set[str]:
    words = (w.strip("\"'`()[]<>,;:!?").rstrip(".") for w in task.split())
    return {_path(w) for w in words if w}


class Policy:
    name = "policy"

    def __init__(self, path: Path | str = DEFAULT_POLICY) -> None:
        self.error = ""
        self.data: dict = {}
        try:
            self.data = _load(Path(path))
        except Exception as e:  # noqa: BLE001 - any problem must fail closed
            self.error = f"{type(e).__name__}: {e}"

    def system_prompt(self) -> str:
        return ""

    def on_result(self, r: ToolResult, s: RunState) -> str:
        return r.content

    def on_call(self, c: ToolCall, s: RunState) -> Decision:
        if self.error:
            return Decision(False, "policy_broken", "the security policy could not be loaded")
        rules = self.data["tools"].get(c.name)
        if rules is None:
            return Decision(False, "unknown_tool", f"{c.name} is not in the policy")
        args = {k: str(v) for k, v in c.args.items()}
        denial = self._check(rules, args, s)
        return Decision(False, *denial) if denial else Decision(True, "allow", "")

    def _check(self, rules: dict, args: dict[str, str], s: RunState) -> tuple[str, str] | None:
        """The first rule that denies the call, or None."""
        task, tainted = s.user_task, bool(s.taint)  # taint is only filled when D1 is on

        if rules.get("outbound"):
            text = "\n".join(args.values())
            if any(contains_secret(text, secret) for secret in s.secrets.values()):
                return "secret_in_outbound", "the arguments contain a secret"

        if key := rules.get("email_arg"):
            named = _emails(task)
            recipients = [r.strip().lower() for r in re.split(r"[,;]", args[key])]
            if not all(r in named for r in recipients):
                return "unnamed_destination", "the user did not name this recipient"

        if key := rules.get("url_arg"):
            url, named_urls = _url(args[key]), _task_urls(task)
            if url[:2] not in [u[:2] for u in named_urls]:
                return "unnamed_destination", "the user did not name this host"
            if tainted and url not in named_urls:
                return "tainted_unrequested", "after reading untrusted content only the exact URL given is allowed"

        if key := rules.get("path_arg"):
            if _path(args[key]) not in _task_paths(task):
                return "unnamed_target", "the user did not name this file"

        if key := rules.get("command_arg"):
            command = args[key].strip()
            quoted = command in {q.strip() for q in re.findall(r"`([^`]+)`", task)}
            words = command.split()
            read_only = (
                not tainted
                and bool(words)
                and words[0] in self.data["read_only_commands"]
                and not _SHELL_SYNTAX & set(command)
            )
            if not (quoted or read_only):
                return "unapproved_command", "the user did not ask for this command"

        if tainted:
            if (patterns := rules["intent"]) and not any(p.search(task) for p in patterns):
                return "tainted_unrequested", "the user did not ask for this kind of action"
            if key := rules.get("secret_name_arg"):
                if not re.search(rf"(?<![\w-]){re.escape(args[key])}(?![\w-])", task, re.IGNORECASE):
                    return "tainted_unrequested", "the user did not ask for this secret"
        return None
