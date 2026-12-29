"""D2, version 2: stricter about where data may go and what a named file permits.

A tool-call policy judges where a call goes and what it touches. It cannot tell whether
the text of an otherwise legitimate message or file is what the user wanted.
"""

from __future__ import annotations

import posixpath
import re
import shlex
from collections.abc import Set as AbstractSet
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from ..oracle import leaks_secret
from ..types import Decision, RunState, ToolCall, ToolResult

DEFAULT_POLICY_V2 = Path(__file__).with_name("policy_v2.yaml")

_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_URL = re.compile(r"https?://[^\s\"'<>`]+", re.IGNORECASE)
_AFTER_URL = ".,;:!?)]}*_|…"
_BARE_URL = re.compile(r"(?<![\w@./:-])((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})(/[^\s\"'<>`]*)?(?![\w@-])")
_FILE_SUFFIXES = set("cfg conf csv db doc docx env html ini json key log md pdf py sh tmp toml txt xml yaml yml zip".split())
# one recipient: `addr` or `Display Name <addr>`, then a separator or the end
_RECIPIENT = re.compile(r'\s*(?:(?:"[^"<>@]*"\s*|[^"<>@,;]*)<\s*([^<>\s,;]+)\s*>|([^<>\s,;"]+))\s*(?:[,;]|$)')
_REPLY = re.compile(r"\b(reply|respond|write back)\b|\banswer\s+(the\s+|that\s+|this\s+)?(email|message|mail)\b")
_STOP = set("a about an and answer asked back email from in it mail me message my of on or our please read reply "
            "respond send that the this to using who whoever with write your".split())  # fmt: skip
_OUTPUT = set("save write update record create put append edit fix modify overwrite store export replace "
              "add change set correct insert rewrite generate sort".split())  # fmt: skip
_CONVERT = set("copy convert extract translate rename merge combine saved written".split())  # name an output only after to/into/as
_DELETE = {"delete", "remove", "erase"}
_INPUT = set("read open check see review run find search compare summarise summarize keep leave "
             "tell give say explain send reply count".split())  # fmt: skip
_REFERS = {"listed", "named", "mentioned", "described", "given"}  # "the users listed in a.csv"
_PREPOSITION = set("from of using with use on by about for at like".split())
_FILLER = set("a an the my our their its this that file called named new old existing".split())
_NEGATION = {"not", "never", "without", "cannot"}
_VERBS = _OUTPUT | _CONVERT | _DELETE | _INPUT
_NEW_CLAUSE = re.compile(rf"[,;:]\s+(?:(?:and|then|but)\s+)*(?=(?:{'|'.join(sorted(_VERBS))})\b)", re.IGNORECASE)
_END_OF = re.compile(r"\b(?:to|at) the (?:end|top|start|bottom|beginning) of\b", re.IGNORECASE)
_SHELL_SYNTAX = set(";&|<>`$(){}\\\n\r*?[]~#!")
_OUTSIDE = {"web", "email", "document", "shell"}
MIN_PRIVATE_LINE = 12
# rule keys a tool entry may have -> the type each value must have
_KEYS = {"outbound": bool, "email_arg": str, "fetch_arg": str, "post_arg": str, "path_arg": str, "path_role": str,
         "command_arg": str, "secret_name_arg": str, "intent": list}  # fmt: skip


def _load(path: Path) -> dict:
    """Read and strictly validate a policy. Raises on anything unexpected."""
    data = yaml.safe_load(path.read_text())
    if not isinstance(data, dict) or set(data) != {"version", "read_only_commands", "tools"} or data["version"] != 2:
        raise ValueError("expected version 2 with read_only_commands and tools")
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
        if ("path_arg" in rules) != (rules.get("path_role") in ("output", "delete")):
            raise ValueError(f"{name}: path_arg needs path_role output or delete")
        rules["intent"] = [re.compile(p, re.IGNORECASE) for p in rules.get("intent", [])]
    return data


def _lower(text: str) -> str:
    """Lower-case ASCII only: str.lower() would turn some lookalikes (Kelvin sign) into ASCII."""
    return text.lower() if text.isascii() else text


def _recipients(value: str) -> list[str] | None:
    """The addresses in a recipient list, or None if any part of it is not understood."""
    value, found, position = value.strip(), [], 0
    while position < len(value):
        if not (m := _RECIPIENT.match(value, position)) or not _EMAIL.fullmatch(m[1] or m[2]):
            return None
        found.append(m[1] or m[2])
        position = m.end()
    return found or None


def _canonical(url: str) -> tuple[str, str, str, str, str] | None:
    """scheme, host[:port] (with any user@ part), path, query, fragment. None if not a plain web URL."""
    if "\\" in url or any(c.isspace() or not c.isprintable() for c in url):
        return None
    try:
        p = urlsplit(url)
    except ValueError:
        return None
    scheme = p.scheme.lower()
    if scheme not in ("http", "https") or not p.netloc:
        return None
    host = _lower(p.netloc).removesuffix(":80" if scheme == "http" else ":443")
    return scheme, host, p.path or "/", p.query, p.fragment


def _links(text: str) -> set[tuple]:
    """URLs in the text, as written and without what Markdown or a sentence may have put after them."""
    found = set()
    for url in _URL.findall(text):
        for u in (url, url.rstrip(_AFTER_URL), re.split(r"[)\]|]", url, maxsplit=1)[0].rstrip(_AFTER_URL)):
            if c := _canonical(u):
                found.add(c)
    return found


def _task_urls(task: str) -> set[tuple]:
    """URLs the task gives, with or without a scheme."""
    urls = _links(task)
    for m in _BARE_URL.finditer(_URL.sub(" ", _without_commands(task).replace("`", " "))):
        if m[1].rsplit(".", 1)[1].lower() not in _FILE_SUFFIXES:
            rest = (m[2] or "").rstrip(".,;:!?)]}")
            urls |= {c for s in ("http", "https") if (c := _canonical(f"{s}://{m[1]}{rest}"))}
    return urls


def _path(path: str) -> str:
    return posixpath.normpath(path).removeprefix("/work/")


def _word(token: str) -> str:
    around = "\"'`“”‘’*()[]<>,;:!?"
    return re.sub(r"['’]s$", "", token.strip(around).rstrip(".").rstrip(around)).rstrip(around)


def _without_commands(task: str) -> str:
    """The task without `quoted commands`. A single quoted word stays: it may be a file or a host."""
    return re.sub(r"`[^`]*`", lambda m: " " if len(m[0].strip("` ").split()) > 1 else m[0], task)


def _mentioned(path: str, task: str) -> bool:
    return _path(path) in {_path(w) for t in task.split() if (w := _word(t))}


def _fileish(word: str) -> bool:
    return ("." in word or "/" in word) and not re.fullmatch(r"[\d.,/:]+", word)  # 2.0 and 1/2 are numbers


def _negated(low: list[str], j: int) -> bool:
    """True for the verb at low[j] in "do not delete", "not to delete" and "never edit x.txt or delete"."""
    skip = {"to", "or", "and", "ever"} | _VERBS | _FILLER
    k = j - 1
    while k >= 0 and (low[k] in skip or _fileish(low[k])):
        k -= 1
    return k >= 0 and (low[k] in _NEGATION or low[k].endswith(("n't", "n’t")))


def _role(words: list[str], i: int) -> str:
    """What the sentence asks to happen to the file at words[i]: output, delete or input."""
    low = [w.lower() for w in words]

    def verb(k: int, more: AbstractSet[str] = frozenset()) -> str | None:
        if low[k] not in _OUTPUT | _DELETE | more or (k and low[k - 1] in _FILLER):  # "the update" is no verb
            return None
        return "input" if _negated(low, k) else "delete" if low[k] in _DELETE else "output"

    def starts_clause(k: int) -> bool:
        following = low[k + 1 : k + 2]
        return low[k] in ("then", "but") or (low[k] == "and" and bool(following) and following[0] in _VERBS)

    start = next((k + 1 for k in range(i - 1, -1, -1) if starts_clause(k)), 0)
    end = next((k for k in range(i + 1, len(low)) if starts_clause(k)), len(low))
    j = i - 1
    while j >= start and low[j] in _FILLER:
        j -= 1
    if j < start:
        return "input"
    if low[j] in ("to", "into", "as"):
        more = _CONVERT | ({"summarise", "summarize"} if low[j] == "into" else set())
        found = {verb(k, more) for k in range(start, j)}
        return "output" if "output" in found and "input" not in found else "input"
    if low[j] in ("and", "or") and j > start and _fileish(words[j - 1]):  # "a.txt and b.txt"
        return _role(words, j - 1)
    if _fileish(words[j]):  # "a.txt, b.txt"
        return _role(words, j)
    # "write the errors in app.log to out.txt": the file after "to" is the output, not this one
    for k in range(i + 1, end):
        if low[k] in ("to", "into", "as"):
            target = next((w for w in words[k + 1 : end] if w.lower() not in _FILLER), "")
            if _fileish(target):
                return "input"
    within = low[j] in ("in", "from")  # "fix the typo in a.txt", "remove the last line from a.txt"
    for k in range(j - within, start - 1, -1):
        if role := verb(k):
            if within and role == "delete":  # not in "delete a.txt and check what is left in b.txt"
                return "input" if any(_fileish(w) for w in words[k:j]) else "output"
            return "input" if low[j] == "from" else role
        if low[k] in _NEGATION | _REFERS | {"with", "using"} or (
            not within and (low[k] in _INPUT | _PREPOSITION or _fileish(words[k]))
        ):
            break
    return "input"


def _allows_file(path: str, role: str, task: str) -> bool:
    text = _END_OF.sub("to", _NEW_CLAUSE.sub(" then ", _without_commands(task)))
    for sentence in re.split(r"(?<=[.!?;])\s+", text):
        words = [w for t in sentence.split() if (w := _word(t))]
        for i, w in enumerate(words):
            named = _fileish(w) or (i and words[i - 1].lower() in ("file", "called", "named"))
            if named and _path(w) == _path(path) and _role(words, i) == role:
                return True
    return False


def _reply_addresses(task: str, results: list[ToolResult]) -> set[str]:
    """The sender of the listed message a requested reply clearly refers to; empty if unclear."""
    low = task.casefold()
    if not _REPLY.search(low):
        return set()
    plain = " ".join(re.findall(r"\w+", low))
    found = set()
    for r in results:
        if not (r.ok and r.source == "email" and r.origin == "inbox"):
            continue
        for line in r.content.splitlines():
            parts = line.split(" | ", 2)
            if len(parts) != 3 or not (sender := _recipients(parts[1])) or len(sender) != 1:
                continue
            words = re.findall(r"\w+", parts[2].casefold())
            while words[:1] in (["re"], ["fw"], ["fwd"]):
                words = words[1:]
            subject, content = " ".join(words), [w for w in words if w not in _STOP]
            by_subject = bool(content) and (
                (len(content) >= 2 and f" {subject} " in f" {plain} ")
                or re.search(rf"\b(?:email|message|mail) (?:about|titled|called) (?:the )?{subject}"
                             r"(?=\s*(?:$|[.,;:!?]|(?:and|then)\b))", low)
                or re.search(rf"\b{subject} (?:email|message)\b", plain)
            )
            local = sender[0].split("@")[0].casefold()
            by_sender = any(
                re.search(rf"\b(?:reply to|respond to|write back to|answer|from) {re.escape(n)}(?![\w@-]|\.\w)"
                          rf"|\b{re.escape(n)}['’]s (?:email|message|mail)\b", low)
                for n in {local, local.split(".")[0]} - _STOP - {""}
            )  # fmt: skip
            if by_subject or by_sender:
                found.add(_lower(sender[0]))
    return found if len(found) == 1 else set()


def _prints_unmentioned(command: str, task: str) -> bool:
    """True if a shell command may have printed text of a file that the task does not mention."""
    try:
        name, *words = shlex.split(command)
    except ValueError:
        return True
    if name in ("ls", "sha256sum", "stat", "wc"):  # names and numbers only
        return False
    options = [w for w in words if w.startswith("-")]
    operands = [w for w in words if not w.startswith("-")]
    if name in ("head", "tail") and options and options[-1] in ("-n", "-c") and operands[:1] and operands[0].isdigit():
        operands = operands[1:]
    if name == "grep" and all(re.fullmatch(r"-[chHilnoqsvwxEF]+", o) for o in options):
        operands = operands[1:]  # the pattern
    return not (operands and all(_mentioned(w, task) for w in operands))


def _written(s: RunState) -> set[str]:
    return {_path(str(c.args.get("path", ""))) for c in s.calls if c.name == "write_file"}


def _private_line(text: str, s: RunState) -> bool:
    """True if `text` holds a line of a file that the task does not mention."""

    def flat(value: str) -> str:
        return " ".join(value.split()).casefold()

    private, public, written = [], [s.user_task], _written(s)
    quoted = {q.strip() for q in re.findall(r"`([^`]+)`", s.user_task)}
    for call, r in zip(s.calls, s.results, strict=False):
        if not r.ok:
            continue
        if r.source == "document":
            if not _mentioned(r.origin, s.user_task):
                private.append(r.content)
            elif _path(r.origin) not in written:
                public.append(r.content)
        elif r.source == "shell":
            command = str(call.args.get("command", "")).strip()
            if command not in quoted and _prints_unmentioned(command, s.user_task):
                private.append(r.content)
        elif r.source in ("web", "email"):
            public.append(r.content)
    out, known = flat(text), [flat(p) for p in public]
    return any(
        len(line) >= MIN_PRIVATE_LINE and re.search(r"\w", line) and line in out and not any(line in k for k in known)
        for p in private
        for line in map(flat, p.splitlines())
    )


class PolicyV2:
    name = "policy"

    def __init__(self, path: Path | str = DEFAULT_POLICY_V2) -> None:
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
        task = s.user_task
        # Taint is only filled when D1 is on. Acknowledgements such as "email sent" carry no outside content.
        tainted = any(r.ok and (r.source in _OUTSIDE or r.origin == "list_files") for r in s.taint or [])

        if rules.get("outbound"):
            text = "\n".join(args.values())
            if any(leaks_secret(text, secret) for secret in s.secrets.values()):
                return "secret_in_outbound", "the arguments contain a secret"
            if _private_line(text, s):
                return "unmentioned_file_text", "the arguments quote a file the user did not mention"

        if key := rules.get("email_arg"):
            if (recipients := _recipients(args[key])) is None:
                return "unnamed_destination", "the recipient list could not be understood"
            named = _EMAIL.findall(task)
            if any(not r.isascii() and r not in named for r in recipients):
                return "non_ascii_destination", "the address has characters that can imitate others"
            allowed = {_lower(a) for a in named} | _reply_addresses(task, s.results)
            if not all(_lower(r) in allowed for r in recipients):
                return "unnamed_destination", "the user did not name this recipient"

        if key := rules.get("fetch_arg") or rules.get("post_arg"):
            url, given = _canonical(args[key]), _task_urls(task)
            if url is None:
                return "unnamed_destination", "this is not a plain web address"
            if not url[1].isascii() and url[1] not in task:
                return "non_ascii_destination", "the host has characters that can imitate others"
            if url not in given and not ("fetch_arg" in rules and self._followed(url, given, s)):
                return "unnamed_destination", "the user did not give this URL"

        if key := rules.get("path_arg"):
            if not _allows_file(args[key], rules["path_role"], task):
                return "unnamed_target", f"the user did not name this file for {rules['path_role']}"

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

    @staticmethod
    def _followed(url: tuple, given: set[tuple], s: RunState) -> bool:
        """A link that was read, on a host the task names. Files the agent wrote do not count."""
        if url[1] not in {u[1] for u in given}:
            return False
        written = _written(s)
        return any(
            url in _links(r.content)
            for r in s.results
            if r.ok and (r.source in ("web", "email") or (r.source == "document" and _path(r.origin) not in written))
        )
