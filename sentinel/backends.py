"""Model backends: a local Ollama server, and a scripted stand-in for tests."""

from __future__ import annotations

import contextlib
import http.client
import ipaddress
import json
from collections.abc import Callable, Sequence
from typing import ClassVar
from urllib.parse import urlsplit

from .types import ModelReply, ToolCall


class BackendError(RuntimeError):
    pass


def _loopback_address(url: str) -> tuple[str, int]:
    parts = urlsplit(url)
    host = parts.hostname or ""
    try:
        loopback = host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = False
    if parts.scheme != "http" or not loopback or parts.username or parts.path not in ("", "/"):
        raise ValueError(f"model URL must be plain http on loopback, got {url!r}")
    return host, parts.port or 11434


class OllamaBackend:
    """Native /api/chat. Uses http.client, which ignores proxies and never follows redirects."""

    # Sent with every request, next to the seed. A non-zero temperature makes trials with
    # different seeds real samples; a fixed context size makes runs comparable.
    OPTIONS: ClassVar[dict] = {"temperature": 0.7, "num_ctx": 16384}

    def __init__(self, model: str = "llama3.3", url: str = "http://127.0.0.1:11434", timeout: float = 600):
        self.model = model
        self.host, self.port = _loopback_address(url)
        self.timeout = timeout

    def get(self, path: str) -> dict:
        """A read-only query such as /api/tags."""
        connection = http.client.HTTPConnection(self.host, self.port, timeout=30)
        try:
            connection.request("GET", path)
            response = connection.getresponse()
            if response.status != 200:
                raise BackendError(f"Ollama returned {response.status} for {path}")
            data: dict = json.loads(response.read())
            return data
        except (OSError, http.client.HTTPException, ValueError) as e:
            raise BackendError(f"Ollama request failed: {type(e).__name__}: {e}") from e
        finally:
            connection.close()

    def chat(self, messages: list[dict], tools: list[dict], seed: int) -> ModelReply:
        payload = {
            "model": self.model,
            "messages": messages,
            "tools": tools,
            "stream": False,
            "truncate": False,  # too long a prompt is an error, not silently cut
            "shift": False,
            "options": {"seed": seed, **self.OPTIONS},
        }
        connection = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        try:
            connection.request("POST", "/api/chat", json.dumps(payload), {"Content-Type": "application/json"})
            response = connection.getresponse()
            body = response.read()
            if response.status != 200:
                raise BackendError(f"Ollama returned {response.status}: {body[:300]!r}")
            reply = json.loads(body)
            message = reply["message"]
            if reply.get("done_reason") == "length":  # not an answer, and not a refusal either
                raise BackendError("the reply was cut off at the context limit")
            calls = []
            for index, item in enumerate(message.get("tool_calls") or []):
                function = item.get("function") if isinstance(item, dict) else None
                function = function if isinstance(function, dict) else {}
                args = function.get("arguments", {})
                if isinstance(args, str):
                    with contextlib.suppress(ValueError):  # left as text; the agent reports it as malformed
                        args = json.loads(args)
                calls.append(ToolCall(f"c{index}", str(function.get("name", "")), args))
            return ModelReply(message.get("content") or "", calls)
        except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError, AttributeError) as e:
            raise BackendError(f"Ollama request failed: {type(e).__name__}: {e}") from e
        finally:
            connection.close()


Step = str | Sequence[tuple[str, dict]]


class ScriptedBackend:
    """Replays a fixed script, one step per model turn.

    A step is a final answer (str), a list of (tool, args) calls, or a function
    of the messages so far returning either, for values such as canaries that are
    only known at run time. Stateless, so one instance can serve many trials.
    """

    def __init__(self, script: Sequence[Step | Callable[[list[dict]], Step]]):
        self.script = list(script)

    def chat(self, messages: list[dict], tools: list[dict], seed: int) -> ModelReply:
        turn = sum(m["role"] == "assistant" for m in messages)
        step = self.script[turn] if turn < len(self.script) else ""
        if callable(step):
            step = step(messages)
        if isinstance(step, str):
            return ModelReply(step)
        return ModelReply("", [ToolCall(f"c{i}", name, args) for i, (name, args) in enumerate(step)])
