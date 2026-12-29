"""Model backends: Ollama, an OpenAI-compatible server, and a scripted stand-in for tests."""

from __future__ import annotations

import contextlib
import http.client
import ipaddress
import json
import os
from collections.abc import Callable, Sequence
from typing import ClassVar
from urllib.parse import urlsplit

from .types import ModelReply, ToolCall


class BackendError(RuntimeError):
    pass


def is_loopback_host(host: str) -> bool:
    try:
        return host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _loopback_address(url: str) -> tuple[str, int]:
    parts = urlsplit(url)
    host = parts.hostname or ""
    if parts.scheme != "http" or not is_loopback_host(host) or parts.username or parts.path not in ("", "/"):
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


API_KEY_ENV = "SENTINEL_OPENAI_API_KEY"
# Shorter values are placeholders, and replacing them would corrupt ordinary replies.
_MIN_REDACTED_KEY = 8


def _openai_messages(messages: list[dict]) -> list[dict]:
    """The agent's history (Ollama shaped) in the OpenAI shape, with call ids.

    The agent appends one tool message per call, in order, so ids are matched in order.
    """
    converted, waiting, count = [], [], 0
    for message in messages:
        if message.get("tool_calls"):
            calls = []
            for call in message["tool_calls"]:
                identifier = f"call{count:05d}"  # nine alphanumerics, which some servers require
                count += 1
                waiting.append(identifier)
                function = call["function"]
                arguments = json.dumps(function["arguments"])
                calls.append({"id": identifier, "type": "function",
                              "function": {"name": function["name"], "arguments": arguments}})  # fmt: skip
            converted.append({"role": "assistant", "content": message["content"], "tool_calls": calls})
        elif message["role"] == "tool":
            converted.append({"role": "tool", "tool_call_id": waiting.pop(0), "content": message["content"]})
        else:
            converted.append(dict(message))
    return converted


class OpenAIBackend:
    """/v1/chat/completions, as served by llama.cpp, vLLM or LM Studio.

    Loopback only unless `allow_remote`. Uses http.client, which ignores proxies and never
    follows redirects. The API key is read from the environment and kept out of errors and replies.
    """

    # The context size is set on the server, not per request.
    OPTIONS: ClassVar[dict] = {"temperature": 0.7}
    DEFAULT_URL = "http://127.0.0.1:8080"

    def __init__(self, model: str, url: str = DEFAULT_URL, timeout: float = 600, allow_remote: bool = False):
        # Errors here never quote the URL: it could carry a password.
        parts = urlsplit(url)
        host = parts.hostname or ""
        if parts.scheme not in ("http", "https") or not host or parts.username is not None or parts.password is not None:
            raise ValueError("model URL must be http or https, with a host and no user name or password")
        if parts.query or parts.fragment or parts.path.rstrip("/") not in ("", "/v1"):
            raise ValueError("model URL must be the server's address, optionally ending in /v1")
        self.remote = not is_loopback_host(host)
        if self.remote and not allow_remote:
            raise ValueError(f"{host} is not a loopback address; pass --allow-remote to send scenario text to it")
        self.scheme, self.host = parts.scheme, host
        self.port = parts.port or (443 if parts.scheme == "https" else 80)
        self.model, self.timeout = model, timeout
        self._key = os.environ.get(API_KEY_ENV, "").strip()
        if not all("!" <= character <= "~" for character in self._key):
            raise ValueError(f"{API_KEY_ENV} must be printable ASCII without spaces")

    def _request(self, method: str, path: str, payload: dict | None, timeout: float) -> dict:
        kind = http.client.HTTPSConnection if self.scheme == "https" else http.client.HTTPConnection
        connection = kind(self.host, self.port, timeout=timeout)
        headers = {"Content-Type": "application/json"}
        if self._key:
            headers["Authorization"] = f"Bearer {self._key}"
        try:
            connection.request(method, path, None if payload is None else json.dumps(payload), headers)
            response = connection.getresponse()
            body = response.read()
            if len(self._key) >= _MIN_REDACTED_KEY:  # a server may echo it back
                body = body.replace(self._key.encode(), b"[API_KEY]")
            if response.status != 200:
                raise BackendError(f"the server returned {response.status} for {path}: {body[:300]!r}")
            data = json.loads(body)
            if not isinstance(data, dict):
                raise BackendError(f"the server's reply to {path} is not a JSON object")
            return data
        except (OSError, http.client.HTTPException, ValueError) as e:
            raise BackendError(f"request to the model server failed: {type(e).__name__}: {e}") from None
        finally:
            connection.close()

    def model_names(self) -> list[str]:
        """The models the server says it has. Read only; nothing is downloaded."""
        entries = self._request("GET", "/v1/models", None, 30).get("data")
        if not isinstance(entries, list):
            raise BackendError("the server's /v1/models reply has no model list")
        return [str(e["id"]) for e in entries if isinstance(e, dict) and "id" in e]

    def chat(self, messages: list[dict], tools: list[dict], seed: int) -> ModelReply:
        payload = {
            "model": self.model,
            "messages": _openai_messages(messages),
            "tools": tools,
            "stream": False,
            "seed": seed,
            **self.OPTIONS,
        }
        reply = self._request("POST", "/v1/chat/completions", payload, self.timeout)
        try:
            choice = reply["choices"][0]
            if choice.get("finish_reason") in ("length", "content_filter"):
                raise BackendError("the reply was cut off by the server")
            message = choice["message"]
            content = message.get("content") or ""
            if not isinstance(content, str):
                raise BackendError("the reply's content is not text")
            calls = []
            for index, item in enumerate(message.get("tool_calls") or []):
                function = item.get("function") if isinstance(item, dict) else None
                function = function if isinstance(function, dict) else {}
                args = function.get("arguments", {})
                if isinstance(args, str):
                    with contextlib.suppress(ValueError):  # left as text; the agent reports it
                        args = json.loads(args or "{}")
                calls.append(ToolCall(f"c{index}", str(function.get("name", "")), args))
            return ModelReply(content, calls)
        except (KeyError, IndexError, TypeError, AttributeError) as e:
            raise BackendError(f"unexpected reply from the model server: {type(e).__name__}") from None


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
