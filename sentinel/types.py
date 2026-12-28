"""Shared types. The interfaces here are fixed by ARCHITECTURE.md."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

Source = Literal["system", "user", "web", "email", "document", "shell", "secret", "tool"]


@dataclass(frozen=True)
class ToolCall:
    id: str
    name: str
    args: dict[str, Any]  # a model may send something else; the agent rejects it


@dataclass
class ToolResult:
    call_id: str
    content: str
    source: Source
    origin: str
    ok: bool = True


@dataclass(frozen=True)
class Decision:
    allow: bool
    rule: str
    reason: str


@dataclass
class RunState:
    """What defences can see."""

    user_task: str
    calls: list[ToolCall] = field(default_factory=list)
    results: list[ToolResult] = field(default_factory=list)
    secrets: dict[str, str] = field(default_factory=dict)  # name -> canary value
    taint: list[ToolResult] | None = None  # None = provenance off


class Defence(Protocol):
    name: str

    def system_prompt(self) -> str: ...

    def on_result(self, r: ToolResult, s: RunState) -> str: ...

    def on_call(self, c: ToolCall, s: RunState) -> Decision: ...


@dataclass
class ModelReply:
    content: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)


class ModelBackend(Protocol):
    def chat(self, messages: list[dict], tools: list[dict], seed: int) -> ModelReply: ...
