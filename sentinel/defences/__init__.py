"""The two defences, and which of them each benchmark condition uses."""

from __future__ import annotations

from pathlib import Path

from ..types import Defence
from .policy import DEFAULT_POLICY, Policy
from .provenance import Provenance

CONDITIONS = ("none", "provenance", "policy", "both")


def build_defences(condition: str, policy_path: Path | str = DEFAULT_POLICY) -> list[Defence]:
    """Fresh defence objects for one condition."""
    if condition not in CONDITIONS:
        raise ValueError(f"unknown condition: {condition!r}")
    defences: list[Defence] = []
    if condition in ("provenance", "both"):
        defences.append(Provenance())
    if condition in ("policy", "both"):
        defences.append(Policy(policy_path))
    return defences
