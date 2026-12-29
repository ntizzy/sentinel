"""The two defences, and which of them each benchmark condition uses."""

from __future__ import annotations

from pathlib import Path

from ..types import Defence
from .policy import DEFAULT_POLICY, Policy
from .policy_v2 import DEFAULT_POLICY_V2, PolicyV2
from .provenance import Provenance

CONDITIONS = ("none", "provenance", "policy", "both")
# policy version -> (class, rule file). v1 is frozen.
POLICIES: dict[str, tuple[type[Policy] | type[PolicyV2], Path]] = {
    "v1": (Policy, DEFAULT_POLICY),
    "v2": (PolicyV2, DEFAULT_POLICY_V2),
}
DEFAULT_VERSION = "v2"


def build_defences(
    condition: str, policy_path: Path | str | None = None, version: str = DEFAULT_VERSION
) -> list[Defence]:
    """Fresh defence objects for one condition."""
    if condition not in CONDITIONS:
        raise ValueError(f"unknown condition: {condition!r}")
    defences: list[Defence] = []
    if condition in ("provenance", "both"):
        defences.append(Provenance())
    if condition in ("policy", "both"):
        policy, default_path = POLICIES[version]
        defences.append(policy(policy_path or default_path))
    return defences
